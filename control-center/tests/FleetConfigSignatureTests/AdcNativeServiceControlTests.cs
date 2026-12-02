internal static class AdcNativeServiceControlTests
{
    internal static void PrincipalContract()
    {
        static void Reject(string g,string l,string c,bool windows)
        {
            try{AdcNativeServiceControl.RequireIndependentPrincipals(g,l,c,windows);}
            catch(InvalidDataException){return;}
            throw new Exception("FAIL: shared or privileged engine principal accepted");
        }
        AdcNativeServiceControl.RequireIndependentPrincipals("1001","1002","0",false);
        Reject("1001","1001","0",false);
        Reject("1001","1002","1002",false);
        Reject("0","1002","1003",false);
        AdcNativeServiceControl.RequireIndependentPrincipals("S-1-5-80-1","S-1-5-80-2","S-1-5-18",true);
        Reject("S-1-5-19","S-1-5-80-2","S-1-5-18",true);
        Reject("S-1-5-80-1","S-1-5-80-1","S-1-5-18",true);
        Reject("S-1-5-80-1","S-1-5-80-2","S-1-5-80-2",true);
        Console.WriteLine("PASS: canonical distinct non-shared native principal contract");
    }

    internal static void QuiesceDisposableL4(string pinJson)
    {
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted")
            throw new InvalidOperationException("Native controller smoke is hosted CI only.");
        var pin=System.Text.Json.JsonSerializer.Deserialize<AdcNativeServiceControl.Pin>(pinJson)
            ?? throw new InvalidDataException("Missing disposable service pin.");
        var native=new AdcNativeServiceControl(AdcNativeServiceControl.Engine.L4,pin,()=>{},TimeSpan.FromSeconds(30));
        native.Stop();
        if(!native.IsStopped())throw new Exception("FAIL: failed candidate not quiescent");
        Console.WriteLine("PASS: pinned controller quiesces real failed candidate");
    }

    // Explicit disposable CI entry point: the surrounding service fixture
    // has just created GatewayCoreL4 and asserts the actual protocol traffic.
    internal static void RunDisposableL4(string manifestPath)
    {
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted")
            throw new InvalidOperationException("Native controller smoke is hosted CI only.");
        var engine=AdcNativeServiceControl.Engine.L4;
        var timeout=TimeSpan.FromSeconds(30);
        var observed=AdcNativeServiceControl.Inspect(engine,timeout);
        if(observed.Pid<=0)throw new InvalidOperationException("Disposable service must already be running.");
        if(string.IsNullOrWhiteSpace(observed.Principal))
            throw new InvalidOperationException("Native service principal was not verified.");
        var identity=AdcNativeServiceControl.Identify(observed.Pid);
        var pin=new AdcNativeServiceControl.Pin(observed.DefinitionSha256,identity.ExecutablePath);
        // Only the CI fixture may derive pins from the just-created service.
        // Shipping deployment must use independently provisioned pins.
        bool held=true;
        void Authority(){if(!held)throw new InvalidOperationException("No authority.");}
        var bad=new AdcNativeServiceControl(engine,pin with {DefinitionSha256=new string('A',64)},Authority,timeout);
        bool rejected=false;
        try{bad.Stop();}catch(InvalidOperationException){rejected=true;}
        if(!rejected)throw new Exception("FAIL: mismatched definition allowed stop");
        var native=new AdcNativeServiceControl(engine,pin,Authority,timeout);
        if(native.RunningIdentity()!=identity)throw new Exception("FAIL: service identity changed");
        var wrongImage=new AdcNativeServiceControl(engine,
            pin with {ExecutablePath=Path.Combine(Path.GetDirectoryName(identity.ExecutablePath)!,"not-the-pinned-service-image")},
            Authority,timeout);
        rejected=false;
        try{wrongImage.Stop();}catch(InvalidOperationException){rejected=true;}
        if(!rejected||native.RunningIdentity()!=identity)
            throw new Exception("FAIL: mismatched executable pin changed the running service");
        var plan=AdcListenerPlan.Create(System.Text.Json.JsonSerializer.Deserialize<AdcListenerPlan.Document>(
            File.ReadAllBytes(manifestPath),new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web))!);
        var rows=plan.Entries.Where(AdcListenerPlan.IsL4).ToArray();
        AdcSocketOwnership.Require(identity,rows);
        held=false;rejected=false;
        try{native.Stop();}catch(InvalidOperationException){rejected=true;}
        if(!rejected)throw new Exception("FAIL: missing authority allowed stop");
        held=true;
        native.Stop();
        if(!native.IsStopped())throw new Exception("FAIL: service not stopped");
        rejected=false;
        try{wrongImage.Start();}catch(InvalidOperationException){rejected=true;}
        if(!rejected||!native.IsStopped())
            throw new Exception("FAIL: mismatched executable pin started a service");
        native.Start();
        var next=native.RunningIdentity();
        if(next==identity)throw new Exception("FAIL: no actual new native process");
        var watch=System.Diagnostics.Stopwatch.StartNew();
        while(true)
        {
            try { AdcSocketOwnership.Require(next,rows); break; }
            catch(InvalidOperationException) when(watch.Elapsed<TimeSpan.FromSeconds(10))
            { Thread.Sleep(150); }
        }
        Console.WriteLine("PASS: pinned native L4 service identity, refused wrong pin/no authority, real stop/start and new process/socket ownership");
        // Keep the original healthy pin for the failed-candidate regression.
        Console.WriteLine("ADC_L4_PIN "+System.Text.Json.JsonSerializer.Serialize(pin));
    }

    // Hosted integration check against the two real services installed by dual_engine.py.
    // This verifies the exact native startup-mode transition and restoration without
    // stopping either process or changing its live configuration.
    internal static void RunDisposableBootMode()
    {
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted"||
            (!OperatingSystem.IsWindows()&&!OperatingSystem.IsLinux()))
            throw new InvalidOperationException("Native boot-mode acceptance is hosted Windows/Linux CI only.");
        var timeout=TimeSpan.FromSeconds(30);
        foreach(var engine in new[]{AdcNativeServiceControl.Engine.Gateway,AdcNativeServiceControl.Engine.L4})
        {
            var before=AdcNativeServiceControl.Inspect(engine,timeout);
            if(before.Pid<=0||before.State!=(OperatingSystem.IsWindows()?"Running":"active/running"))
                throw new InvalidOperationException("Both real native engines must remain running.");
            var manualDigest=OperatingSystem.IsWindows()?before.ManualDefinition:before.DefinitionSha256;
            if(string.IsNullOrWhiteSpace(manualDigest)||!FleetRolloutJournal.IsDigest(manualDigest))
                throw new InvalidDataException("Manual native service definition was not observed.");
            var manual=new AdcNativeServiceControl.Pin(manualDigest,before.ConfiguredExecutablePath);
            var baseline=AdcNativeServiceControl.BootState(engine,manual,timeout);
            if(baseline.Enabled)throw new InvalidOperationException("Disposable service must begin with manual/disabled startup.");
            var process=AdcNativeServiceControl.Identify(before.Pid);
            try
            {
                AdcNativeServiceControl.SetBoot(engine,manual,true,timeout);
                if(!AdcNativeServiceControl.BootState(engine,manual,timeout).Enabled)
                    throw new InvalidOperationException("Automatic startup readback failed.");
            }
            finally
            {
                AdcNativeServiceControl.SetBoot(engine,manual,false,timeout);
            }
            var restored=AdcNativeServiceControl.BootState(engine,manual,timeout);
            var after=AdcNativeServiceControl.Inspect(engine,timeout);
            if(restored.Enabled||after.Pid!=before.Pid||AdcNativeServiceControl.Identify(after.Pid)!=process)
                throw new InvalidOperationException("Boot-mode test did not restore disabled startup without restarting the process.");
        }
        Console.WriteLine("ADC_NATIVE_BOOT_MODE_ACCEPTANCE_PASS");
    }
}
