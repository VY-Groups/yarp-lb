internal static class AdcNativeServiceControlTests
{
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
        // Return the pin derived from the initially healthy disposable unit.
        // The failed-candidate regression must not repin an altered service.
        Console.WriteLine("ADC_L4_PIN "+System.Text.Json.JsonSerializer.Serialize(pin));
    }
}
