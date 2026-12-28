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
        var bytes=System.Text.Encoding.Unicode.GetBytes("alpha\0beta\0\0");
        if(!AdcNativeServiceControl.TryReadScmString(bytes,0,out var first,out var offset)||first!="alpha"||
           !AdcNativeServiceControl.TryReadScmString(bytes,offset,out var second,out offset)||second!="beta"||
           !AdcNativeServiceControl.TryReadScmString(bytes,offset,out var terminal,out _)||terminal!="")
            throw new Exception("FAIL: SCM bounded multi-string decoding");
        foreach(var invalid in new[]{-1,1,bytes.Length,bytes.Length-1,int.MaxValue})
            if(AdcNativeServiceControl.TryReadScmString(bytes,invalid,out _,out _))
                throw new Exception("FAIL: SCM invalid string offset accepted");
        if(AdcNativeServiceControl.TryReadScmString(System.Text.Encoding.Unicode.GetBytes("unterminated"),0,out _,out _))
            throw new Exception("FAIL: unterminated SCM string accepted");
        Console.WriteLine("ADC_SCM_BOUNDED_STRING_REGRESSION_PASS");
        Console.WriteLine("PASS: canonical distinct non-shared native principal contract");
    }

    internal static void UpgradeBootPinContract()
    {
        var manual=new AdcNativeServiceControl.Pin(new string('A',64),"fixture-service.exe");
        var automatic=manual with{DefinitionSha256=new string('B',64)};
        var status=new AdcNativeServiceControl.Status(automatic.DefinitionSha256,"Running",42,
            automatic.ExecutablePath,"fixture-role","Auto",manual.DefinitionSha256,automatic.DefinitionSha256);
        var readCalled=false;
        (AdcNativeServiceControl.Pin Current,bool Enabled) Read(AdcNativeServiceControl.Pin pin)
        {
            readCalled=true;
            if(pin!=manual)throw new Exception("FAIL: boot reader did not receive the manual projection");
            return(automatic,true);
        }
        if(!AdcNativeDualEngineAcceptance.ObserveUpgradeBoot(automatic,status,true,Read)||!readCalled)
            throw new Exception("FAIL: valid automatic Windows upgrade baseline refused");
        static void Reject(Action action)
        {
            try{action();}catch(InvalidOperationException){return;}
            throw new Exception("FAIL: changed upgrade boot pin accepted");
        }
        readCalled=false;
        Reject(()=>AdcNativeDualEngineAcceptance.ObserveUpgradeBoot(manual,status,true,Read));
        if(readCalled)throw new Exception("FAIL: changed definition reached boot reader");
        Reject(()=>AdcNativeDualEngineAcceptance.ObserveUpgradeBoot(automatic,status with{ManualDefinition=null},true,Read));
        Reject(()=>AdcNativeDualEngineAcceptance.ObserveUpgradeBoot(automatic,status,true,_=>(manual,false)));
        Reject(()=>AdcNativeDualEngineAcceptance.ObserveUpgradeBoot(automatic,status,true,_=>
            (automatic with{ExecutablePath="different-service.exe"},true)));
        var disabled=status with{DefinitionSha256=manual.DefinitionSha256,StartupMode="Manual"};
        if(AdcNativeDualEngineAcceptance.ObserveUpgradeBoot(manual,disabled,true,pin=>(pin,false)))
            throw new Exception("FAIL: manual Windows startup reported automatic");
        if(!AdcNativeDualEngineAcceptance.ObserveUpgradeBoot(manual,disabled,false,pin=>(pin,true)))
            throw new Exception("FAIL: unchanged Linux service pin refused");
        Console.WriteLine("ADC_UPGRADE_BOOT_PIN_PROJECTION_REGRESSION_PASS");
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
        if(OperatingSystem.IsWindows())
        {
            var fast=AdcNativeServiceControl.TryInspectWindowsNative(engine);
            if(fast!=observed)
                throw new InvalidOperationException("FAIL: native SCM pin/status differs from original PowerShell inspection");
            Console.WriteLine("ADC_WINDOWS_NATIVE_SCM_PIN_PARITY_PASS");
        }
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

    // Linux Process.StartTime converts kernel ticks to wall-clock time using
    // a process-local clock conversion; comparing UTC ticks across separate
    // controller invocations can report drift even for an unchanged process.
    // Persist the kernel's boot ID and exact start tick instead, preserving
    // PID reuse and reboot detection. Windows uses the native creation time.
    private sealed record BootProcess(int Pid,string ExecutablePath,string BootId,long Start);
    private sealed record BootFixture(AdcNativeServiceControl.Pin Gateway,AdcNativeServiceControl.Pin L4,
        BootProcess GatewayProcess,BootProcess L4Process);
    private static BootProcess ObserveBootProcess(int pid)
    {
        var identity=AdcNativeServiceControl.Identify(pid);
        if(!OperatingSystem.IsLinux())return new(pid,identity.ExecutablePath,"windows",identity.StartUtcTicks);
        var boot=File.ReadAllText("/proc/sys/kernel/random/boot_id").Trim();
        if(!Guid.TryParse(boot,out _))throw new InvalidDataException("Invalid kernel boot ID.");
        var stat=File.ReadAllText("/proc/"+pid+"/stat");
        var close=stat.LastIndexOf(')');
        if(close<0||close+2>=stat.Length)throw new InvalidDataException("Invalid kernel process stat.");
        var fields=stat[(close+2)..].Split(' ',StringSplitOptions.RemoveEmptyEntries);
        // field 22 (starttime), zero-based offset 19 after pid and comm.
        if(fields.Length<=19||!long.TryParse(fields[19],System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture,out var start)||start<=0)
            throw new InvalidDataException("Invalid kernel process start tick.");
        return new(pid,identity.ExecutablePath,boot,start);
    }

    // Exercise the real boot transaction and native service manager across an
    // abrupt controller exit. Approval/majority callbacks are disposable test
    // fixtures; this is not an OS reboot or licensed authority acceptance.
    internal static int RunDisposableBootRecovery(string operation,string directory)
    {
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted"||
            Environment.GetEnvironmentVariable("GC_ADC_SEPARATE_IDENTITIES")!="true"||
            !Path.IsPathFullyQualified(directory)||
            (!OperatingSystem.IsWindows()&&!OperatingSystem.IsLinux()))
            throw new InvalidOperationException("Disposable independent native service fixture only.");
        if(operation is not ("interrupt" or "recover" or "enable"))
            throw new ArgumentException("Unknown boot recovery scenario.");
        var timeout=TimeSpan.FromSeconds(30);
        const string tx="rollout_91B00A0D3141592653589793";
        var pin=new string('A',64);
        var proof=Path.Combine(directory,"fixture.json");
        var options=new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
        var g=AdcNativeServiceControl.Engine.Gateway;
        var l=AdcNativeServiceControl.Engine.L4;
        (AdcNativeServiceControl.Pin Pin,BootProcess Process) Capture(AdcNativeServiceControl.Engine engine)
        {
            var s=AdcNativeServiceControl.Inspect(engine,timeout);
            var digest=OperatingSystem.IsWindows()?s.ManualDefinition:s.DefinitionSha256;
            if(s.Pid<=0||string.IsNullOrEmpty(digest)||!FleetRolloutJournal.IsDigest(digest))
                throw new InvalidOperationException("Expected running native service.");
            return(new(digest,s.ConfiguredExecutablePath),ObserveBootProcess(s.Pid));
        }
        BootFixture baseline;
        if(operation=="recover")
        {
            baseline=System.Text.Json.JsonSerializer.Deserialize<BootFixture>(File.ReadAllBytes(proof),options)
                ??throw new InvalidDataException("Missing disposable boot proof.");
        }
        else
        {
            if(Directory.Exists(directory))throw new InvalidOperationException("Existing disposable boot state.");
            if(OperatingSystem.IsWindows())WindowsStateProtection.CreateNewOfflinePrivateDirectory(directory);
            else Directory.CreateDirectory(directory,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            var gp=Capture(g);var lp=Capture(l);
            baseline=new(gp.Pin,lp.Pin,gp.Process,lp.Process);
            foreach(var entry in new[]{(proof,System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(baseline,options)),
                (Path.Combine(directory,"adc-host.lock"),new byte[]{0})})
            {
                var create=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
                if(OperatingSystem.IsLinux())create.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
                using var file=new FileStream(entry.Item1,create);
                file.Write(entry.Item2);file.Flush(true);
            }
        }
        (bool Gateway,bool L4) Verify(bool expectedGateway,bool expectedL4,bool verifyUpgradePin=false)
        {
            var gb=AdcNativeServiceControl.BootState(g,baseline.Gateway,timeout);
            var lb=AdcNativeServiceControl.BootState(l,baseline.L4,timeout);
            AdcNativeServiceControl.VerifyIndependentRunning(gb.Current,lb.Current,timeout);
            if(gb.Enabled!=expectedGateway||lb.Enabled!=expectedL4)
                throw new InvalidOperationException("Boot policy differs from expected native startup mode.");
            if(verifyUpgradePin&&
                (AdcNativeDualEngineAcceptance.ReadUpgradeBoot(g,gb.Current,timeout)!=gb.Enabled||
                 AdcNativeDualEngineAcceptance.ReadUpgradeBoot(l,lb.Current,timeout)!=lb.Enabled))
                throw new InvalidOperationException("Live upgrade boot projection differs from signed startup mode.");
            if(Capture(g).Process!=baseline.GatewayProcess)
                throw new InvalidOperationException("Gateway kernel process identity changed.");
            if(Capture(l).Process!=baseline.L4Process)
                throw new InvalidOperationException("L4 kernel process identity changed.");
            return(gb.Enabled,lb.Enabled);
        }
        void RequireCommitted()
        {
            var gb=AdcNativeServiceControl.BootState(g,baseline.Gateway,timeout);
            var lb=AdcNativeServiceControl.BootState(l,baseline.L4,timeout);
            _=Verify(gb.Enabled,lb.Enabled);
        }
        var calls=0;
        void Majority()
        {
            if(operation=="recover")throw new InvalidOperationException("Recovery attempted an enable.");
            if(operation=="interrupt"&&++calls==3)
            {
                _=Verify(false,true);
                Environment.Exit(79); // leave actual L4 enabled and durable prepared receipt
            }
        }
        var boot=new AdcBootConfiguration(directory,tx,pin,baseline.Gateway,baseline.L4,RequireCommitted,Majority);
        if(operation=="recover")
        {
            _=Verify(false,true);
            if(boot.Run(true)!=78)throw new InvalidOperationException("Interrupted boot policy did not roll back.");
            _=Verify(false,false);
            if(boot.Run(true)!=78)throw new InvalidOperationException("Restored receipt replay differs.");
            _=Verify(false,false);
            Console.WriteLine("ADC_NATIVE_BOOT_INTERRUPTION_RECOVERY_PASS");
            return 0;
        }
        _=Verify(false,false);
        if(operation=="interrupt")
        {
            _=boot.Run(false);
            throw new InvalidOperationException("Expected abrupt controller exit.");
        }
        try
        {
            if(boot.Run(false)!=0)throw new InvalidOperationException("Boot enable failed.");
            _=Verify(true,true);
            if(boot.Run(true)!=0)throw new InvalidOperationException("Enabled receipt replay differs.");
            _=Verify(true,true,verifyUpgradePin:true);
            Console.WriteLine("ADC_NATIVE_LIVE_UPGRADE_BOOT_PIN_PASS");
            Console.WriteLine("ADC_NATIVE_BOOT_TRANSACTION_PASS");
            return 0;
        }
        finally
        {
            // The fixture must leave its services manual for cleanup.
            AdcNativeServiceControl.SetBoot(g,baseline.Gateway,false,timeout);
            AdcNativeServiceControl.SetBoot(l,baseline.L4,false,timeout);
            _=Verify(false,false);
        }
    }
}
