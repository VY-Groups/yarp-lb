using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using GatewayCore.Gslb.Contracts;

/// <summary>One-shot local import of the fixed ADC bootstrap inventory. The
/// administrator independently supplies the exact manifest digest. No remote
/// endpoint, arbitrary destination, overwrite, signing or service activation.</summary>
internal static class AdcCommissioningImport
{
    internal static string Root=>OperatingSystem.IsWindows()?Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"GatewayCoreADC"):
        "/var/lib/gatewaycore-adc";
    private static bool Windows=>OperatingSystem.IsWindows();
    private static string Gw=>Windows?"gateway":"gateway-gateway";
    private static string L4=>Windows?"l4":"gateway-l4";
    private sealed record Entry(string Source,string Relative,string Role,bool Secret,int Limit);
    private static Entry[] Inventory()
    {
        var list=new List<Entry>{
            new("manifest.json","shared/manifest.json","shared",false,65536),
            new("appsettings.json",Gw+"/config/appsettings.json","gateway",false,262144),
            new("listeners.json",Gw+"/config/listeners.json","gateway",false,65536),
            new("l4.json",L4+"/config/l4.json","l4",false,262144)};
        foreach(var name in new[]{"traffic.pfx","traffic.password","management.pfx","management.password","ca.crt"})
            list.Add(new(name,Gw+"/secrets/"+name,"gateway",true,1024*1024));
        if(!Windows)foreach(var name in new[]{"dp.pfx","dp.password"})
            list.Add(new(name,Gw+"/secrets/"+name,"gateway",true,1024*1024));
        return list.ToArray();
    }

    private static string Id(string flag,string account)=>AdcNativeServiceControl.Run("/usr/bin/id",
        [flag,"--",account],TimeSpan.FromSeconds(5)).Trim();
    private static uint Uid(string account)=>uint.Parse(Id("-u",account),System.Globalization.CultureInfo.InvariantCulture);
    private static uint Gid(string account)=>uint.Parse(Id("-g",account),System.Globalization.CultureInfo.InvariantCulture);
    private static uint SharedGid()
    {
        var row=AdcNativeServiceControl.Run("/usr/bin/getent",["group","gateway-adc-read"],TimeSpan.FromSeconds(5)).Trim().Split(':');
        if(row.Length!=4)throw new InvalidDataException("Missing ADC read group.");
        return uint.Parse(row[2],System.Globalization.CultureInfo.InvariantCulture);
    }

    private static readonly string[] Admins=["S-1-5-18","S-1-5-32-544"];
    private static string Sid(string name)=>new NTAccount("NT SERVICE",name).Translate(typeof(SecurityIdentifier)).Value;
    private static void NoLinks(string path)
    {
        for(string? p=path;p is not null;p=Path.GetDirectoryName(p))
            if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)
                throw new InvalidDataException("Linked ADC commissioning path.");
    }

    private static void CheckDestinationParent(Entry entry,string path,bool allowExisting=false)
    {
        var parent=Path.GetDirectoryName(path)!;
        NoLinks(parent);
        if(Windows)
        {
            var acl=new DirectoryInfo(parent).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner);
            if(!acl.AreAccessRulesProtected||acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner||
                !Admins.Contains(owner.Value))
                throw new InvalidDataException("Protected administrator-owned destination required.");
            string[] readers=entry.Role switch{
                "shared"=>[Sid("GatewayCoreYarp"),Sid("GatewayCoreL4")],
                "gateway"=>[Sid("GatewayCoreYarp")],
                _=>[Sid("GatewayCoreL4")]};
            var observed=new HashSet<string>();
            foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
            {
                var sid=rule.IdentityReference.Value;
                if(rule.AccessControlType!=AccessControlType.Allow)throw new InvalidDataException("Unexpected deny ACL.");
                if(Admins.Contains(sid))continue;
                if(!readers.Contains(sid)||
                    (rule.FileSystemRights&~(FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize))!=0||
                    (rule.PropagationFlags&PropagationFlags.InheritOnly)!=0||
                    (rule.InheritanceFlags&InheritanceFlags.ObjectInherit)==0||
                    (rule.FileSystemRights&FileSystemRights.ReadData)==0)
                    throw new InvalidDataException("Unapproved ADC destination ACL.");
                observed.Add(sid);
            }
            if(!observed.SetEquals(readers))throw new InvalidDataException("Missing ADC role reader.");
        }
        else
        {
            // These directories are fixed, root owned, no engine writes or
            // extended ACLs. Use the same descriptor-level check as runtime.
            uint group=entry.Role switch{"shared"=>SharedGid(),"gateway"=>Gid(Gw),_=>Gid(L4)};
            PrivateKeyFileSecurity.ValidateLinuxControllerConfigurationDirectory(parent,group);
        }
        if(new FileInfo(path).LinkTarget is not null||(!allowExisting&&Path.Exists(path)))
            throw new InvalidDataException("Existing or linked commissioning destination refused.");
    }

    internal static int Run(string[] args)
    {
        if(args.Length!=2||!FleetRolloutJournal.IsDigest(args[1]))
            throw new InvalidDataException("Expected --adc-import-bootstrap independently-approved-manifest-SHA256.");
        if(Windows)
        {
            using var identity=WindowsIdentity.GetCurrent();
            if(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidDataException("Elevated administrator required.");
        }
        else if(!OperatingSystem.IsLinux()||AdcNativeServiceControl.CurrentPrincipal(TimeSpan.FromSeconds(5))!="0")
            throw new InvalidDataException("Root commissioning controller required.");
        var source=Path.Combine(Root,"controller","import");
        AdcHostApproval.PrivateDirectory(source);
        var manifest=PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(source,"import.json"),
            "ADC commissioning inventory",16384,requireSingleLink:true);
        if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(manifest),Convert.FromHexString(args[1]))||
            !StrictJsonPropertyNames.HasNoDuplicates(manifest))
            throw new InvalidDataException("Unapproved or ambiguous commissioning inventory.");
        var hashes=JsonSerializer.Deserialize<Dictionary<string,string>>(manifest)
            ??throw new InvalidDataException("Missing commissioning inventory.");
        var entries=Inventory();
        if(!hashes.Keys.ToHashSet(StringComparer.Ordinal).SetEquals(entries.Select(x=>x.Source))||
            hashes.Values.Any(x=>!FleetRolloutJournal.IsDigest(x))||
            !Directory.EnumerateFileSystemEntries(source).Select(Path.GetFileName).ToHashSet(StringComparer.Ordinal)
                .SetEquals(entries.Select(x=>x.Source).Append("import.json")))
            throw new InvalidDataException("Exact commissioning inventory required.");
        var staged=new List<(Entry Entry,string Path,byte[] Bytes)>();
        var created=new List<string>();
        try
        {
            foreach(var e in entries)
            {
                var path=Path.Combine(Root,e.Relative);
                CheckDestinationParent(e,path);
                var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(source,e.Source),
                    "ADC bootstrap input",e.Limit,requireSingleLink:true);
                staged.Add((e,path,bytes));
                if(bytes.Length==0||!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes),Convert.FromHexString(hashes[e.Source])))
                    throw new InvalidDataException("Commissioning input digest differs.");
            }
            // All source checks precede any destination creation.
            foreach(var (e,path,bytes) in staged)
            {
                CheckDestinationParent(e,path);
                var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
                if(!Windows)options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
                using(var stream=new FileStream(path,options))
                {
                    created.Add(path);
                    stream.Write(bytes);stream.Flush(true);
                }
                if(Windows)
                {
                    var info=new FileInfo(path);
                    var acl=info.GetAccessControl(AccessControlSections.Owner);
                    acl.SetOwner(new SecurityIdentifier("S-1-5-32-544"));
                    info.SetAccessControl(acl);
                }
                else
                {
                    uint group=e.Role switch{"shared"=>SharedGid(),"gateway"=>Gid(Gw),_=>Gid(L4)};
                    uint owner=e.Secret?Uid(Gw):0;
                    if(Chown(path,owner,group)!=0)throw new IOException("ADC file ownership assignment failed.");
                    File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite|
                        (e.Secret?0:UnixFileMode.GroupRead));
                }
            }
            var active=entries.Where(e=>!e.Secret).Select(e=>Path.Combine(Root,e.Relative)).ToArray();
            var layout=new AdcProvisionedActiveStorage(active[0],active[1],active[3],active[2],
                Windows?Sid("GatewayCoreYarp"):Id("-u",Gw),Windows?Sid("GatewayCoreL4"):Id("-u",L4));
            foreach(var (e,path,bytes) in staged.Where(row=>!row.Entry.Secret))
                if(!layout.Read(path,e.Limit).AsSpan().SequenceEqual(bytes))
                    throw new InvalidDataException("Imported configuration readback differs.");
            Console.WriteLine("ADC_BOOTSTRAP_IMPORTED_NO_SERVICE_START");
            return 0;
        }
        catch
        {
            // Only exact fresh outputs created by this invocation. A crash
            // leaves files for explicit offline reconciliation; no overwrite.
            foreach(var path in created.AsEnumerable().Reverse())File.Delete(path);
            throw;
        }
        finally{foreach(var row in staged)CryptographicOperations.ZeroMemory(row.Bytes);}
    }

    private static void RequirePersistenceStopped()
    {
        foreach(var (engine,account) in new[]{
            (AdcNativeServiceControl.Engine.Gateway,Gw),(AdcNativeServiceControl.Engine.L4,L4)})
        {
            var status=AdcNativeServiceControl.Inspect(engine,TimeSpan.FromSeconds(10));
            var principal=Windows?Sid(engine==AdcNativeServiceControl.Engine.Gateway?"GatewayCoreYarp":"GatewayCoreL4"):Id("-u",account);
            if(status.State!=(Windows?"Stopped":"inactive/dead")||status.Pid!=0||status.Principal!=principal)
                throw new InvalidDataException("Both registered dedicated services must be stopped.");
        }
    }


    // Read-only offline observation of the independently pinned fixed
    // Gateway configuration. No arbitrary input path or provisioning write.
    internal static byte[] ReadOfflinePersistenceFingerprintInput(string digest)
    {
        if(!FleetRolloutJournal.IsDigest(digest))
            throw new InvalidDataException("Independent Gateway configuration digest required.");
        if(Windows)
        {
            using var identity=WindowsIdentity.GetCurrent();
            if(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidDataException("Elevated persistence controller required.");
        }
        else if(!OperatingSystem.IsLinux()||AdcNativeServiceControl.CurrentPrincipal(TimeSpan.FromSeconds(5))!="0")
            throw new InvalidDataException("Root persistence controller required.");
        RequirePersistenceStopped();
        var gateway=Path.Combine(Root,Gw,"config","appsettings.json");
        var storage=new AdcProvisionedActiveStorage(Path.Combine(Root,"shared","manifest.json"),
            gateway,Path.Combine(Root,L4,"config","l4.json"),Path.Combine(Root,Gw,"config","listeners.json"),
            Windows?Sid("GatewayCoreYarp"):Id("-u",Gw),Windows?Sid("GatewayCoreL4"):Id("-u",L4));
        var bytes=storage.Read(gateway,262144);
        try
        {
            if(!StrictJsonPropertyNames.HasNoDuplicates(bytes)||!CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(bytes),Convert.FromHexString(digest)))
                throw new InvalidDataException("Unapproved Gateway configuration snapshot.");
            RequirePersistenceStopped();
            return bytes;
        }
        catch {CryptographicOperations.ZeroMemory(bytes);throw;}
    }

    // The controller-only fixed receipt contains pins, never credential bytes.
    // A prepared receipt is durable before any role destination is published.
    private sealed record PairReceipt(int Schema,string ManifestPin,string GatewayPin,string L4Pin,
        string State,string? Transaction=null,string? PolicyPin=null,
        string? GatewayCredentialPin=null,string? L4CredentialPin=null);
    private static string PairDirectory=>Path.Combine(Root,"controller");
    private static string PairJournal=>Path.Combine(PairDirectory,"persistence-pair-install.json");
    private static readonly JsonSerializerOptions PairJson=new(JsonSerializerDefaults.Web)
    {UnmappedMemberHandling=System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow};

    internal static FileStream OpenPairGate()
    {
        AdcHostApproval.PrivateDirectory(PairDirectory);
        var path=Path.Combine(PairDirectory,"persistence-pair-install.lock");
        if(new FileInfo(path).LinkTarget is not null)throw new InvalidDataException("Linked persistence install lock.");
        if(!File.Exists(path))
        {
            var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
            if(!Windows)options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            try{using var created=new FileStream(path,options);created.WriteByte(0);created.Flush(true);}
            catch(IOException) when(File.Exists(path)){}
        }
        using(var verified=PrivateKeyFileSecurity.OpenPrivateFileRead(path,"ADC paired install lock",requireSingleLink:true)){}
        return new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
    }
    private static PairReceipt? ReadPair()
    {
        AdcHostApproval.PrivateDirectory(PairDirectory);
        if(new FileInfo(PairJournal).LinkTarget is not null)throw new InvalidDataException("Linked persistence install receipt.");
        if(!File.Exists(PairJournal))return null;
        var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(PairJournal,"ADC persistence install receipt",8192,requireSingleLink:true);
        if(!StrictJsonPropertyNames.HasNoDuplicates(bytes))throw new InvalidDataException("Ambiguous persistence install receipt.");
        var r=JsonSerializer.Deserialize<PairReceipt>(bytes,PairJson);
        if(r is null||r.Schema!=1||!FleetRolloutJournal.IsDigest(r.ManifestPin)||
            !FleetRolloutJournal.IsDigest(r.GatewayPin)||!FleetRolloutJournal.IsDigest(r.L4Pin)||
            r.State is not ("prepared" or "ready" or "activating" or "rolling-back" or "rolled-back" or "committed")||
            (r.State is "prepared" or "ready"?r.Transaction is not null||r.PolicyPin is not null:
                !FleetRolloutJournal.IsTransaction(r.Transaction!)||!FleetRolloutJournal.IsDigest(r.PolicyPin!)))
            throw new InvalidDataException("Invalid persistence install receipt.");
        if((r.GatewayCredentialPin is null)!=(r.L4CredentialPin is null) ||
           (r.GatewayCredentialPin is not null && (!FleetRolloutJournal.IsDigest(r.GatewayCredentialPin) ||
             !FleetRolloutJournal.IsDigest(r.L4CredentialPin!))))
            throw new InvalidDataException("Invalid paired credential inventory.");
        return r;
    }
    private static void SavePair(PairReceipt r,bool create=false)
    {
        var tmp=Path.Combine(PairDirectory,".persistence-install-"+Guid.NewGuid().ToString("N"));
        try
        {
            var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
            if(!Windows)options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            using(var f=new FileStream(tmp,options)){JsonSerializer.Serialize(f,r,PairJson);f.Flush(true);}
            AdcDurablePublication.Publish(tmp,PairJournal,overwrite:!create);
            if(ReadPair()!=r)throw new InvalidDataException("Persistence install receipt readback differs.");
        }
        finally{if(File.Exists(tmp))File.Delete(tmp);}
    }
    private static bool Exists(string path)
    {
        if(new FileInfo(path).LinkTarget is not null)throw new InvalidDataException("Linked persistence install file.");
        return Path.Exists(path);
    }
    private static void VerifyPairFile(Entry entry,uint group,string path,string expected)
    {
        CheckDestinationParent(entry,path,allowExisting:true);
        using var stream=Windows?AdcManagedPersistenceAuthority.OpenWindowsCommissioned(entry.Role,path,credential:true)
            :PrivateKeyFileSecurity.OpenLinuxControllerConfiguration(path,group);
        if(stream.Length<1||stream.Length>16384||!CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(stream),Convert.FromHexString(expected)))
            throw new InvalidDataException("Persistence install file differs from recorded identity.");
    }
    private static IEnumerable<(Entry Entry,uint Group,string Path,string Digest)> PairFiles(PairReceipt r)
    {
        foreach(var role in new[]{"gateway","l4"})
        {
            var account=role=="gateway"?Gw:L4;
            var dir=Path.Combine(Root,account,"config");
            var entry=new Entry(role+".json",account+"/config/"+AdcManagedPersistenceAuthority.SettingsName,role,false,16384);
            var group=Windows?0:Gid(account);
            var pin=role=="gateway"?r.GatewayPin:r.L4Pin;
            yield return (entry,group,Path.Combine(dir,AdcManagedPersistenceAuthority.SettingsName),pin);
            yield return (entry,group,Path.Combine(dir,AdcManagedPersistenceAuthority.PinName),
                Convert.ToHexString(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(pin))));
            var credentialPin=role=="gateway"?r.GatewayCredentialPin:r.L4CredentialPin;
            if(credentialPin is not null)
                yield return (entry,group,Path.Combine(dir,AdcManagedPersistenceAuthority.RedisCredentialName),credentialPin);
        }
    }
    // Callers hold OpenPairGate throughout activation/boot/recovery.
    internal static void BindPairActivation(AdcHostApproval.Document a,string policyPin,bool forward,bool boot)
    {
        var r=ReadPair()??throw new InvalidOperationException("Durable paired provisioning required for authority-bound activation.");
        if(r.GatewayPin!=a.Before.GatewayAuthoritySha256||r.L4Pin!=a.Before.L4AuthoritySha256||
           r.GatewayCredentialPin!=a.Before.GatewayCredentialSha256||r.L4CredentialPin!=a.Before.L4CredentialSha256)
            throw new InvalidDataException("Activation approval differs from provisioned pair.");
        if(r.State=="ready"&&forward)
        {
            foreach(var file in PairFiles(r))VerifyPairFile(file.Entry,file.Group,file.Path,file.Digest);
            SavePair(r with {State="activating",Transaction=a.Transaction,PolicyPin=policyPin});
            return;
        }
        if(r.Transaction!=a.Transaction||r.PolicyPin!=policyPin||
            (boot?r.State!="committed":r.State is not ("activating" or "rolling-back" or "rolled-back" or "committed")))
            throw new InvalidOperationException("Persistence install transaction or state differs.");
    }
    internal static void FinishPairActivation(AdcHostApproval.Document a,string policyPin,string outcome,Action requireFence)
    {
        var r=ReadPair()??throw new InvalidOperationException("Missing persistence install receipt.");
        if(r.Transaction!=a.Transaction||r.PolicyPin!=policyPin||
            r.GatewayPin!=a.Before.GatewayAuthoritySha256||r.L4Pin!=a.Before.L4AuthoritySha256||
            r.GatewayCredentialPin!=a.Before.GatewayCredentialSha256||r.L4CredentialPin!=a.Before.L4CredentialSha256)
            throw new InvalidDataException("Persistence install completion identity differs.");
        var files=PairFiles(r).ToArray();
        if(outcome=="activated")
        {
            if(r.State is not ("activating" or "committed"))throw new InvalidOperationException("Unexpected persistence commit state.");
            foreach(var f in files)VerifyPairFile(f.Entry,f.Group,f.Path,f.Digest);
            if(r.State!="committed"){requireFence();SavePair(r with {State="committed"});}
            return;
        }
        if(outcome!="rolled-back"||r.State is not ("activating" or "rolling-back" or "rolled-back"))
            throw new InvalidOperationException("Unexpected persistence rollback state.");
        if(r.State=="rolled-back")
        {
            if(files.Any(f=>Exists(f.Path)))throw new InvalidDataException("Rolled-back authority unexpectedly present.");
            return;
        }
        requireFence();RequirePersistenceStopped();
        // Preflight every remaining file before the first deletion. Missing
        // outputs are accepted only after the durable rollback intent exists.
        foreach(var f in files)
        {
            if(Exists(f.Path))VerifyPairFile(f.Entry,f.Group,f.Path,f.Digest);
            else if(r.State=="activating")throw new InvalidDataException("Provisioned authority missing before rollback.");
        }
        if(r.State=="activating"){r=r with {State="rolling-back"};SavePair(r);}
        foreach(var f in files.Reverse())
        {
            requireFence();RequirePersistenceStopped();
            if(Exists(f.Path)){VerifyPairFile(f.Entry,f.Group,f.Path,f.Digest);File.Delete(f.Path);}
        }
        requireFence();RequirePersistenceStopped();
        if(files.Any(f=>Exists(f.Path)))throw new IOException("Persistence rollback remains incomplete.");
        SavePair(r with {State="rolled-back"});
    }

    // Separate one-shot commissioning operation. Existing bootstrap inventory
    // and its exact signature contract stay unchanged. No service starts,
    // overwrite, rotation or live configuration mutation is performed here.
    internal static int ImportPersistence(string[] args,Action? afterFirstPublication=null)
    {
        if (args.Length!=3 || args[1] is not ("gateway" or "l4" or "pair" or "pair-split") ||
            !FleetRolloutJournal.IsDigest(args[2]))
            throw new InvalidDataException("Persistence import requires role or pair and independent SHA256.");
        if (Windows)
        {
            using var identity=WindowsIdentity.GetCurrent();
            if(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidDataException("Elevated persistence controller required.");
        }
        else if(!OperatingSystem.IsLinux()||AdcNativeServiceControl.CurrentPrincipal(TimeSpan.FromSeconds(5))!="0")
            throw new InvalidDataException("Root persistence controller required.");
        RequirePersistenceStopped();
        var split=args[1]=="pair-split";
        var paired=args[1] is "pair" or "pair-split";
        using var pairGate=OpenPairGate();
        var prior=ReadPair();
        if(prior is not null&&(!paired||prior.State!="prepared"||prior.ManifestPin!=args[2]))
            throw new InvalidOperationException("Existing persistence install receipt refused; use matching interrupted pair only.");
        var roles=paired?new[]{"gateway","l4"}:new[]{args[1]};
        var staging=Path.Combine(Root,"controller","persistence-import");
        AdcHostApproval.PrivateDirectory(staging);
        var expected=roles.Select(role=>role+".json").Concat(paired?new[]{"pair.json"}:Array.Empty<string>())
            .Concat(split?new[]{"gateway.credential","l4.credential"}:Array.Empty<string>());
        if(!Directory.EnumerateFileSystemEntries(staging).Select(Path.GetFileName)
            .ToHashSet(StringComparer.Ordinal).SetEquals(expected))
            throw new InvalidDataException("Exact persistence staging inventory required.");
        Dictionary<string,string> pins;
        if(paired)
        {
            var manifest=PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(staging,"pair.json"),
                "ADC paired persistence inventory",4096,requireSingleLink:true);
            if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(manifest),Convert.FromHexString(args[2]))||
                !StrictJsonPropertyNames.HasNoDuplicates(manifest))
                throw new InvalidDataException("Unapproved paired persistence inventory.");
            pins=JsonSerializer.Deserialize<Dictionary<string,string>>(manifest)
                ??throw new InvalidDataException("Missing paired persistence inventory.");
            if(!pins.Keys.ToHashSet(StringComparer.Ordinal).SetEquals(roles.Select(role=>role+".json").Concat(split?new[]{"gateway.credential","l4.credential"}:Array.Empty<string>()))||
                pins.Values.Any(pin=>!AdcPersistenceImportPin.IsSupported(pin)))
                throw new InvalidDataException("Exact paired persistence pins required.");
            // Resolve independently pinned, salted import verifiers to the
            // existing protected receipt's byte digests. Re-read and compare
            // those digests during publication to detect staging changes.
            foreach(var name in pins.Keys.ToArray())
            {
                var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(staging,name),
                    "ADC paired persistence input",name.EndsWith(".credential",StringComparison.Ordinal)
                        ?AdcRedisCredentialVerifier.CredentialBytes:16384,requireSingleLink:true);
                try { pins[name]=AdcPersistenceImportPin.Resolve(pins[name],bytes); }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }
        }
        else pins=new(StringComparer.Ordinal){{roles[0]+".json",args[2]}};
        var receipt=paired?new PairReceipt(1,args[2],pins["gateway.json"],pins["l4.json"],"prepared",
            GatewayCredentialPin:split?pins["gateway.credential"]:null,L4CredentialPin:split?pins["l4.credential"]:null):null;
        if(prior is not null&&prior!=receipt)throw new InvalidDataException("Interrupted paired inventory differs.");
        var staged=new List<(Entry Entry,string Settings,string Pin,string Digest,byte[] Bytes,uint Group)>();
        var created=new List<string>();
        var credentials=new List<(Entry Entry,string Path,byte[] Bytes,uint Group)>();
        try
        {
            // Validate BOTH inputs and ALL destinations before the first write.
            foreach(var role in roles)
            {
                var account=role=="gateway"?Gw:L4;
                var directory=Path.Combine(Root,account,"config");
                var source=role+".json";
                var settings=Path.Combine(directory,AdcManagedPersistenceAuthority.SettingsName);
                var pin=Path.Combine(directory,AdcManagedPersistenceAuthority.PinName);
                var entry=new Entry(source,account+"/config/"+AdcManagedPersistenceAuthority.SettingsName,role,false,16384);
                CheckDestinationParent(entry,settings,allowExisting:prior is not null);
                CheckDestinationParent(entry,pin,allowExisting:prior is not null);
                if(!split||prior is null)AdcManagedPersistenceAuthority.RequireNoUnjournaledCredential(directory);
                if(prior is null&&(Exists(settings+".pair-pending")||Exists(pin+".pair-pending")))
                    throw new InvalidDataException("Unowned pending persistence file.");
                uint group=Windows?0:Gid(account);
                var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(staging,source),
                    "ADC persistence import",16384,requireSingleLink:true);
                var digest=pins[source];
                staged.Add((entry,settings,pin,digest,bytes,group));
                if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes),Convert.FromHexString(digest))||
                    !StrictJsonPropertyNames.HasNoDuplicates(bytes))
                    throw new InvalidDataException("Unapproved persistence input.");
                if(!split)AdcManagedPersistenceAuthority.RequireSupportedSettings(role,bytes);
                else
                {
                    var credentialName=role+".credential";
                    var credentialPath=Path.Combine(directory,AdcManagedPersistenceAuthority.RedisCredentialName);
                    CheckDestinationParent(entry,credentialPath,allowExisting:prior is not null);
                    if(prior is null&&Exists(credentialPath+".pair-pending"))
                        throw new InvalidDataException("Unowned credential staging file.");
                    var secret=PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(staging,credentialName),
                        "ADC role credential",AdcRedisCredentialVerifier.CredentialBytes,requireSingleLink:true);
                    credentials.Add((entry,credentialPath,secret,group));
                    if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(secret),Convert.FromHexString(pins[credentialName])))
                        throw new InvalidDataException("Unapproved role credential.");
                    using var doc=JsonDocument.Parse(bytes);
                    var root=doc.RootElement;
                    AdcRedisCredentialVerifier.Parse(root.GetProperty("redisCredentialSaltBase64").GetString(),
                        root.GetProperty("redisCredentialVerifierBase64").GetString()).Verify(secret);
                }
            }
            if(split && CryptographicOperations.FixedTimeEquals(credentials[0].Bytes,credentials[1].Bytes))
                throw new InvalidDataException("Independent role credentials required.");
            // A retry validates the entire staged inventory and any
            // already published outputs before it changes a destination.
            if(prior is not null)
                foreach(var f in PairFiles(prior))
                    if(Exists(f.Path))
                    {
                        if(Exists(f.Path+".pair-pending"))
                            throw new InvalidDataException("Published and pending authority both present.");
                        VerifyPairFile(f.Entry,f.Group,f.Path,f.Digest);
                    }
            if(receipt is not null&&prior is null)SavePair(receipt,create:true);
            void Create(Entry entry,uint group,string path,byte[] data)
            {
                RequirePersistenceStopped();
                var expected=Convert.ToHexString(SHA256.HashData(data));
                if(paired&&Exists(path))
                {
                    VerifyPairFile(entry,group,path,expected);
                    return;
                }
                CheckDestinationParent(entry,path);
                var destination=path;
                if(paired)
                {
                    path=destination+".pair-pending";
                    // This fixed scratch name was absent before the durable
                    // intent; engine accounts cannot write its directory.
                    if(Exists(path))
                    {
                        // A crash may occur either before or after final
                        // chmod/chown. Accept only these two protected states.
                        using(var pending=Windows
                            ?AdcManagedPersistenceAuthority.OpenWindowsCommissioned(entry.Role,path,pending:true,credential:split)
                            :File.GetUnixFileMode(path)==(UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.GroupRead)
                                ?PrivateKeyFileSecurity.OpenLinuxControllerConfiguration(path,group)
                                :PrivateKeyFileSecurity.OpenPrivateFileRead(path,
                                    "ADC interrupted persistence temporary file",requireSingleLink:true)){}
                        File.Delete(path);
                    }
                    CheckDestinationParent(entry,path);
                }
                var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
                if(!Windows)options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
                using(var output=new FileStream(path,options))
                {
                    if(!paired)created.Add(path);
                    output.Write(data);output.Flush(true);
                }
                if(Windows)
                {
                    var info=new FileInfo(path);
                    var acl=info.GetAccessControl(AccessControlSections.Owner);
                    acl.SetOwner(new SecurityIdentifier("S-1-5-32-544"));
                    info.SetAccessControl(acl);
                }
                else
                {
                    if(Chown(path,0,group)!=0)throw new IOException("Persistence role ownership failed.");
                    File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.GroupRead);
                }
                if(paired)
                {
                    RequirePersistenceStopped();
                    CheckDestinationParent(entry,destination);
                    AdcDurablePublication.Publish(path,destination,overwrite:false);
                    path=destination;
                }
                using var verified=Windows?AdcManagedPersistenceAuthority.OpenWindowsCommissioned(entry.Role,path,credential:split)
                    :PrivateKeyFileSecurity.OpenLinuxControllerConfiguration(path,group);
                if(verified.Length!=data.Length)throw new InvalidDataException("Persistence readback length differs.");
                var actual=new byte[data.Length];
                try
                {
                    verified.ReadExactly(actual);
                    if(verified.ReadByte()!=-1||!CryptographicOperations.FixedTimeEquals(data,actual))
                        throw new InvalidDataException("Persistence readback differs.");
                }
                finally{CryptographicOperations.ZeroMemory(actual);}
            }
            RequirePersistenceStopped();
            bool firstPublication=true;
            foreach(var row in staged)
            {
                Create(row.Entry,row.Group,row.Settings,row.Bytes);
                if(paired&&firstPublication)
                {
                    firstPublication=false;
                    afterFirstPublication?.Invoke();
                }
                Create(row.Entry,row.Group,row.Pin,System.Text.Encoding.ASCII.GetBytes(row.Digest));
            }
            foreach(var credential in credentials)
                Create(credential.Entry,credential.Group,credential.Path,credential.Bytes);
            RequirePersistenceStopped();
            if(receipt is not null)
            {
                foreach(var f in PairFiles(receipt))VerifyPairFile(f.Entry,f.Group,f.Path,f.Digest);
                SavePair(receipt with {State="ready"});
            }
            Console.WriteLine("ADC_MANAGED_PERSISTENCE_IMPORTED_NO_SERVICE_START");
            return 0;
        }
        catch
        {
            foreach(var path in created.AsEnumerable().Reverse())File.Delete(path);
            throw;
        }
        finally
        {
            foreach(var row in staged)CryptographicOperations.ZeroMemory(row.Bytes);
            foreach(var row in credentials)CryptographicOperations.ZeroMemory(row.Bytes);
        }
    }

    [DllImport("libc",EntryPoint="chown",SetLastError=true)]
    private static extern int Chown(string path,uint owner,uint group);
}
