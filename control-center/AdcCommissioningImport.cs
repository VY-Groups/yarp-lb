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

    private static void CheckDestinationParent(Entry entry,string path)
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
        if(Path.Exists(path)||new FileInfo(path).LinkTarget is not null)
            throw new InvalidDataException("Existing commissioning destination refused.");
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

    // Separate one-shot commissioning operation. Existing bootstrap inventory
    // and its exact signature contract stay unchanged. No service starts,
    // overwrite, rotation or live configuration mutation is performed here.
    internal static int ImportPersistence(string[] args)
    {
        if (args.Length!=3 || args[1] is not ("gateway" or "l4" or "pair") ||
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
        void RequireStopped()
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
        RequireStopped();
        var paired=args[1]=="pair";
        var roles=paired?new[]{"gateway","l4"}:new[]{args[1]};
        var staging=Path.Combine(Root,"controller","persistence-import");
        AdcHostApproval.PrivateDirectory(staging);
        var expected=roles.Select(role=>role+".json").Concat(paired?new[]{"pair.json"}:Array.Empty<string>());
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
            if(!pins.Keys.ToHashSet(StringComparer.Ordinal).SetEquals(roles.Select(role=>role+".json"))||
                pins.Values.Any(pin=>!FleetRolloutJournal.IsDigest(pin)))
                throw new InvalidDataException("Exact paired persistence pins required.");
        }
        else pins=new(StringComparer.Ordinal){{roles[0]+".json",args[2]}};
        var staged=new List<(Entry Entry,string Settings,string Pin,string Digest,byte[] Bytes,uint Group)>();
        var created=new List<string>();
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
                CheckDestinationParent(entry,settings);
                CheckDestinationParent(entry,pin);
                uint group=Windows?0:Gid(account);
                var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(staging,source),
                    "ADC persistence import",16384,requireSingleLink:true);
                var digest=pins[source];
                staged.Add((entry,settings,pin,digest,bytes,group));
                if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes),Convert.FromHexString(digest))||
                    !StrictJsonPropertyNames.HasNoDuplicates(bytes))
                    throw new InvalidDataException("Unapproved persistence input.");
                using(var document=JsonDocument.Parse(bytes))
                    if(document.RootElement.ValueKind!=JsonValueKind.Object)
                        throw new InvalidDataException("Persistence input must be an object.");
            }
            void Create(Entry entry,uint group,string path,byte[] data)
            {
                CheckDestinationParent(entry,path);
                var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
                if(!Windows)options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
                using(var output=new FileStream(path,options))
                {
                    created.Add(path);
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
                using var verified=Windows?AdcManagedPersistenceAuthority.OpenWindowsCommissioned(entry.Role,path)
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
            RequireStopped();
            foreach(var row in staged)
            {
                Create(row.Entry,row.Group,row.Settings,row.Bytes);
                Create(row.Entry,row.Group,row.Pin,System.Text.Encoding.ASCII.GetBytes(row.Digest));
            }
            RequireStopped();
            Console.WriteLine("ADC_MANAGED_PERSISTENCE_IMPORTED_NO_SERVICE_START");
            return 0;
        }
        catch
        {
            foreach(var path in created.AsEnumerable().Reverse())File.Delete(path);
            throw;
        }
        finally{foreach(var row in staged)CryptographicOperations.ZeroMemory(row.Bytes);}
    }

    [DllImport("libc",EntryPoint="chown",SetLastError=true)]
    private static extern int Chown(string path,uint owner,uint group);
}
