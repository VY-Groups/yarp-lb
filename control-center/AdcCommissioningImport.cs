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

    [DllImport("libc",EntryPoint="chown",SetLastError=true)]
    private static extern int Chown(string path,uint owner,uint group);
}
