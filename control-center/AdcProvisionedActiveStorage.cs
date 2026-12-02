using System.Security.AccessControl;
using System.Security.Principal;
using GatewayCore.Gslb.Contracts;

/// <summary>Explicit schema-2 active configuration layout only. Never use for
/// approvals, grants, candidate snapshots, journals, credentials or backups.</summary>
internal sealed class AdcProvisionedActiveStorage
{
    private readonly Dictionary<string,string[]> readers;
    private readonly Dictionary<string,uint> groups=new(StringComparer.Ordinal);
    private readonly bool windows=OperatingSystem.IsWindows();
    private readonly StringComparer comparer=OperatingSystem.IsWindows()?StringComparer.OrdinalIgnoreCase:StringComparer.Ordinal;

    internal AdcProvisionedActiveStorage(string manifest,string gateway,string l4,string listeners,
        string gatewayPrincipal,string l4Principal,bool gatewayOnly=false)
    {
        string root=OperatingSystem.IsWindows()?Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"GatewayCoreADC"):
            "/var/lib/gatewaycore-adc";
        string gw=OperatingSystem.IsWindows()?"gateway":"gateway-gateway";
        string l=OperatingSystem.IsWindows()?"l4":"gateway-l4";
        var expected=new[]{Path.Combine(root,"shared","manifest.json"),Path.Combine(root,gw,"config","appsettings.json"),
            Path.Combine(root,l,"config","l4.json"),Path.Combine(root,gw,"config","listeners.json")};
        var actual=new[]{manifest,gateway,l4,listeners}.Select(Path.GetFullPath).ToArray();
        if(!actual.SequenceEqual(expected,comparer))
            throw new InvalidDataException("Schema-2 ADC active files must use the provisioned fixed layout.");
        readers=new(comparer)
        {
            [actual[0]]=[gatewayPrincipal,l4Principal],
            [actual[1]]=[gatewayPrincipal],
            [actual[3]]=[gatewayPrincipal]
        };
        if(!gatewayOnly)readers[actual[2]]=[l4Principal];
        if(windows)
        {
            string Sid(string name)=>new NTAccount("NT SERVICE",name).Translate(typeof(SecurityIdentifier)).Value;
            if(gatewayPrincipal!=Sid("GatewayCoreYarp")||l4Principal!=Sid("GatewayCoreL4"))
                throw new InvalidDataException("Provisioned virtual service SIDs required.");
        }
        else
        {
            if(!OperatingSystem.IsLinux())throw new PlatformNotSupportedException();
            string Id(string flag,string name)=>AdcNativeServiceControl.Run("/usr/bin/id",[flag,"--",name],TimeSpan.FromSeconds(5)).Trim();
            uint Group(string name)=>uint.Parse(Id("-g",name),System.Globalization.CultureInfo.InvariantCulture);
            var shared=AdcNativeServiceControl.Run("/usr/bin/getent",["group","gateway-adc-read"],TimeSpan.FromSeconds(5)).Trim().Split(':');
            if(shared.Length!=4||Id("-u",gw)!=gatewayPrincipal||Id("-u",l)!=l4Principal)
                throw new InvalidDataException("Provisioned Linux account mismatch.");
            var sharedGid=uint.Parse(shared[2],System.Globalization.CultureInfo.InvariantCulture);
            var g=Group(gw);var k=Group(l);
            if(g==0||k==0||sharedGid==0||g==k||g==sharedGid||k==sharedGid)
                throw new InvalidDataException("Provisioned groups must be distinct.");
            foreach(var account in new[]{gw,l})
            {
                var membership=Id("-G",account).Split(' ',StringSplitOptions.RemoveEmptyEntries);
                var expectedGroups=new[]{Group(account),sharedGid}.Select(x=>x.ToString(System.Globalization.CultureInfo.InvariantCulture)).ToHashSet();
                if(!membership.ToHashSet().SetEquals(expectedGroups))
                    throw new InvalidDataException("Unexpected provisioned account group membership.");
            }
            groups[actual[0]]=sharedGid;groups[actual[1]]=g;groups[actual[2]]=k;groups[actual[3]]=g;
        }
        foreach(var path in actual)
            if(readers.ContainsKey(path))
                using(Open(path)){}
    }

    private static readonly string[] Administrators=["S-1-5-18","S-1-5-32-544"];
    private static void CheckAcl(FileSystemSecurity acl,string[] allowedReaders,bool directory,bool requireProtected)
    {
        if(requireProtected&&!acl.AreAccessRulesProtected)
            throw new InvalidDataException("Protected ADC directory DACL required.");
        if(acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner||
            !Administrators.Contains(owner.Value))
            throw new InvalidDataException("ADC active storage requires an administrator owner.");
        var observed=new HashSet<string>(StringComparer.Ordinal);
        foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
        {
            var sid=rule.IdentityReference.Value;
            if(rule.AccessControlType!=AccessControlType.Allow)
                throw new InvalidDataException("Unexpected ADC active storage deny rule.");
            if(Administrators.Contains(sid))continue;
            if(!allowedReaders.Contains(sid)||
                (rule.FileSystemRights&~(FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize))!=0||
                (rule.FileSystemRights&FileSystemRights.ReadData)==0||
                (rule.PropagationFlags&PropagationFlags.InheritOnly)!=0)
                throw new InvalidDataException("Unapproved or writable ADC engine ACL.");
            observed.Add(sid);
        }
        if(!observed.SetEquals(allowedReaders))
            throw new InvalidDataException("Missing approved ADC engine reader.");
    }
    private FileStream Open(string path)
    {
        path=Path.GetFullPath(path);
        if(!readers.TryGetValue(path,out var allowed))
            throw new InvalidDataException("Unapproved active configuration path.");
        if(!windows)return PrivateKeyFileSecurity.OpenLinuxControllerConfiguration(path,groups[path]);
        // Refuse all linked ancestors. The commissioned ACLs are immutable
        // to engines; only the trusted local administrators can change them.
        for(string? p=path;p is not null;p=Path.GetDirectoryName(p))
        {
            if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)
                throw new InvalidDataException("Linked ADC configuration path.");
        }
        var parent=Path.GetDirectoryName(path)!;
        var root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"GatewayCoreADC");
        var allReaders=readers.Values.SelectMany(x=>x).Distinct(StringComparer.Ordinal).ToArray();
        CheckAcl(new DirectoryInfo(root).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner),allReaders,true,true);
        var role=Path.GetDirectoryName(parent)!;
        if(!comparer.Equals(root,role))
            CheckAcl(new DirectoryInfo(role).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner),allowed,true,true);
        CheckAcl(new DirectoryInfo(parent).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner),allowed,true,true);
        var stream=PrivateKeyFileSecurity.OpenPrivateFileRead(path,"ADC active configuration",requireSingleLink:true);
        try
        {
            CheckAcl(new FileInfo(path).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner),allowed,false,false);
            return stream;
        }
        catch{stream.Dispose();throw;}
    }
    internal byte[] Read(string path,int max)
    {
        using var stream=Open(path);
        if(stream.Length<1||stream.Length>max)throw new InvalidDataException("ADC active config size invalid.");
        var bytes=new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        if(stream.ReadByte()!=-1)throw new InvalidDataException("ADC config changed while reading.");
        return bytes;
    }
    internal void Check(string path){using var file=Open(path);}
}
