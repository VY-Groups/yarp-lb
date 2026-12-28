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

    // Only an already fenced/stopped native upgrade may call this adapter.
    // Keep commissioned inode ownership and ACLs; a durable archive covers
    // an interruption between writes or a partial write of one file.
    internal void ReplaceForUpgrade(string path,byte[] bytes,int max,Action requireStopped)
    {
        if(bytes.Length<1||bytes.Length>max)throw new InvalidDataException("Upgrade configuration size invalid.");
        requireStopped();Check(path);
        using(var stream=new FileStream(path,FileMode.Open,FileAccess.Write,FileShare.None))
        {
            requireStopped();
            stream.Position=0;stream.Write(bytes);stream.SetLength(bytes.Length);stream.Flush(true);
        }
        requireStopped();
        if(!Read(path,max).AsSpan().SequenceEqual(bytes))
            throw new InvalidDataException("Upgrade configuration readback differs.");
    }

    // Dedicated sanitized health export; never relax the engine-private
    // configuration or licensing directory permissions to share a report.
    private static string SharedHealthPath=>Path.Combine(AdcCommissioningImport.Root,"shared","controller-health.json");
    private static string[] SharedReaders()=>new[]{"GatewayCoreYarp","GatewayCoreL4"}.Select(name=>
        new NTAccount("NT SERVICE",name).Translate(typeof(SecurityIdentifier)).Value).ToArray();
    private static uint SharedGroup()
    {
        var fields=AdcNativeServiceControl.Run("/usr/bin/getent",["group","gateway-adc-read"],TimeSpan.FromSeconds(5)).Trim().Split(':');
        if(fields.Length!=4||!uint.TryParse(fields[2],out var gid)||gid==0)
            throw new InvalidDataException("Missing approved shared read group.");
        return gid;
    }
    private static void CheckSharedWindows(string file)
    {
        var directory=Path.GetDirectoryName(file)!;
        var root=Path.GetDirectoryName(directory)!;
        for(string? current=directory;current is not null;current=Path.GetDirectoryName(current))
            if((File.GetAttributes(current)&FileAttributes.ReparsePoint)!=0)
                throw new InvalidDataException("Linked shared health directory.");
        var allowed=SharedReaders();
        CheckAcl(new DirectoryInfo(root).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner),allowed,true,true);
        CheckAcl(new DirectoryInfo(directory).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner),allowed,true,true);
    }
    internal static byte[] ReadSharedHealth()
    {
        var path=SharedHealthPath;
        FileStream stream;
        if(OperatingSystem.IsWindows())
        {
            CheckSharedWindows(path);
            stream=PrivateKeyFileSecurity.OpenPrivateFileRead(path,"ADC sanitized controller health",requireSingleLink:true);
            try{CheckAcl(stream.GetAccessControl(),SharedReaders(),false,false);}
            catch{stream.Dispose();throw;}
        }
        else stream=PrivateKeyFileSecurity.OpenLinuxManagedConfiguration(path,SharedGroup());
        using(stream)
        {
            if(stream.Length is <1 or >196608)throw new InvalidDataException("Invalid shared health size.");
            var bytes=new byte[(int)stream.Length];
            stream.ReadExactly(bytes);
            if(stream.ReadByte()!=-1)throw new InvalidDataException("Shared health changed during read.");
            return bytes;
        }
    }
    internal void PublishSharedHealth(byte[] bytes)
    {
        if(bytes.Length is <1 or >196608)throw new InvalidDataException("Invalid shared health size.");
        var path=SharedHealthPath;
        var directory=Path.GetDirectoryName(path)!;
        Check(Path.Combine(directory,"manifest.json"));
        uint group=0;
        if(OperatingSystem.IsWindows())CheckSharedWindows(path);
        else
        {
            group=SharedGroup();
            PrivateKeyFileSecurity.ValidateLinuxControllerConfigurationDirectory(directory,group);
        }
        // Private random temporary inode in the protected same directory.
        // Never open or mutate a pre-existing report in place.
        var temporary=Path.Combine(directory,".controller-health-"+Guid.NewGuid().ToString("N"));
        try
        {
            var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
            if(OperatingSystem.IsLinux())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            using(var output=new FileStream(temporary,options))
            {
                output.Write(bytes);output.Flush(true);
            }
            if(OperatingSystem.IsWindows())
            {
                // The parent allows no engine writes. Set the explicit DACL
                // by protected path, not a stream opened without WRITE_DAC.
                var acl=new FileSecurity();
                acl.SetAccessRuleProtection(true,false);
                acl.SetOwner(new SecurityIdentifier("S-1-5-32-544"));
                foreach(var sid in Administrators)
                    acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),FileSystemRights.FullControl,AccessControlType.Allow));
                foreach(var sid in SharedReaders())
                    acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),FileSystemRights.ReadAndExecute,AccessControlType.Allow));
                new FileInfo(temporary).SetAccessControl(acl);
                using var verified=PrivateKeyFileSecurity.OpenPrivateFileRead(temporary,"ADC sanitized health publication",requireSingleLink:true);
                CheckAcl(verified.GetAccessControl(),SharedReaders(),false,true);
            }
            if(OperatingSystem.IsLinux())
            {
                _=AdcNativeServiceControl.Run("/usr/bin/chown",["0:"+group.ToString(System.Globalization.CultureInfo.InvariantCulture),"--",temporary],TimeSpan.FromSeconds(5));
                File.SetUnixFileMode(temporary,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.GroupRead);
                using var verified=PrivateKeyFileSecurity.OpenLinuxControllerConfiguration(temporary,group);
            }
            File.Move(temporary,path,true);
        }
        finally{File.Delete(temporary);}
    }
    internal static byte[] ReadWindowsRoleHealth()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        var path=Path.Combine(AdcCommissioningImport.Root,"l4","state","l4-health.json");
        var directory=Path.GetDirectoryName(path)!;
        var sid=SharedReaders()[1];
        void CheckRole(FileSystemSecurity acl,bool isDirectory)
        {
            if(isDirectory&&!acl.AreAccessRulesProtected)throw new InvalidDataException("Unprotected L4 health directory.");
            if(acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner||
                (!Administrators.Contains(owner.Value)&&owner.Value!=sid))
                throw new InvalidDataException("Unexpected L4 evidence owner.");
            bool found=false;
            foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
            {
                if(rule.AccessControlType!=AccessControlType.Allow)
                    throw new InvalidDataException("Unexpected L4 evidence ACL.");
                if(Administrators.Contains(rule.IdentityReference.Value))continue;
                if(rule.IdentityReference.Value!=sid)throw new InvalidDataException("Unexpected L4 evidence reader.");
                if((rule.PropagationFlags&PropagationFlags.InheritOnly)==0)found=true;
            }
            if(!found)throw new InvalidDataException("L4 evidence role permission missing.");
        }
        for(string? current=directory;current is not null;current=Path.GetDirectoryName(current))
            if((File.GetAttributes(current)&FileAttributes.ReparsePoint)!=0)
                throw new InvalidDataException("Linked L4 evidence path.");
        CheckRole(new DirectoryInfo(directory).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner),true);
        using var stream=PrivateKeyFileSecurity.OpenPrivateFileRead(path,"ADC role-private Windows evidence",requireSingleLink:true);
        CheckRole(stream.GetAccessControl(),false);
        if(stream.Length is <1 or >196608)throw new InvalidDataException("Invalid L4 evidence size.");
        var bytes=new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        if(stream.ReadByte()!=-1)throw new InvalidDataException("L4 evidence changed during read.");
        return bytes;
    }
    internal void Check(string path){using var file=Open(path);}
}
