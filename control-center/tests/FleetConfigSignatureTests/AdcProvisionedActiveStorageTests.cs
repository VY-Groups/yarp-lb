using System.Security.AccessControl;
using System.Security.Principal;

internal static class AdcProvisionedActiveStorageTests
{
    internal static void Run()
    {
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted")
            throw new InvalidOperationException("Disposable hosted provisioning test only.");
        var windows=OperatingSystem.IsWindows();
        var root=windows?Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"GatewayCoreADC"):
            "/var/lib/gatewaycore-adc";
        var gw=windows?"gateway":"gateway-gateway";var l4=windows?"l4":"gateway-l4";
        string Id(string account)=>windows?new NTAccount("NT SERVICE",account).Translate(typeof(SecurityIdentifier)).Value:
            AdcNativeServiceControl.Run("/usr/bin/id",["-u","--",account],TimeSpan.FromSeconds(5)).Trim();
        var manifest=Path.Combine(root,"shared","manifest.json");
        var gateway=Path.Combine(root,gw,"config","appsettings.json");
        var l=Path.Combine(root,l4,"config","l4.json");
        var settings=Path.Combine(root,gw,"config","listeners.json");
        var gId=Id(windows?"GatewayCoreYarp":gw);var lId=Id(windows?"GatewayCoreL4":l4);
        foreach(var path in new[]{manifest,gateway,l,settings})
            if(!File.Exists(path))throw new Exception("Fixture must provision four files first.");
        AdcProvisionedActiveStorage Open()=>new(manifest,gateway,l,settings,gId,lId);
        AdcProvisionedActiveStorage GatewayOnly()=>new(manifest,gateway,l,settings,gId,lId,gatewayOnly:true);
        static void Reject(Action action)
        {
            try{action();}catch(InvalidDataException){return;}
            throw new Exception("FAIL: unsafe provisioned active storage accepted.");
        }
        var storage=Open();
        foreach(var path in new[]{manifest,gateway,l,settings})
            if(!storage.Read(path,4096).AsSpan().SequenceEqual(File.ReadAllBytes(path)))
                throw new Exception("FAIL: provisioned storage read differs.");
        var gatewayStorage=GatewayOnly();
        foreach(var path in new[]{manifest,gateway,settings})
            if(!gatewayStorage.Read(path,4096).AsSpan().SequenceEqual(File.ReadAllBytes(path)))
                throw new Exception("FAIL: Gateway-only provisioned storage read differs.");
        Reject(()=>gatewayStorage.Read(l,4096));
        Reject(()=>storage.Read(Path.Combine(root,"controller","secrets","grant"),4096));
        Reject(()=>storage.Read(manifest,1));
        if(windows)
        {
            var info=new FileInfo(gateway);
            var acl=info.GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner);
            var originalOwner=acl.GetOwner(typeof(SecurityIdentifier));
            // Keep the binary descriptor because SDDL text does not preserve
            // DACL control flags such as auto-inheritance.
            var originalDescriptor=acl.GetSecurityDescriptorBinaryForm();
            var injected=new FileSystemAccessRule(new SecurityIdentifier(lId),FileSystemRights.ReadAndExecute,AccessControlType.Allow);
            acl.AddAccessRule(injected);
            info.SetAccessControl(acl);
            try{Reject(()=>Open());Reject(()=>GatewayOnly());}
            finally
            {
                // Restore the complete saved DACL, not a rule object whose
                // mask/inheritance flags may have been normalized by Windows.
                // Setting the descriptor marks the Access section modified.
                var restore=new FileSecurity();
                restore.SetSecurityDescriptorBinaryForm(originalDescriptor,AccessControlSections.Access);
                info.SetAccessControl(restore);
                var observed=info.GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner);
                var before=new RawSecurityDescriptor(originalDescriptor,0);
                var after=new RawSecurityDescriptor(observed.GetSecurityDescriptorBinaryForm(),0);
                var mask=~ControlFlags.DiscretionaryAclAutoInherited;
                static byte[] AclBytes(RawAcl value)
                {
                    var bytes=new byte[value.BinaryLength];value.GetBinaryForm(bytes,0);return bytes;
                }
                if((before.ControlFlags&mask)!=(after.ControlFlags&mask)||
                    before.DiscretionaryAcl is null||after.DiscretionaryAcl is null||
                    !AclBytes(before.DiscretionaryAcl).AsSpan().SequenceEqual(AclBytes(after.DiscretionaryAcl))||
                    !Equals(originalOwner,observed.GetOwner(typeof(SecurityIdentifier))))
                    throw new InvalidOperationException("Original Windows DACL or owner was not restored.");
            }
        }
        else
        {
            var mode=File.GetUnixFileMode(gateway);
            File.SetUnixFileMode(gateway,mode|UnixFileMode.GroupWrite);
            try{Reject(()=>Open());Reject(()=>GatewayOnly());}finally{File.SetUnixFileMode(gateway,mode);}
        }
        _=Open();
        Console.WriteLine("PASS: actual provisioned active configuration reads and cross-role/writable file refusal");
    }
}
