using System.Security.Cryptography;
using System.Text;
using GatewayCore.Gslb.Contracts;
using GatewayCore.Licensing;

// Local CLI only; callers enforce the fixed controller or service principal
// and validate its private directory/DACL. Never read an arbitrary input path.
internal static class AdcDeploymentIdentityFiles
{
    internal static string Run(string[] args, string role, string directory, Action<string> createPrivate,
        Action<string> validatePrivate)
    {
        byte[] Read(string name, int maximum)
        {
            validatePrivate(directory);
            return PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(directory, name),
                "ADC deployment identity", maximum, requireSingleLink: true);
        }
        void Write(string name, byte[] bytes)
        {
            validatePrivate(directory);
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (OperatingSystem.IsLinux()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var stream = new FileStream(Path.Combine(directory, name), options))
            {
                stream.Write(bytes);
                stream.Flush(true);
            }
            validatePrivate(directory);
        }
        if (args is ["init"])
        {
            // No silent regeneration: even an interrupted generation leaves
            // an existing directory requiring explicit operator recovery.
            createPrivate(directory);
            var bytes = AdcDeploymentIdentity.CreateProtectedKey();
            try { Write("identity.key", bytes); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        else if (args is not (["key-pin"] or ["import", _] or ["verify", _] or ["proof", _, _]))
            throw new InvalidDataException("Unsupported ADC deployment identity operation.");

        var protectedKey = Read("identity.key", 16384);
        using var key = Open(protectedKey);
        if (args is ["init"] or ["key-pin"])
            return "ADC_DEPLOYMENT_KEY_PIN " + AdcDeploymentIdentity.KeyPin(key);
        var approval = Read(args[0] == "import" ? "approval.in" : "approval", AdcDeploymentIdentity.MaxApprovalBytes);
        var identity = AdcDeploymentIdentity.VerifyApproval(approval, args[1]);
        identity.RequireRole(role, key);
        if (args[0] == "import") Write("approval", approval);
        if (args is ["proof", _, var challenge])
            return "ADC_DEPLOYMENT_ROLE_PROOF " + Encoding.ASCII.GetString(identity.CreateRoleProof(role, key, challenge));
        return "ADC_DEPLOYMENT_SCOPE " + identity.Scope;
    }

    // Reopen the permanent principal's approved identity for a new
    // controller operation. Nothing here opens the legacy license store.
    internal static AdcDeploymentIdentity RequireApprovedIdentity(string role, string directory,
        string expectedSha256, Action<string> validatePrivate)
    {
        validatePrivate(directory);
        using var key = Open(PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(directory, "identity.key"),
            "ADC deployment identity", 16384, requireSingleLink: true));
        var bytes = PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(directory, "approval"),
            "ADC deployment approval", AdcDeploymentIdentity.MaxApprovalBytes, requireSingleLink: true);
        var identity = AdcDeploymentIdentity.VerifyApproval(bytes, expectedSha256);
        identity.RequireRole(role, key);
        return identity;
    }

    private static ECDsa Open(byte[] protectedKey)
    {
        try { return AdcDeploymentIdentity.OpenProtectedKey(protectedKey); }
        finally { CryptographicOperations.ZeroMemory(protectedKey); }
    }
}
