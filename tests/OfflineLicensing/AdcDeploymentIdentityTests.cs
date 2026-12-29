using System.Security.Cryptography;
using System.Text;
using GatewayCore.Gslb.Contracts;
using GatewayCore.Licensing;

internal static class AdcDeploymentIdentityTests
{
    private static string RandomPin() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    private static string Hash(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
    private static void Must(bool condition, string label)
    {
        if (!condition) throw new Exception("FAIL: " + label);
        Console.WriteLine("PASS: " + label);
    }
    private static void Reject(Action action, string label)
    {
        try { action(); }
        catch (Exception e) when (e is CryptographicException or InvalidDataException or IOException or
            UnauthorizedAccessException or ArgumentException or InvalidOperationException or FormatException)
        { Console.WriteLine("PASS: refuses " + label); return; }
        throw new Exception("FAIL: accepted " + label);
    }

    internal static void Run()
    {
        using var controller = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var gateway = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var l4 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string c = AdcDeploymentIdentity.KeyPin(controller), g = AdcDeploymentIdentity.KeyPin(gateway),
            l = AdcDeploymentIdentity.KeyPin(l4), deployment = RandomPin(), challenge = RandomPin();
        var manifest = AdcDeploymentIdentity.CreateApproval(deployment, "node-a", c, g, l);
        var approval = AdcDeploymentIdentity.VerifyApproval(manifest, Hash(manifest));
        foreach (var (role, key) in new[] { ("controller", controller), ("gateway", gateway), ("l4", l4) })
        {
            var proof = approval.CreateRoleProof(role, key, challenge);
            approval.VerifyRoleProof(proof, role, challenge);
            Must(true, "deployment proof for " + role + " without a product license");
            Reject(() => approval.VerifyRoleProof(proof, role, RandomPin()), "different challenge: " + role);
            var signatureEdit = proof.ToArray();
            signatureEdit[^12] = signatureEdit[^12] == (byte)'A' ? (byte)'B' : (byte)'A';
            Reject(() => approval.VerifyRoleProof(signatureEdit, role, challenge), "edited signature: " + role);
        }

        Reject(() => AdcDeploymentIdentity.VerifyApproval(manifest, RandomPin()), "wrong independent digest");
        Reject(() => AdcDeploymentIdentity.CreateApproval(deployment, "node-a", c, c, l), "shared role key");
        Reject(() => AdcDeploymentIdentity.CreateApproval(deployment, "node.a", c, g, l), "ambiguous node delimiter");
        var extra = manifest.Concat(new byte[] { (byte)'.', (byte)'X' }).ToArray();
        Reject(() => AdcDeploymentIdentity.VerifyApproval(extra, Hash(extra)), "extra approval field with matching digest");
        Reject(() => approval.CreateRoleProof("l4", gateway, challenge), "wrong signing role");
        Reject(() => approval.CreateRoleProof("admin", gateway, challenge), "unknown signing role");
        Reject(() => approval.CreateRoleProof("gateway", gateway, "old"), "invalid challenge");
        using var wrongCurve = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Reject(() => AdcDeploymentIdentity.KeyPin(wrongCurve), "non-P256 role key");

        var sameScope = AdcDeploymentIdentity.CreateApproval(deployment, "node-b", c, g, l);
        var otherNode = AdcDeploymentIdentity.VerifyApproval(sameScope, Hash(sameScope));
        Must(otherNode.Scope == approval.Scope && otherNode.ApprovalSha256 != approval.ApprovalSha256,
            "deployment-wide scope with node-specific approval");
        var gatewayProof = approval.CreateRoleProof("gateway", gateway, challenge);
        Reject(() => otherNode.VerifyRoleProof(gatewayProof, "gateway", challenge), "cross-node proof replay");
        var differentScope = AdcDeploymentIdentity.CreateApproval(RandomPin(), "node-a", c, g, l);
        var otherDeployment = AdcDeploymentIdentity.VerifyApproval(differentScope, Hash(differentScope));
        Must(otherDeployment.Scope != approval.Scope, "different deployment scope");
        Reject(() => otherDeployment.VerifyRoleProof(gatewayProof, "gateway", challenge), "cross-scope proof replay");
        Reject(() => approval.VerifyRoleProof(gatewayProof, "l4", challenge), "cross-role proof replay");

        // Exercises the actual shipping store under the test principal. This
        // does NOT represent distinct Linux accounts or virtual SCM accounts.
        var root = Path.Combine(Path.GetTempPath(), "gc-deployment-identity-" + Guid.NewGuid().ToString("N"));
        void Create(string path)
        {
            if (Path.Exists(path) || new DirectoryInfo(path).LinkTarget is not null)
                throw new InvalidOperationException("Existing fixture directory.");
            if (OperatingSystem.IsLinux())
                Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            else Directory.CreateDirectory(path);
        }
        void Validate(string path)
        {
            if (OperatingSystem.IsLinux()) PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(path, "test identity");
            else if (!Directory.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Invalid fixture directory.");
        }
        string RunRole(string role, params string[] args) =>
            AdcDeploymentIdentityFiles.Run(args, role, Path.Combine(root, role), Create, Validate);
        void Stage(string role, byte[] material)
        {
            var path = Path.Combine(root, role, "approval.in");
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (OperatingSystem.IsLinux()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using var file = new FileStream(path, options);
            file.Write(material);
        }

        Create(root);
        try
        {
            const string prefix = "ADC_DEPLOYMENT_KEY_PIN ";
            var pins = new Dictionary<string, string>();
            foreach (var role in new[] { "controller", "gateway", "l4" })
            {
                var result = RunRole(role, "init");
                Must(result.StartsWith(prefix, StringComparison.Ordinal), "protected key initialized: " + role);
                pins.Add(role, result[prefix.Length..]);
                Must(RunRole(role, "key-pin") == result, "protected key survives reopen: " + role);
                Reject(() => RunRole(role, "init"), "silent identity regeneration: " + role);
                Reject(() => RunRole(role, "verify", RandomPin()), "uncommissioned role: " + role);
            }
            manifest = AdcDeploymentIdentity.CreateApproval(deployment, "fixture", pins["controller"], pins["gateway"], pins["l4"]);
            string digest = Hash(manifest);
            approval = AdcDeploymentIdentity.VerifyApproval(manifest, digest);
            foreach (var role in pins.Keys)
            {
                Stage(role, manifest);
                Reject(() => RunRole(role, "import", RandomPin()), "unapproved local import: " + role);
                Must(!File.Exists(Path.Combine(root, role, "approval")), "refusal publishes no approval: " + role);
                Must(RunRole(role, "import", digest) == "ADC_DEPLOYMENT_SCOPE " + approval.Scope, "commissioned role: " + role);
                Must(RunRole(role, "verify", digest) == "ADC_DEPLOYMENT_SCOPE " + approval.Scope, "verified protected approval: " + role);
                Reject(() => RunRole(role, "import", digest), "duplicate approval import: " + role);
                const string proofPrefix = "ADC_DEPLOYMENT_ROLE_PROOF ";
                var proof = RunRole(role, "proof", digest, challenge);
                Must(proof.StartsWith(proofPrefix, StringComparison.Ordinal), "shipping proof output: " + role);
                approval.VerifyRoleProof(Encoding.ASCII.GetBytes(proof[proofPrefix.Length..]), role, challenge);
                Must(Directory.EnumerateFiles(Path.Combine(root, role)).Select(Path.GetFileName)
                    .ToHashSet(StringComparer.Ordinal).SetEquals(new[] { "identity.key", "approval.in", "approval" }),
                    "no licensing state required or created: " + role);
            }

            var reopened = AdcDeploymentIdentityFiles.RequireApprovedIdentity("controller",Path.Combine(root,"controller"),digest,Validate);
            Must(reopened.Scope==approval.Scope&&reopened.Node==approval.Node,"controller independently reopens exact approved identity for quorum");
            Reject(()=>AdcDeploymentIdentityFiles.RequireApprovedIdentity("gateway",Path.Combine(root,"controller"),digest,Validate),
                "quorum identity cannot substitute sibling role");
            var controllerPath = Path.Combine(root, "controller", "approval");
            var replacement = AdcDeploymentIdentity.CreateApproval(deployment, "fixture", pins["gateway"], pins["controller"], pins["l4"]);
            File.WriteAllBytes(controllerPath, replacement);
            Reject(() => RunRole("controller", "verify", digest), "modified stored approval");
            Reject(() => RunRole("controller", "verify", Hash(replacement)), "different role binding even with matching digest");
            if (OperatingSystem.IsLinux())
            {
                File.Delete(controllerPath);
                File.CreateSymbolicLink(controllerPath, Path.Combine(root, "gateway", "approval"));
                Reject(() => RunRole("controller", "verify", digest), "linked stored approval");
                File.Delete(controllerPath);
                File.SetUnixFileMode(Path.Combine(root, "gateway", "identity.key"), UnixFileMode.UserRead |
                    UnixFileMode.UserWrite | UnixFileMode.OtherRead);
                Reject(() => RunRole("gateway", "key-pin"), "non-private role key");
            }
        }
        finally { Directory.Delete(root, true); }
    }
}
