using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Snapshot = AdcDeploymentJournal.Snapshot;
using Observation = AdcDeploymentJournal.Observation;
using State = AdcDeploymentJournal.State;
using Phase = AdcDeploymentJournal.Phase;

/// <summary>Immutable exact-byte input; no file or service mutation.</summary>
internal sealed class AdcDeploymentBundle
{
    private readonly byte[] planBytes, gatewayBytes, l4Bytes;
    private readonly byte[]? gatewayListenerSettingsBytes, gatewayAuthorityBytes, l4AuthorityBytes;
    private readonly byte[]? gatewayCredentialBytes, l4CredentialBytes;
    internal byte[]? GatewayCredentialBytes()=>gatewayCredentialBytes?.ToArray();
    internal byte[]? L4CredentialBytes()=>l4CredentialBytes?.ToArray();
    internal AdcListenerPlan Plan { get; }
    internal Snapshot Identity { get; }
    internal byte[] PlanBytes() => (byte[])planBytes.Clone();
    internal byte[] GatewayBytes() => (byte[])gatewayBytes.Clone();
    internal byte[] L4Bytes() => (byte[])l4Bytes.Clone();
    internal byte[]? GatewayListenerSettingsBytes() => gatewayListenerSettingsBytes is null ? null : (byte[])gatewayListenerSettingsBytes.Clone();
    internal byte[]? GatewayAuthorityBytes() => gatewayAuthorityBytes is null?null:(byte[])gatewayAuthorityBytes.Clone();
    internal byte[]? L4AuthorityBytes() => l4AuthorityBytes is null?null:(byte[])l4AuthorityBytes.Clone();
    private static byte[] Copy(byte[] bytes, int max)
    {
        if (bytes is null || bytes.Length < 1 || bytes.Length > max)
            throw new InvalidDataException("Deployment input exceeds its size bound.");
        return (byte[])bytes.Clone();
    }
    private static string Digest(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));

    internal AdcDeploymentBundle(byte[] plan, byte[] gateway, byte[] l4, string approvedRevision,
        byte[]? gatewayListenerSettings = null, byte[]? gatewayAuthority = null, byte[]? l4Authority = null,
        byte[]? gatewayCredential = null, byte[]? l4Credential = null)
    {
        planBytes = Copy(plan, 65536);
        gatewayBytes = Copy(gateway, 262144);
        l4Bytes = Copy(l4, 262144);
        gatewayListenerSettingsBytes = gatewayListenerSettings is null ? null : Copy(gatewayListenerSettings, 65536);
        if((gatewayAuthority is null)!=(l4Authority is null) ||
            (gatewayAuthority is not null && gatewayListenerSettingsBytes is null))
            throw new InvalidDataException("Both persistence authorities and four routing files are required.");
        byte[]? Authority(byte[]? input)
        {
            if(input is null)return null;
            var copy=Copy(input,16384);
            if(!GatewayCore.Gslb.Contracts.StrictJsonPropertyNames.HasNoDuplicates(copy) ||
                JsonNode.Parse(copy) is not JsonObject)
            {
                CryptographicOperations.ZeroMemory(copy);
                throw new InvalidDataException("Invalid persistence authority document.");
            }
            return copy;
        }
        gatewayAuthorityBytes=Authority(gatewayAuthority);
        l4AuthorityBytes=Authority(l4Authority);
        if ((gatewayCredential is null)!=(l4Credential is null) ||
            (gatewayCredential is not null && gatewayAuthorityBytes is null))
            throw new InvalidDataException("Both credential roles and authorities are required.");
        byte[]? Credential(byte[]? input,byte[]? authority)
        {
            if(input is null)return null;
            var copy=Copy(input,AdcRedisCredentialVerifier.CredentialBytes);
            try
            {
                using var doc=JsonDocument.Parse(authority!);
                var root=doc.RootElement;
                var verifier=AdcRedisCredentialVerifier.Parse(
                    root.GetProperty("redisCredentialSaltBase64").GetString(),
                    root.GetProperty("redisCredentialVerifierBase64").GetString());
                verifier.Verify(copy);
                return copy;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(copy);
                throw new InvalidDataException("Credential does not match its pinned role authority.");
            }
        }
        gatewayCredentialBytes=Credential(gatewayCredential,gatewayAuthorityBytes);
        l4CredentialBytes=Credential(l4Credential,l4AuthorityBytes);
        if(gatewayCredentialBytes is not null && l4CredentialBytes is not null &&
            CryptographicOperations.FixedTimeEquals(gatewayCredentialBytes,l4CredentialBytes))
        {
            CryptographicOperations.ZeroMemory(gatewayCredentialBytes);
            CryptographicOperations.ZeroMemory(l4CredentialBytes);
            throw new InvalidDataException("Independent role credentials are required.");
        }
        if(gatewayListenerSettingsBytes is not null && JsonNode.Parse(gatewayListenerSettingsBytes) is not JsonObject)
            throw new InvalidDataException("Gateway listener settings must be a JSON object.");
        if (!FleetRolloutJournal.IsDigest(approvedRevision))
            throw new InvalidDataException("Invalid approved revision.");
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };
        Plan = AdcListenerPlan.Create(JsonSerializer.Deserialize<AdcListenerPlan.Document>(planBytes, options)
            ?? throw new InvalidDataException("Missing listener manifest."));
        if (JsonNode.Parse(gatewayBytes) is not JsonObject || JsonNode.Parse(l4Bytes) is not JsonObject l4Config)
            throw new InvalidDataException("Both engine configurations must be JSON objects.");
        Plan.RequireL4(l4Config);
        Identity = new Snapshot(Plan.Fingerprint(), Digest(gatewayBytes), Digest(l4Bytes), approvedRevision, Digest(planBytes),
            gatewayListenerSettingsBytes is null ? null : Digest(gatewayListenerSettingsBytes),
            gatewayAuthorityBytes is null?null:Digest(gatewayAuthorityBytes),
            l4AuthorityBytes is null?null:Digest(l4AuthorityBytes),
            gatewayCredentialBytes is null?null:Digest(gatewayCredentialBytes),
            l4CredentialBytes is null?null:Digest(l4CredentialBytes));
    }
}

/// <summary>
/// Separate signing purpose and transaction namespace; binds node, both
/// complete snapshots and exact manifest bytes to the existing V2 envelope.
/// The privileged caller must supply its locally pinned keys and node identity,
/// never values selected by the request.
/// </summary>
internal static class AdcDeploymentAuthorization
{
    private const string Purpose = "gatewaycore-adc-listener-deployment-v1";
    private const string EnrollmentPurpose = "gatewaycore-adc-persistence-history-enrollment-v1";
    private static string PurposeFor(AdcDeploymentBundle before,AdcDeploymentBundle after)=>
        before.Identity.GatewayCredentialSha256 is not null || after.Identity.GatewayCredentialSha256 is not null
            ?"gatewaycore-adc-persistence-split-rotation-v1":
        AdcDeploymentJournal.IsEnrollment(before.Identity,after.Identity)?EnrollmentPurpose:Purpose;
    private static bool ValidNode(string node) => node is not null &&
        Regex.IsMatch(node, @"\A[A-Za-z0-9_-]{1,64}\z");
    private static JsonObject Payload(string node, AdcDeploymentBundle before, AdcDeploymentBundle after) =>
        new() { ["purpose"] = PurposeFor(before,after), ["node"] = node,
            ["before"] = JsonSerializer.SerializeToNode(before.Identity),
            ["after"] = JsonSerializer.SerializeToNode(after.Identity),
            ["beforeManifestBytesSha256"] = Convert.ToHexString(SHA256.HashData(before.PlanBytes())),
            ["afterManifestBytesSha256"] = Convert.ToHexString(SHA256.HashData(after.PlanBytes())) };
    internal static FleetConfigSignature.SignedV2 Sign(string privatePem, string transaction, string node,
        AdcDeploymentBundle before, AdcDeploymentBundle after, long sequence, long expires)
    {
        if (!FleetRolloutJournal.IsTransaction(transaction) || !ValidNode(node))
            throw new InvalidDataException("Invalid deployment identity.");
        return FleetConfigSignature.SignV2(privatePem, PurposeFor(before,after) + ":" + transaction,
            before.Identity.ApprovedRevision, Payload(node,before,after), expires, sequence);
    }
    internal static bool Verify(IReadOnlyDictionary<string,string> trusted, string transaction, string node,
        AdcDeploymentBundle before, AdcDeploymentBundle after, FleetConfigSignature.SignedV2 envelope, long now) =>
        FleetRolloutJournal.IsTransaction(transaction) && ValidNode(node) &&
        before.Identity.ApprovedRevision == after.Identity.ApprovedRevision &&
        FleetConfigSignature.VerifyV2(trusted, PurposeFor(before,after) + ":" + transaction,
            before.Identity.ApprovedRevision, Payload(node,before,after), envelope, now);
}

/// <summary>
/// Trusted host adapter boundary. Lease must exclude other local writers AND
/// establish required fleet/VIP authority for the operation lifetime. All
/// methods must be bounded. Validate must use actual shipping configuration
/// validators; Observe must independently read actual configuration and
/// verify process/socket/application readiness, not echo a desired snapshot.
/// ReplaceAndRestart must stop both engines before changes,
/// restore all three files, start in safe order, and fail on any partial step.
/// No implementation is registered by this increment.
/// </summary>
internal interface IAdcDeploymentRuntime
{
    IDisposable AcquireAuthority();
    void Validate(AdcDeploymentBundle bundle);
    Observation Observe();
    void ReplaceAndRestart(AdcDeploymentBundle bundle);
}

internal sealed class AdcDeploymentCoordinator(AdcDeploymentJournal journal, AdcDeploymentBackupStore backups,
    IAdcDeploymentRuntime runtime, string localNode, IReadOnlyDictionary<string,string> pinnedKeys)
{
    private static bool Ready(Observation value, Snapshot expected) =>
        value is { GatewayReady:true, L4Ready:true } && value.Snapshot == expected;
    private State Move(State state, Phase next, Observation? evidence = null) =>
        journal.Advance(state.Transaction,state.Sequence,state.Phase,next,evidence);

    internal State Enroll(string transaction,AdcDeploymentBundle before,AdcDeploymentBundle after,
        FleetConfigSignature.SignedV2 envelope)
    {
        void Verify()
        {
            if(!AdcDeploymentJournal.IsEnrollment(before.Identity,after.Identity)||
                !AdcDeploymentAuthorization.Verify(pinnedKeys,transaction,localNode,before,after,envelope,
                    DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
                throw new InvalidOperationException("Invalid signed authority history enrollment.");
        }
        Verify();
        using var authority=runtime.AcquireAuthority();
        Verify();
        runtime.Validate(after);
        if(!Ready(runtime.Observe(),after.Identity))
            throw new InvalidOperationException("Actual enrolled authority baseline is not ready.");
        // Reobserve under the journal's final pre-publication fence check.
        return journal.Enroll(transaction,envelope.Sequence,before.Identity,after.Identity,
            runtime.Observe(),()=>
            {
                Verify();
                runtime.Validate(after);
                if(!Ready(runtime.Observe(),after.Identity))
                    throw new InvalidOperationException("Enrollment baseline changed.");
            });
    }

    internal State Deploy(string transaction, AdcDeploymentBundle before, AdcDeploymentBundle after,
        IEnumerable<string> approvedRouteReferences, FleetConfigSignature.SignedV2 envelope)
    {
        if (!AdcDeploymentAuthorization.Verify(pinnedKeys,transaction,localNode,before,after,envelope,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
            throw new InvalidOperationException("Invalid, expired or wrong-target deployment signature.");
        using var authority = runtime.AcquireAuthority();
        // Persist reversible intent immediately under authority. All later
        // pre-dispatch failures use the Prepared-only recovery path.
        var state = journal.Begin(transaction,envelope.Sequence,before.Plan,after.Plan,
            approvedRouteReferences,before.Identity,after.Identity);
        try
        {
            if (!AdcDeploymentAuthorization.Verify(pinnedKeys,transaction,localNode,before,after,envelope,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
                throw new InvalidOperationException("Deployment authorization expired during authority acquisition.");
            runtime.Validate(before);
            runtime.Validate(after);
            if (!Ready(runtime.Observe(),before.Identity))
                throw new InvalidOperationException("Actual deployment baseline is not verified.");
            backups.Store(transaction,envelope.Sequence,before);
            // Read back before any side effects and require identical bytes.
            var backup = backups.Load(transaction,envelope.Sequence,before.Identity);
            if (backup.Identity != before.Identity || !backup.PlanBytes().AsSpan().SequenceEqual(before.PlanBytes()))
                throw new InvalidDataException("Rollback backup identity mismatch.");
            if (!AdcDeploymentAuthorization.Verify(pinnedKeys,transaction,localNode,before,after,envelope,
                    DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
                throw new InvalidOperationException("Deployment authorization expired before dispatch.");
            if (!Ready(runtime.Observe(),before.Identity))
                throw new InvalidOperationException("Deployment baseline changed before dispatch.");
            state = Move(state,Phase.Applying);
            runtime.ReplaceAndRestart(after);
            state = Move(state,Phase.Verifying);
            return Move(state,Phase.Committed,runtime.Observe());
        }
        catch (Exception failure)
        {
            try { RecoverUnderAuthority(transaction,envelope.Sequence); }
            catch (Exception recovery) { throw new AggregateException("Deployment failed; rollback unresolved.",failure,recovery); }
            throw new InvalidOperationException("Deployment failed; inspect journal for verified recovery.",failure);
        }
    }

    // Recovery only compensates a previously persisted intent. It never
    // applies a new candidate or bypasses the runtime's authority requirement.
    internal State Recover(string transaction, long sequence,
        Func<(AdcDeploymentBundle Before,AdcDeploymentBundle After)>? undispatched=null,
        IEnumerable<string>? routeReferences=null)
    {
        using var authority = runtime.AcquireAuthority();
        var previous=journal.Read();
        if(previous is null||previous.Transaction!=transaction||previous.Sequence!=sequence)
        {
            // A crash between the durable acquisition receipt and Begin
            // may leave no exact journal. Never apply or restore files here.
            // The shipping recovery-only policy requires the original fence.
            if(undispatched is null||routeReferences is null||
                (previous is not null &&
                 (previous.Phase is not (Phase.Committed or Phase.RolledBack)||
                  previous.Sequence>=sequence||previous.Transaction==transaction)))
                throw new InvalidOperationException("Missing or conflicting deployment intent.");
            var (before,after)=undispatched();
            runtime.Validate(before);
            var observed=runtime.Observe();
            if(!Ready(observed,before.Identity))
                throw new InvalidOperationException("Undispatched baseline changed; manual investigation required.");
            var prepared=journal.Begin(transaction,sequence,before.Plan,after.Plan,routeReferences,before.Identity,after.Identity);
            return Move(prepared,Phase.RolledBack,observed);
        }
        return RecoverUnderAuthority(transaction,sequence);
    }

    private State RecoverUnderAuthority(string transaction, long sequence)
    {
        var state = journal.Read() ?? throw new InvalidOperationException("No deployment intent.");
        if (state.Transaction != transaction || state.Sequence != sequence)
            throw new InvalidOperationException("Recovery transaction mismatch.");
        if (state.Phase is Phase.Committed or Phase.RolledBack) return state;
        // Prepared means no dispatch was journaled. Do not overwrite external
        // drift in this phase, including a failed initial backup write.
        if (state.Phase == Phase.Prepared)
        {
            var prior = runtime.Observe();
            if (!Ready(prior,state.Before))
                throw new InvalidOperationException("Undispatched baseline changed; manual investigation required.");
            // Record terminal evidence directly from Prepared; otherwise a
            // crash between intent and terminal write could authorize restore.
            return Move(state,Phase.RolledBack,prior);
        }
        if (state.Phase != Phase.RollingBack) state = Move(state,Phase.RollingBack);
        Observation? actual = null;
        try { actual = runtime.Observe(); }
        catch (Exception ex) when (ex is IOException or InvalidDataException or JsonException or
            InvalidOperationException or System.ComponentModel.Win32Exception or
            OperationCanceledException)
        {
            // A failed process/socket/readiness inspection is not evidence of
            // successful restoration. Revalidate the pinned backup and the
            // live authority before any compensation. The native runtime
            // independently asserts authority at validation and every mutation;
            // quorum loss therefore leaves RollingBack unresolved.
        }
        if (actual is not null && Ready(actual,state.Before)) return Move(state,Phase.RolledBack,actual);
        var backup = backups.Load(transaction,sequence,state.Before);
        runtime.Validate(backup);
        runtime.ReplaceAndRestart(backup);
        return Move(state,Phase.RolledBack,runtime.Observe());
    }
}
