using System.Text.Json;
using System.Text.Json.Serialization;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.Versioning;

/// <summary>
/// Local, protected deployment intent journal. No OS mutation, signature
/// verification, distributed fencing or runtime observation is performed here.
/// The future privileged coordinator must establish those prerequisites.
/// </summary>
internal sealed class AdcDeploymentJournal
{
    internal enum Phase { Prepared, Applying, Verifying, RollingBack, Committed, RolledBack }
    internal sealed record Snapshot(string PlanSha256, string GatewayConfigSha256,
        string L4ConfigSha256, string ApprovedRevision, string ManifestBytesSha256,
        string? GatewayListenerSettingsSha256 = null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? GatewayAuthoritySha256 = null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? L4AuthoritySha256 = null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? GatewayCredentialSha256 = null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? L4CredentialSha256 = null)
    {
        [JsonIgnore] public bool HasPersistence => GatewayAuthoritySha256 is not null && L4AuthoritySha256 is not null;
    }
    internal sealed record Observation(Snapshot Snapshot, bool GatewayReady, bool L4Ready);
    internal sealed record State(int Schema, string Transaction, long Sequence, Phase Phase,
        Snapshot Before, Snapshot After, Observation? Evidence);

    private const int MaxBytes = 16384;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };
    private readonly string directory;
    private readonly string path;
    private readonly string lockPath;

    internal AdcDeploymentJournal(string protectedDirectory)
    {
        if (!Path.IsPathFullyQualified(protectedDirectory) || !Directory.Exists(protectedDirectory))
            throw new InvalidDataException("Existing absolute protected deployment directory required.");
        directory = Path.GetFullPath(protectedDirectory);
        path = Path.Combine(directory, "adc-deployment.json");
        lockPath = Path.Combine(directory, "adc-deployment.lock");
        CheckDirectory();
    }

    private void CheckDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            // Reuse the existing private-state policy, including rejection
            // of reparse ancestors and unapproved inherited/explicit rules.
            WindowsStateProtection.ValidateOfflineKeyRingDirectory(directory);
            ValidateWindowsOwner(new DirectoryInfo(directory).GetAccessControl(AccessControlSections.Owner));
            return;
        }
        if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Deployment directory cannot be a reparse point.");
        if (!OperatingSystem.IsWindows() &&
            (File.GetUnixFileMode(directory) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite |
                UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
            throw new InvalidDataException("Deployment directory must be private.");
    }

    [SupportedOSPlatform("windows")]
    private static void ValidateWindowsOwner(FileSystemSecurity security)
    {
        var owner = security.GetOwner(typeof(SecurityIdentifier));
        if (owner is not SecurityIdentifier sid ||
            !(sid.Equals(WindowsIdentity.GetCurrent().User) ||
              sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
              sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)))
            throw new InvalidDataException("Deployment state has an unapproved Windows owner.");
    }

    [SupportedOSPlatform("windows")]
    private static void ValidateWindowsFile(string path)
    {
        var security = new FileInfo(path).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        ValidateWindowsOwner(security);
        var allowed = new HashSet<SecurityIdentifier>
        {
            WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException("Missing Windows identity."),
            new(WellKnownSidType.LocalSystemSid,null),
            new(WellKnownSidType.BuiltinAdministratorsSid,null)
        };
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true,true,typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow &&
                !allowed.Contains((SecurityIdentifier)rule.IdentityReference))
                throw new InvalidDataException("Deployment file has an unapproved Windows ACL.");
    }

    private static void CheckFile(string file)
    {
        if (new FileInfo(file).LinkTarget is not null)
            throw new InvalidDataException("Deployment state cannot be a symbolic link.");
        if (!Path.Exists(file)) return;
        var attributes = File.GetAttributes(file);
        if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            throw new InvalidDataException("Deployment state must be a regular file.");
        if (OperatingSystem.IsWindows())
        {
            ValidateWindowsFile(file);
            return;
        }
        if (!OperatingSystem.IsWindows() &&
            (File.GetUnixFileMode(file) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite |
                UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
            throw new InvalidDataException("Deployment state must be private.");
    }

    private FileStream Lock()
    {
        CheckDirectory();
        CheckFile(lockPath);
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        var stream = new FileStream(lockPath, options);
        try
        {
            // The directory was validated before creation; verify the
            // security inherited by the newly created file on its handle.
            if (OperatingSystem.IsWindows())
                ValidateWindowsOwner(stream.GetAccessControl());
            return stream;
        }
        catch { stream.Dispose(); throw; }
    }

    private static bool Valid(Snapshot? value) => value is not null &&
        FleetRolloutJournal.IsDigest(value.PlanSha256) && FleetRolloutJournal.IsDigest(value.GatewayConfigSha256) &&
        FleetRolloutJournal.IsDigest(value.L4ConfigSha256) && FleetRolloutJournal.IsDigest(value.ApprovedRevision) &&
        FleetRolloutJournal.IsDigest(value.ManifestBytesSha256) &&
        (value.GatewayListenerSettingsSha256 is null || FleetRolloutJournal.IsDigest(value.GatewayListenerSettingsSha256)) &&
        ((value.GatewayCredentialSha256 is null && value.L4CredentialSha256 is null) ||
         (value.HasPersistence && FleetRolloutJournal.IsDigest(value.GatewayCredentialSha256!) &&
          FleetRolloutJournal.IsDigest(value.L4CredentialSha256!))) &&
        ((value.GatewayAuthoritySha256 is null && value.L4AuthoritySha256 is null) ||
         (value.GatewayListenerSettingsSha256 is not null && value.HasPersistence &&
          FleetRolloutJournal.IsDigest(value.GatewayAuthoritySha256!) &&
          FleetRolloutJournal.IsDigest(value.L4AuthoritySha256!)));
    internal static int SchemaFor(Snapshot value)=>value.HasPersistence?4:value.GatewayListenerSettingsSha256 is null?2:3;
    // Same-socket transactions may update reviewed engine configuration,
    // but must not smuggle a raw manifest or listener-settings replacement
    // under an unchanged normalized plan. Exact no-op remains invalid.
    internal static bool IsReversibleChange(Snapshot before,Snapshot after) =>
        Valid(before) && Valid(after) && SchemaFor(before)==SchemaFor(after) &&
        (before.PlanSha256 != after.PlanSha256 ||
        (before.ManifestBytesSha256 == after.ManifestBytesSha256 &&
         before.GatewayListenerSettingsSha256 == after.GatewayListenerSettingsSha256 &&
         (before.GatewayConfigSha256 != after.GatewayConfigSha256 ||
          before.L4ConfigSha256 != after.L4ConfigSha256 ||
          before.GatewayAuthoritySha256 != after.GatewayAuthoritySha256 ||
          before.L4AuthoritySha256 != after.L4AuthoritySha256 ||
          before.GatewayCredentialSha256 != after.GatewayCredentialSha256 ||
          before.L4CredentialSha256 != after.L4CredentialSha256)));
    // Enrollment only attests an already-running authority-bearing baseline.
    // It cannot change any routing bytes or replace an existing authority.
    internal static bool IsEnrollment(Snapshot before,Snapshot after) =>
        Valid(before)&&Valid(after)&&SchemaFor(before)==3&&SchemaFor(after)==4&&
        before==(after with {GatewayAuthoritySha256=null,L4AuthoritySha256=null});
    private static bool Confirmed(Observation? evidence, Snapshot expected) =>
        evidence is { GatewayReady: true, L4Ready: true } && evidence.Snapshot == expected;
    private static bool Terminal(Phase phase) => phase is Phase.Committed or Phase.RolledBack;

    private static void Validate(State? value)
    {
        if (value is null || value.Schema is not (2 or 3 or 4 or 5) || !FleetRolloutJournal.IsTransaction(value.Transaction) ||
            value.Sequence <= 0 || !Enum.IsDefined(value.Phase) || !Valid(value.Before) || !Valid(value.After) ||
            (value.Schema==5
                ? value.Phase!=Phase.Committed||!IsEnrollment(value.Before,value.After)
                : value.Schema!=SchemaFor(value.Before)||value.Schema!=SchemaFor(value.After)||
                  !IsReversibleChange(value.Before,value.After)) ||
            value.Before.ApprovedRevision != value.After.ApprovedRevision ||
            (value.Phase == Phase.Committed ? !Confirmed(value.Evidence, value.After) :
             value.Phase == Phase.RolledBack ? !Confirmed(value.Evidence, value.Before) : value.Evidence is not null))
            throw new InvalidDataException("Invalid or unresolved deployment journal evidence.");
    }

    private State? ReadLocked()
    {
        CheckFile(path);
        if (!Path.Exists(path)) return null;
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 1 or > MaxBytes) throw new InvalidDataException("Invalid deployment journal size.");
        State? value;
        try { value = JsonSerializer.Deserialize<State>(stream, Json); }
        catch (JsonException ex) { throw new InvalidDataException("Invalid deployment journal JSON.", ex); }
        Validate(value);
        return value;
    }

    internal State? Read()
    {
        using var held = Lock();
        return ReadLocked();
    }

    private void WriteLocked(State state)
    {
        Validate(state);
        CheckFile(path);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(state, Json);
        if (bytes.Length > MaxBytes) throw new InvalidDataException("Deployment journal exceeds size bound.");
        var tmp = Path.Combine(directory, ".adc-deployment-" + Guid.NewGuid().ToString("N"));
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var stream = new FileStream(tmp, options))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            CheckFile(tmp);
            AdcDurablePublication.Publish(tmp, path, overwrite:true);
            CheckFile(path);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }

    // Import only the exact durable release-bound terminal evidence from
    // the upgrade coordinator. Caller holds the host lock and original
    // fence until reconciliation and its remote completion are durable.
    internal static State UpgradeBaseline(AdcUpgradeCoordinator.Receipt receipt)
    {
        var i=receipt.Intent;
        var committed=receipt.Phase==AdcUpgradeCoordinator.Phase.Committed;
        if(receipt.Schema is not (1 or 2)||(receipt.Schema==2&&!FleetRolloutJournal.IsDigest(receipt.DispatchBootIdentity))||receipt.Phase is not (AdcUpgradeCoordinator.Phase.Committed or AdcUpgradeCoordinator.Phase.RolledBack)||
            receipt.Evidence is not {GatewayReady:true,L4Ready:true} observed||
            observed.Source!=(committed?i.TargetSource:i.PreviousSource)||
            observed.Configuration!=(committed?i.After:i.Before)||
            i.PreviousSource==i.TargetSource||
            new[]{i.PreviousSource,i.TargetSource}.Any(s=>s is not {Length:40}||s.Any(c=>c is not (>= 'a' and <= 'f' or >= '0' and <= '9'))))
            throw new InvalidDataException("Exact release-bound terminal upgrade evidence required.");
        AdcUpgradeCoordinator.RequireStablePersistence(i.Before,i.After);
        var schema=SchemaFor(i.Before);
        if(schema!=SchemaFor(i.After))throw new InvalidDataException("Upgrade snapshot schemas differ.");
        var state=new State(schema,i.Transaction,i.Sequence,committed?Phase.Committed:Phase.RolledBack,
            i.Before,i.After,new(observed.Configuration,true,true));
        Validate(state);
        return state;
    }
    internal void ReconcileUpgrade(AdcUpgradeCoordinator.Receipt receipt,Action requireAuthority)
    {
        var next=UpgradeBaseline(receipt);
        using var held=Lock();
        requireAuthority();
        var prior=ReadLocked();
        if(prior==next)return;
        if(prior is not null&&(!Terminal(prior.Phase)||prior.Sequence>=next.Sequence||
            prior.Transaction==next.Transaction||prior.Evidence?.Snapshot!=next.Before))
            throw new InvalidOperationException("Upgrade conflicts with durable deployment history.");
        if(prior is not null)ArchivePrior("adc-pre-upgrade-"+next.Transaction+".json",requireAuthority);
        requireAuthority();
        WriteLocked(next);
        if(ReadLocked()!=next)throw new InvalidDataException("Reconciled upgrade history differs.");
    }

    private void ArchivePrior(string name,Action requireAuthority)
    {
        // Preserve the previous verified journal verbatim as an immutable
        // audit checkpoint before publishing the next baseline. A retry
        // may reuse only the same archived bytes, never overwrite them.
        {
            var history=Path.Combine(directory,name);
            CheckFile(history);
            var bytes=File.ReadAllBytes(path);
            if(Path.Exists(history))
            {
                if(!File.ReadAllBytes(history).AsSpan().SequenceEqual(bytes))
                    throw new InvalidDataException("Prior deployment archive differs.");
            }
            else
            {
                var temp=Path.Combine(directory,".adc-history-"+Guid.NewGuid().ToString("N"));
                try
                {
                    var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
                    if(OperatingSystem.IsLinux())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
                    using(var stream=new FileStream(temp,options)){stream.Write(bytes);stream.Flush(true);}
                    CheckFile(temp);requireAuthority();
                    AdcDurablePublication.Publish(temp,history,overwrite:false);
                    CheckFile(history);
                    if(!File.ReadAllBytes(history).AsSpan().SequenceEqual(bytes))
                        throw new InvalidDataException("Prior deployment archive readback differs.");
                }
                finally{if(File.Exists(temp))File.Delete(temp);}
            }
        }

    }
    // A distinct terminal-only schema preserves the prior record and its
    // sequence; no Applying intent and no service/file mutation is permitted.
    internal State Enroll(string transaction,long sequence,Snapshot before,Snapshot after,
        Observation evidence,Action requireAuthority)
    {
        var next=new State(5,transaction,sequence,Phase.Committed,before,after,evidence);
        Validate(next);
        using var held=Lock();
        requireAuthority();
        var prior=ReadLocked();
        if(prior==next)return next;
        if(prior is null||prior.Schema!=3||!Terminal(prior.Phase)||
           prior.Sequence>=sequence||prior.Transaction==transaction||prior.Evidence?.Snapshot!=before)
            throw new InvalidOperationException("Enrollment requires exact prior terminal four-file history.");
        ArchivePrior("adc-pre-enrollment-"+transaction+".json",requireAuthority);
        requireAuthority();
        WriteLocked(next);
        if(ReadLocked()!=next)throw new InvalidDataException("Enrollment journal readback differs.");
        return next;
    }

    // Begin pins both exact configuration identities and the approved route
    // revision before any side effect. A legacy migration cannot use this path.
    internal State Begin(string transaction, long sequence, AdcListenerPlan current, AdcListenerPlan candidate,
        IEnumerable<string> approvedRouteReferences, Snapshot before, Snapshot after)
    {
        var receipt = candidate.DescribeTransition(current, approvedRouteReferences);
        if (!receipt.RollbackPlanCompatible || !IsReversibleChange(before,after) ||
            receipt.ActivePlanSha256 != before.PlanSha256 || receipt.CandidatePlanSha256 != after.PlanSha256)
            throw new InvalidDataException("Deployment snapshots do not match a reversible listener transition.");
        var next = new State(SchemaFor(before),
            transaction, sequence, Phase.Prepared, before, after, null);
        Validate(next);
        using var held = Lock();
        var previous = ReadLocked();
        if (previous is not null)
        {
            if (!Terminal(previous.Phase) || sequence <= previous.Sequence || transaction == previous.Transaction)
                throw new InvalidOperationException("Unresolved or replayed deployment transaction.");
            var last = previous.Phase == Phase.Committed ? previous.After : previous.Before;
            if (before != last) throw new InvalidOperationException("Deployment baseline differs from last verified state.");
        }
        WriteLocked(next);
        return next;
    }

    // Applying and RollingBack are intent records: persist before dispatch.
    // A restarted coordinator must observe the actual state before deciding
    // how to compensate, never infer that an intent completed.
    internal State Advance(string transaction, long sequence, Phase expected, Phase next, Observation? evidence = null)
    {
        using var held = Lock();
        var current = ReadLocked() ?? throw new InvalidOperationException("No deployment transaction.");
        if (current.Transaction != transaction || current.Sequence != sequence || current.Phase != expected)
            throw new InvalidOperationException("Stale deployment transition.");
        var allowed = (expected, next) switch
        {
            (Phase.Prepared, Phase.Applying) or (Phase.Applying, Phase.Verifying) or
            (Phase.Applying or Phase.Verifying, Phase.RollingBack) or
            (Phase.Verifying, Phase.Committed) or (Phase.RollingBack, Phase.RolledBack) or
            (Phase.Prepared, Phase.RolledBack) => true,
            _ => false
        };
        if (!allowed) throw new InvalidOperationException("Invalid deployment phase transition.");
        if (next == Phase.Committed ? !Confirmed(evidence, current.After) :
            next == Phase.RolledBack ? !Confirmed(evidence, current.Before) : evidence is not null)
            throw new InvalidOperationException("Both engine readiness and exact observed snapshot required for terminal transition.");
        var updated = current with { Phase = next, Evidence = evidence };
        WriteLocked(updated);
        return updated;
    }
}
