using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using GatewayCore.Gslb.Contracts;

/// <summary>Immutable transaction-scoped rollback archive in pre-provisioned private state.
/// Does not modify active service paths. All callers must hold deployment authority.</summary>
internal sealed class AdcDeploymentBackupStore
{
    private const int MaximumArchiveBytes = 1024 * 1024;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };
    private sealed record Archive(int Schema, string Transaction, long Sequence,
        string ApprovedRevision, byte[] Plan, byte[] Gateway, byte[] L4, byte[]? GatewayListenerSettings = null);
    private readonly string directory;

    internal AdcDeploymentBackupStore(string protectedDirectory)
    {
        if (!Path.IsPathFullyQualified(protectedDirectory) || !Directory.Exists(protectedDirectory))
            throw new InvalidDataException("Existing absolute protected backup directory required.");
        directory = Path.GetFullPath(protectedDirectory);
        CheckDirectory();
    }

    private void CheckDirectory()
    {
        if (OperatingSystem.IsWindows()) WindowsStateProtection.ValidateOfflineKeyRingDirectory(directory);
        else if (OperatingSystem.IsLinux()) PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(directory,"ADC rollback");
        else throw new PlatformNotSupportedException("ADC rollback store requires Windows or Linux.");
    }
    private string PathFor(string transaction, long sequence)
    {
        if (!FleetRolloutJournal.IsTransaction(transaction) || sequence <= 0)
            throw new InvalidDataException("Invalid rollback archive identity.");
        return Path.Combine(directory,transaction+"-"+sequence.ToString(CultureInfo.InvariantCulture)+".json");
    }

    internal void Store(string transaction, long sequence, AdcDeploymentBundle bundle)
    {
        CheckDirectory();
        var path = PathFor(transaction,sequence);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new Archive(bundle.Identity.GatewayListenerSettingsSha256 is null?1:2,transaction,sequence,
            bundle.Identity.ApprovedRevision,bundle.PlanBytes(),bundle.GatewayBytes(),bundle.L4Bytes(),bundle.GatewayListenerSettingsBytes()),Json);
        if (bytes.Length > MaximumArchiveBytes) throw new InvalidDataException("Rollback archive exceeds bound.");
        var temporary = Path.Combine(directory,".adc-backup-"+Guid.NewGuid().ToString("N"));
        try
        {
            var options = new FileStreamOptions { Mode=FileMode.CreateNew, Access=FileAccess.Write, Share=FileShare.None };
            if (OperatingSystem.IsLinux()) options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            using (var stream=new FileStream(temporary,options))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk:true);
            }
            // No overwrite: even an interrupted transaction retains its original backup.
            CheckDirectory();
            File.Move(temporary,path,overwrite:false);
            _ = Load(transaction,sequence,bundle.Identity);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
        }
    }

    // The expected snapshot MUST come from the durable, verified intent, not
    // the archive. Recompute all digests from the actual bounded bytes read.
    internal AdcDeploymentBundle Load(string transaction,long sequence,AdcDeploymentJournal.Snapshot expected)
    {
        CheckDirectory();
        var path = PathFor(transaction,sequence);
        var bytes = PrivateKeyFileSecurity.ReadPrivateFileBytes(path,"ADC rollback archive",MaximumArchiveBytes,requireSingleLink:true);
        try
        {
            var row=JsonSerializer.Deserialize<Archive>(bytes,Json);
            if (row is null || row.Schema!=(expected.GatewayListenerSettingsSha256 is null?1:2) || row.Transaction!=transaction || row.Sequence!=sequence ||
                row.ApprovedRevision!=expected.ApprovedRevision)
                throw new InvalidDataException("Rollback archive transaction or revision mismatch.");
            var bundle=new AdcDeploymentBundle(row.Plan,row.Gateway,row.L4,row.ApprovedRevision,row.GatewayListenerSettings);
            if (bundle.Identity!=expected)
                throw new InvalidDataException("Rollback archive exact-byte identity mismatch.");
            return bundle;
        }
        catch (JsonException ex) { throw new InvalidDataException("Invalid rollback archive JSON.",ex); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
    }
}
