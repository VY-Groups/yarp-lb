using System.Globalization;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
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
        string ApprovedRevision, byte[] Plan, byte[] Gateway, byte[] L4, byte[]? GatewayListenerSettings = null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] byte[]? GatewayAuthority = null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] byte[]? L4Authority = null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] byte[]? GatewayCredential = null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] byte[]? L4Credential = null);
    private static int SchemaFor(AdcDeploymentJournal.Snapshot snapshot)=>AdcDeploymentJournal.SchemaFor(snapshot)-1;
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
        var gatewayAuthority=bundle.GatewayAuthorityBytes();
        var l4Authority=bundle.L4AuthorityBytes();
        var gatewayCredential=bundle.GatewayCredentialBytes();
        var l4Credential=bundle.L4CredentialBytes();
        byte[] bytes;
        try
        {
            bytes = JsonSerializer.SerializeToUtf8Bytes(new Archive(SchemaFor(bundle.Identity),transaction,sequence,
                bundle.Identity.ApprovedRevision,bundle.PlanBytes(),bundle.GatewayBytes(),bundle.L4Bytes(),bundle.GatewayListenerSettingsBytes(),
                gatewayAuthority,l4Authority,gatewayCredential,l4Credential),Json);
        }
        finally
        {
            if(gatewayCredential is not null)System.Security.Cryptography.CryptographicOperations.ZeroMemory(gatewayCredential);
            if(l4Credential is not null)System.Security.Cryptography.CryptographicOperations.ZeroMemory(l4Credential);
            if(gatewayAuthority is not null)System.Security.Cryptography.CryptographicOperations.ZeroMemory(gatewayAuthority);
            if(l4Authority is not null)System.Security.Cryptography.CryptographicOperations.ZeroMemory(l4Authority);
        }
        var temporary = Path.Combine(directory,".adc-backup-"+Guid.NewGuid().ToString("N"));
        try
        {
            if (bytes.Length > MaximumArchiveBytes) throw new InvalidDataException("Rollback archive exceeds bound.");
            var options = new FileStreamOptions { Mode=FileMode.CreateNew, Access=FileAccess.Write, Share=FileShare.None };
            if (OperatingSystem.IsLinux()) options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            using (var stream=new FileStream(temporary,options))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk:true);
            }
            // No overwrite: even an interrupted transaction retains its original backup.
            CheckDirectory();
            AdcDurablePublication.Publish(temporary,path,overwrite:false);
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
            if(!StrictJsonPropertyNames.HasNoDuplicates(bytes))throw new InvalidDataException("Ambiguous rollback archive.");
            var row=JsonSerializer.Deserialize<Archive>(bytes,Json);
            if(row is null)throw new InvalidDataException("Missing rollback archive.");
            try
            {
                if(row.Schema!=SchemaFor(expected)||row.Transaction!=transaction||row.Sequence!=sequence||
                   row.ApprovedRevision!=expected.ApprovedRevision)
                    throw new InvalidDataException("Rollback archive transaction or revision mismatch.");
                var bundle=new AdcDeploymentBundle(row.Plan,row.Gateway,row.L4,row.ApprovedRevision,row.GatewayListenerSettings,
                    row.GatewayAuthority,row.L4Authority,row.GatewayCredential,row.L4Credential);
                if (bundle.Identity!=expected)
                    throw new InvalidDataException("Rollback archive exact-byte identity mismatch.");
                return bundle;
            }
            finally
            {
                if(row.GatewayCredential is not null)System.Security.Cryptography.CryptographicOperations.ZeroMemory(row.GatewayCredential);
                if(row.L4Credential is not null)System.Security.Cryptography.CryptographicOperations.ZeroMemory(row.L4Credential);
                if(row.GatewayAuthority is not null)System.Security.Cryptography.CryptographicOperations.ZeroMemory(row.GatewayAuthority);
                if(row.L4Authority is not null)System.Security.Cryptography.CryptographicOperations.ZeroMemory(row.L4Authority);
            }
        }
        catch (JsonException ex) { throw new InvalidDataException("Invalid rollback archive JSON.",ex); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
    }
}

/// <summary>Publish already disk-flushed private files within a provisioned
/// directory. An unsuccessful metadata barrier is an unresolved write, not
/// success. Never remove an already-published archive on barrier failure.</summary>
internal static class AdcDurablePublication
{
    private const int OpenDirectoryFlags=0x80000|0x10000|0x20000; // CLOEXEC|DIRECTORY|NOFOLLOW
    private const uint MoveWriteThrough=0x8, MoveReplaceExisting=0x1;
    [DllImport("libc",EntryPoint="open",SetLastError=true)]
    private static extern int OpenDirectory(string path,int flags,uint mode);
    [DllImport("libc",EntryPoint="fsync",SetLastError=true)]
    private static extern int Fsync(int fd);
    [DllImport("kernel32.dll",EntryPoint="MoveFileExW",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string source,string destination,uint flags);

    internal static void Publish(string source,string destination,bool overwrite)
    {
        string parent=Path.GetDirectoryName(Path.GetFullPath(destination))!;
        if(!string.Equals(parent,Path.GetDirectoryName(Path.GetFullPath(source)),
            OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))
            throw new InvalidDataException("Durable publication requires the same containing directory.");
        if(OperatingSystem.IsWindows())
        {
            // Same-volume move only; COPY_ALLOWED is deliberately absent.
            // Require write-through and preserve the no-replace archive rule.
            if(!MoveFileEx(source,destination,MoveWriteThrough|(overwrite?MoveReplaceExisting:0u)))
                throw new IOException("Windows durable publication failed.",new Win32Exception(Marshal.GetLastWin32Error()));
            return;
        }
        if(!OperatingSystem.IsLinux())throw new PlatformNotSupportedException();
        int fd=OpenDirectory(parent,OpenDirectoryFlags,0);
        if(fd<0)throw new IOException("Cannot open publication directory.",new Win32Exception(Marshal.GetLastWin32Error()));
        using var handle=new SafeFileHandle((IntPtr)fd,ownsHandle:true);
        File.Move(source,destination,overwrite);
        // fsync the containing directory after rename/link publication.
        // Failure propagates before any caller can advance deployment intent.
        if(Fsync(fd)!=0)
            throw new IOException("Publication directory fsync failed.",new Win32Exception(Marshal.GetLastWin32Error()));
    }
}
