using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using GatewayCore.Gslb.Contracts;
using Microsoft.Win32.SafeHandles;

// Offline package transaction only. This receipt is NOT a service-start,
// license, migration or deployment authorization. The installer must still
// consume the selected immutable package under its native lifecycle lock.
internal static class PackageSelection
{
    private sealed record Receipt(int Schema, long Generation, string Current,
        string? Previous, string? From, string Action, string TrustSha256);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false
    };
    private static bool IsCommit(string? value) => value is {Length:40} &&
        value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    internal static void Apply(string store, string target, string trust, string expectedCurrent,
        bool rollback, Action<string,string> verify)
    {
        if (!IsCommit(target) || (expectedCurrent != "none" && !IsCommit(expectedCurrent)) ||
            (rollback && expectedCurrent == "none"))
            throw new InvalidDataException("Invalid package selection compare-and-swap.");
        store = Path.GetFullPath(store);
        PackageStage.RequirePrivateDirectory(store, true);
        var lockPath = Path.Combine(store, "release-selection.lock");
        var receiptPath = Path.Combine(store, "release-selection.json");

        void VerifyVersion(string source)
        {
            if (!IsCommit(source)) throw new InvalidDataException("Invalid selected source.");
            var directory = Path.Combine(store, "candidate-" + source);
            PackageStage.VerifyProtectedTree(directory);
            verify(directory, source);
        }

        // Refuse invalid or tampered candidate before creating transaction state.
        VerifyVersion(target);
        if (Path.Exists(lockPath) || new FileInfo(lockPath).LinkTarget is not null)
            PackageStage.VerifyPrivateFile(lockPath);
        else
        {
            var create = Options(FileMode.CreateNew);
            using var fresh = new FileStream(lockPath, create);
            fresh.Flush(true);
        }
        using var gate = new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        PackageStage.RequirePrivateDirectory(store, true);
        Receipt? Read()
        {
            if (!Path.Exists(receiptPath) && new FileInfo(receiptPath).LinkTarget is null) return null;
            PackageStage.VerifyPrivateFile(receiptPath);
            var bytes = PrivateKeyFileSecurity.ReadPrivateFileBytes(receiptPath,
                "ADC package selection receipt", 8192, requireSingleLink: true);
            var r = JsonSerializer.Deserialize<Receipt>(bytes, Json);
            if (r is null || r.Schema != 1 || r.Generation < 1 ||
                !IsCommit(r.Current) || (r.Previous is not null && !IsCommit(r.Previous)) ||
                (r.From is not null && !IsCommit(r.From)) || r.Current == r.Previous ||
                r.TrustSha256 != trust ||
                !(r.Action switch {
                    "install" => r.Generation == 1 && r.Previous is null && r.From is null,
                    "upgrade" => r.Generation > 1 && r.Previous is not null && r.Previous == r.From,
                    "rollback" => r.Generation > 1 && r.Previous is null && r.From is not null && r.From != r.Current,
                    _ => false
                }))
                throw new InvalidDataException("Invalid or differently pinned package selection.");
            return r;
        }

        var prior = Read();
        var from = expectedCurrent == "none" ? null : expectedCurrent;
        var action = rollback ? "rollback" : from is null ? "install" : "upgrade";
        // Lost reply after durable commit: only the same operation is replayable.
        if (prior is not null && prior.Current == target && prior.From == from && prior.Action == action)
        {
            VerifyVersion(prior.Current);
            if (prior.Previous is not null) VerifyVersion(prior.Previous);
            FlushDirectory(store);
            return;
        }
        if (prior?.Current != from || target == from || (rollback && prior?.Previous != target))
            throw new InvalidDataException("Stale package selection or unapproved rollback.");
        if (prior is not null) VerifyVersion(prior.Current);
        VerifyVersion(target);
        var next = new Receipt(1, checked((prior?.Generation ?? 0) + 1), target,
            rollback ? null : from, from, action, trust);
        var temporary = Path.Combine(store, ".selection-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var file = new FileStream(temporary, Options(FileMode.CreateNew)))
            {
                JsonSerializer.Serialize(file, next, Json);
                file.Flush(true);
            }
            PackageStage.VerifyPrivateFile(temporary);
            if (OperatingSystem.IsWindows())
            {
                if (!MoveFileEx(temporary, receiptPath, 0x8u | (prior is null ? 0u : 1u)))
                    throw new IOException("Durable Windows selection failed.", new Win32Exception(Marshal.GetLastWin32Error()));
            }
            else
            {
                File.Move(temporary, receiptPath, overwrite: prior is not null);
                FlushDirectory(store);
            }
            if (Read() != next) throw new InvalidDataException("Package selection readback differs.");
        }
        finally
        {
            // A published receipt is never deleted on ambiguous completion.
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    private static FileStreamOptions Options(FileMode mode)
    {
        var result = new FileStreamOptions {Mode = mode, Access = FileAccess.Write, Share = FileShare.None};
        if (OperatingSystem.IsLinux()) result.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return result;
    }

    internal static void FlushDirectory(string path)
    {
        if (OperatingSystem.IsWindows()) return;
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var fd = Open(path, 0x80000 | 0x10000 | 0x20000, 0);
        if (fd < 0) throw new IOException("Cannot open protected package directory.", new Win32Exception(Marshal.GetLastWin32Error()));
        using var handle = new SafeFileHandle((IntPtr)fd, ownsHandle: true);
        if (Fsync(fd) != 0) throw new IOException("Package directory barrier failed.", new Win32Exception(Marshal.GetLastWin32Error()));
    }

    [DllImport("libc", EntryPoint="open", SetLastError=true)]
    private static extern int Open(string path, int flags, uint mode);
    [DllImport("libc", EntryPoint="fsync", SetLastError=true)]
    private static extern int Fsync(int fd);
    [DllImport("kernel32.dll", EntryPoint="MoveFileExW", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string source,string destination,uint flags);
}
