using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

// Fixed-size, unambiguous IPv4 peer and backend endpoint encoding.
// No mutable cursor, client table, process-random hash or source port.
internal static class L4SourceHash
{
    internal static T[] Rank<T>(IPAddress source, IReadOnlyList<T> candidates,
        Func<T,IPEndPoint> endpoint, Func<T,int> weight)
    {
        if (source.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("IPv4 socket peer required.", nameof(source));
        if (candidates.Count > 16) throw new ArgumentOutOfRangeException(nameof(candidates));
        Span<byte> input = stackalloc byte[10];
        Span<byte> digest = stackalloc byte[32];
        if (!source.TryWriteBytes(input[..4], out var sourceLength) || sourceLength != 4)
            throw new ArgumentException("Invalid IPv4 peer.", nameof(source));
        var rows = new (T Target, double Score, ulong Key)[candidates.Count];
        var unique = new HashSet<ulong>();
        for (int i=0; i<candidates.Count; i++)
        {
            var target = candidates[i];
            var peer = endpoint(target);
            var capacity = weight(target);
            if (peer.AddressFamily != AddressFamily.InterNetwork || peer.Port is < 1 or > 65535 ||
                capacity is < 1 or > 100 ||
                !peer.Address.TryWriteBytes(input[4..8], out var length) || length != 4)
                throw new ArgumentException("Invalid hash backend.");
            BinaryPrimitives.WriteUInt16BigEndian(input[8..], (ushort)peer.Port);
            var key = ((ulong)BinaryPrimitives.ReadUInt32BigEndian(input[4..8]) << 16) | (uint)peer.Port;
            if (!unique.Add(key)) throw new ArgumentException("Duplicate hash backend.");
            SHA256.HashData(input, digest);
            var hash = BinaryPrimitives.ReadUInt64BigEndian(digest);
            var unit = Math.Clamp((hash + 0.5) / 18446744073709551616.0,
                double.Epsilon, Math.BitDecrement(1.0));
            rows[i] = (target, -Math.Log(unit) / capacity, key);
        }
        Array.Sort(rows, static (a,b) =>
        {
            var comparison = a.Score.CompareTo(b.Score);
            return comparison != 0 ? comparison : a.Key.CompareTo(b.Key);
        });
        return rows.Select(row=>row.Target).ToArray();
    }
}
