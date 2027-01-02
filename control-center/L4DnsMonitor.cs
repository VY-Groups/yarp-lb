using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

// A bounded opt-in authoritative DNS check, not a general recursive resolver.
// Shared by the signed configuration validator and the native engine.
internal sealed class L4DnsMonitor
{
    private readonly byte[] question;
    private readonly byte[] expectedAddress;
    private readonly ushort answerType;

    private L4DnsMonitor(string name, IPAddress address)
    {
        expectedAddress = address.GetAddressBytes();
        answerType = address.AddressFamily == AddressFamily.InterNetwork ? (ushort)1 : (ushort)28;
        var labels = name.Split('.');
        using var wire = new MemoryStream();
        foreach (var label in labels)
        {
            wire.WriteByte((byte)label.Length);
            wire.Write(Encoding.ASCII.GetBytes(label));
        }
        wire.WriteByte(0);
        wire.WriteByte(0);
        wire.WriteByte((byte)answerType);
        wire.WriteByte(0);
        wire.WriteByte(1);
        question = wire.ToArray();
    }

    internal static bool TryCreate(JsonNode? node, out L4DnsMonitor? monitor)
    {
        monitor = null;
        if (node is not JsonObject row || row.Count != 2 ||
            row["Name"] is not JsonValue nameValue || !nameValue.TryGetValue<string>(out var name) ||
            row["ExpectedAddress"] is not JsonValue addressValue || !addressValue.TryGetValue<string>(out var addressText) ||
            string.IsNullOrEmpty(name) || name.Length > 253 || string.IsNullOrEmpty(addressText) ||
            !IPAddress.TryParse(addressText, out var address) || addressText != address.ToString() ||
            address.IsIPv4MappedToIPv6 || (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0))
            return false;
        var labels = name.Split('.');
        if (labels.Any(label => label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-' ||
            label.Any(c => c is not (>= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-'))))
            return false;
        monitor = new L4DnsMonitor(name, address);
        return true;
    }

    internal byte[] CreateQuery()
    {
        var query = new byte[12 + question.Length];
        BinaryPrimitives.WriteUInt16BigEndian(query, (ushort)RandomNumberGenerator.GetInt32(65536));
        // RD=0: never request recursive resolution.
        query[5] = 1;
        question.CopyTo(query, 12);
        return query;
    }

    internal bool Matches(ReadOnlySpan<byte> request, ReadOnlySpan<byte> response)
    {
        if (request.Length != 12 + question.Length || response.Length is < 12 or > 512 ||
            !response[..2].SequenceEqual(request[..2]))
            return false;
        var flags = BinaryPrimitives.ReadUInt16BigEndian(response[2..]);
        // QR and AA required, opcode/TC/RD/Z/RCODE zero. RA, AD and CD may be set.
        if ((flags & 0xff4f) != 0x8400 || response[4] != 0 || response[5] != 1)
            return false;
        int answers = BinaryPrimitives.ReadUInt16BigEndian(response[6..]);
        // Deliberately support only direct authoritative answers, no CNAME,
        // authority or additional records. Unsupported shapes fail closed.
        if (answers is < 1 or > 16 || response[8..12].IndexOfAnyExcept((byte)0) >= 0 ||
            response.Length < request.Length || !response.Slice(12, question.Length).SequenceEqual(question))
            return false;
        int cursor = request.Length;
        var found = false;
        var owner = question.AsSpan(0, question.Length - 4);
        for (int i = 0; i < answers; i++)
        {
            if (response.Length - cursor < 2) return false;
            if (response[cursor] == 0xc0 && response[cursor + 1] == 12) cursor += 2;
            else if (response.Length - cursor >= owner.Length && response.Slice(cursor, owner.Length).SequenceEqual(owner))
                cursor += owner.Length;
            else return false;
            if (response.Length - cursor < 10) return false;
            var type = BinaryPrimitives.ReadUInt16BigEndian(response[cursor..]);
            var klass = BinaryPrimitives.ReadUInt16BigEndian(response[(cursor + 2)..]);
            var length = BinaryPrimitives.ReadUInt16BigEndian(response[(cursor + 8)..]);
            cursor += 10;
            if (type != answerType || klass != 1 || length != expectedAddress.Length || response.Length - cursor < length)
                return false;
            found |= response.Slice(cursor, length).SequenceEqual(expectedAddress);
            cursor += length;
        }
        return found && cursor == response.Length;
    }
}
