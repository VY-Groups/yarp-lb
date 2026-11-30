using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Identity=AdcNativeServiceControl.ProcessIdentity;

/// <summary>Check required explicit listener bindings against the operating
/// system, not against desired config or process name. Native TCP/L4 UDP
/// requires explicit bindings. MsQuic UDP uses kernel wildcard sockets and
/// separately enforces the logical listener address at QUIC admission.</summary>
internal static class AdcSocketOwnership
{
    internal sealed record Binding(IPAddress Address,int Port,bool Udp,bool Owned);
    internal static void Require(Identity identity,IEnumerable<AdcListenerPlan.Entry> entries)
    {
        if(AdcNativeServiceControl.Identify(identity.Pid)!=identity)
            throw new InvalidOperationException("Process changed before socket inspection.");
        var expected=entries.SelectMany(entry=>
        {
            var ip=IPAddress.Parse(entry.Ip);
            return entry.Protocol=="HTTPS3" ? new[]{(entry.Id,ip,entry.Port,false,false),(entry.Id,ip,entry.Port,true,true)} :
                new[]{(entry.Id,ip,entry.Port,entry.Protocol=="UDP",false)};
        }).ToArray();
        if(expected.Length==0) throw new InvalidDataException("No expected engine sockets.");
        var actual=OperatingSystem.IsWindows()?Windows(identity.Pid):Linux(identity.Pid);
        foreach(var (id,ip,port,udp,quic) in expected)
        {
            if(!BindingConfirmed(actual,ip,port,udp,quic))
            {
                var seen=string.Join(", ",actual.Where(x=>x.Port==port&&x.Udp==udp)
                    .Take(12).Select(x=>x.Address+" owned="+x.Owned));
                throw new InvalidOperationException("Expected explicit socket ownership not confirmed: "+id+" "+ip+":"+port+"/"+(udp?"UDP":"TCP")+
                    " pid="+identity.Pid+" observed=["+seen+"]");
            }
        }
        if(AdcNativeServiceControl.Identify(identity.Pid)!=identity)
            throw new InvalidOperationException("Process changed during socket inspection.");
    }
    internal static bool BindingConfirmed(IEnumerable<Binding> actual,IPAddress ip,int port,bool udp,bool quic)
    {
        if(quic)
        {
            if(!udp)return false;
            // MsQuic's documented dual-stack wildcard datapath reserves UDP
            // across addresses. Require every UDP row on this port to be
            // owned by the pinned process, even on non-overlapping IPs.
            // This alone is NOT proof of logical address admission: the
            // native lifecycle also requires exact H3 and negative QUIC probes.
            var all=actual.Where(x=>x.Port==port&&x.Udp).ToArray();
            return all.Length!=0&&all.All(x=>x.Owned)&&
                all.Any(x=>Overlaps(x.Address,ip));
        }
        var overlapping=actual.Where(x=>x.Port==port&&x.Udp==udp&&Overlaps(x.Address,ip)).ToArray();
        return overlapping.Length!=0&&overlapping.All(x=>x.Owned&&Canonical(x.Address).Equals(ip));
    }
    internal static IPAddress Canonical(IPAddress address)=>address.IsIPv4MappedToIPv6?address.MapToIPv4():address;
    private static bool Overlaps(IPAddress observed,IPAddress expected)
    {
        observed=Canonical(observed);
        return observed.Equals(expected)||observed.Equals(IPAddress.IPv6Any)||
            (expected.AddressFamily==AddressFamily.InterNetwork && observed.Equals(IPAddress.Any));
    }
    // IP Helper owner-PID tables are kernel-backed snapshots. Query both
    // address families and all owners, not only the expected process: a
    // foreign or wildcard overlapping socket must still cause refusal.
    private const uint InsufficientBuffer=122;
    private const int MaxTableBytes=16*1024*1024;
    [DllImport("iphlpapi.dll",ExactSpelling=true)]
    private static extern uint GetExtendedTcpTable(IntPtr table,ref uint size,
        [MarshalAs(UnmanagedType.Bool)]bool order,uint family,int tableClass,uint reserved);
    [DllImport("iphlpapi.dll",ExactSpelling=true)]
    private static extern uint GetExtendedUdpTable(IntPtr table,ref uint size,
        [MarshalAs(UnmanagedType.Bool)]bool order,uint family,int tableClass,uint reserved);

    private static Binding[] Windows(int pid)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        var bindings=new List<Binding>();
        foreach(var (udp,v6) in new[]{(false,false),(false,true),(true,false),(true,true)})
        {
            uint family=v6?23u:2u; // AF_INET6 / AF_INET
            uint Query(IntPtr buffer,ref uint size)=>udp?
                GetExtendedUdpTable(buffer,ref size,false,family,1,0): // UDP_TABLE_OWNER_PID
                GetExtendedTcpTable(buffer,ref size,false,family,3,0); // TCP_TABLE_OWNER_PID_LISTENER
            uint size=0;
            var status=Query(IntPtr.Zero,ref size);
            if(status!=InsufficientBuffer)
                throw new InvalidOperationException("Native socket table sizing failed: "+status);
            bool read=false;
            // Bounded growth retries handle real socket churn, never suppress
            // an API failure or treat an incomplete table as readiness.
            for(int attempt=0;attempt<4;attempt++)
            {
                if(size<4||size>MaxTableBytes)
                    throw new InvalidDataException("Native socket table exceeds its size bound.");
                uint capacity=size;
                var buffer=Marshal.AllocHGlobal(checked((int)capacity));
                try
                {
                    status=Query(buffer,ref size);
                    if(status==InsufficientBuffer)continue;
                    if(status!=0)throw new InvalidOperationException("Native socket table query failed: "+status);
                    if(size<4||size>capacity)
                        throw new InvalidDataException("Invalid native socket table length.");
                    var bytes=new byte[checked((int)size)];
                    Marshal.Copy(buffer,bytes,0,bytes.Length);
                    bindings.AddRange(ParseWindowsTable(bytes,udp,v6,pid));
                    read=true;
                    break;
                }
                finally{Marshal.FreeHGlobal(buffer);}
            }
            if(!read)throw new InvalidOperationException("Native socket table changed during bounded inspection.");
        }
        return bindings.ToArray();
    }

    // MIB_TCPROW_OWNER_PID / MIB_TCP6ROW_OWNER_PID and their UDP
    // equivalents contain only DWORDs and fixed byte arrays. Address bytes
    // and the first two port bytes are in network order; scope and PID are
    // native Windows little-endian DWORDs.
    internal static Binding[] ParseWindowsTable(ReadOnlySpan<byte> bytes,bool udp,bool v6,int pid)
    {
        if(bytes.Length<4)throw new InvalidDataException("Missing socket table header.");
        uint count=BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        int stride=v6?(udp?28:56):(udp?12:24);
        if(count>(uint)((bytes.Length-4)/stride))
            throw new InvalidDataException("Truncated socket table.");
        var result=new List<Binding>();
        for(int i=0;i<(int)count;i++)
        {
            var row=bytes.Slice(4+i*stride,stride);
            // Even the listener table must independently report LISTEN (2).
            if(!udp&&BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(v6?48:0,4))!=2)
                throw new InvalidDataException("Non-listening row in TCP listener table.");
            int offset=v6||udp?0:4;
            var address=v6?
                new IPAddress(row.Slice(offset,16),BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(16,4))):
                new IPAddress(row.Slice(offset,4));
            int port=BinaryPrimitives.ReadUInt16BigEndian(row.Slice(v6?20:offset+4,2));
            uint owner=BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(stride-4,4));
            result.Add(new(address,port,udp,owner==(uint)pid));
        }
        return result.ToArray();
    }
    private static Binding[] Linux(int pid)
    {
        if(!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        // /proc/<pid>/net is the process network namespace, not an owner list.
        // Ownership is established separately from that process's fd links.
        string proc="/proc/"+pid.ToString(CultureInfo.InvariantCulture);
        var inodes=new HashSet<string>(StringComparer.Ordinal);
        foreach(var fd in Directory.EnumerateFileSystemEntries(proc+"/fd"))
        {
            var link=new FileInfo(fd).LinkTarget;
            if(link is not null && link.StartsWith("socket:[",StringComparison.Ordinal)&&link.EndsWith(']'))
                inodes.Add(link[8..^1]);
        }
        var rows=new List<Binding>();
        foreach(var (file,udp,v6) in new[]{("tcp",false,false),("tcp6",false,true),("udp",true,false),("udp6",true,true)})
        {
            var table=proc+"/net/"+file;
            if(v6&&!File.Exists(table))continue;
            foreach(var line in File.ReadLines(table).Skip(1))
            {
                var columns=line.Split((char[]?)null,StringSplitOptions.RemoveEmptyEntries);
                if(columns.Length<10)throw new InvalidDataException("Malformed proc socket table.");
                if(!udp&&columns[3]!="0A")continue;
                var local=columns[1].Split(':');
                if(local.Length!=2)throw new InvalidDataException("Malformed proc socket endpoint.");
                var bytes=Convert.FromHexString(local[0]);
                if(bytes.Length!=(v6?16:4))throw new InvalidDataException("Malformed proc socket address.");
                // Linux prints each native 32-bit word in host byte order.
                if(BitConverter.IsLittleEndian)
                    for(int i=0;i<bytes.Length;i+=4)Array.Reverse(bytes,i,4);
                rows.Add(new(new IPAddress(bytes),int.Parse(local[1],NumberStyles.HexNumber,CultureInfo.InvariantCulture),
                    udp,inodes.Contains(columns[9])));
            }
        }
        return rows.ToArray();
    }
}
