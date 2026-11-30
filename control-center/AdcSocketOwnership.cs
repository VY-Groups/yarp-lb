using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Identity=AdcNativeServiceControl.ProcessIdentity;

/// <summary>Check required explicit listener bindings against the operating
/// system, not against desired config or process name. A foreign or wildcard
/// overlapping listener is not accepted. No claim about unrelated extra ports.</summary>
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
            return entry.Protocol=="HTTPS3" ? new[]{(ip,entry.Port,false),(ip,entry.Port,true)} :
                new[]{(ip,entry.Port,entry.Protocol=="UDP")};
        }).ToArray();
        if(expected.Length==0) throw new InvalidDataException("No expected engine sockets.");
        var actual=OperatingSystem.IsWindows()?Windows(identity.Pid):Linux(identity.Pid);
        foreach(var (ip,port,udp) in expected)
        {
            var overlapping=actual.Where(x=>x.Port==port&&x.Udp==udp&&Overlaps(x.Address,ip)).ToArray();
            if(overlapping.Length==0 || overlapping.Any(x=>!x.Owned||!x.Address.Equals(ip)))
                throw new InvalidOperationException("Expected explicit socket ownership not confirmed: "+ip+":"+port+"/"+(udp?"UDP":"TCP"));
        }
        if(AdcNativeServiceControl.Identify(identity.Pid)!=identity)
            throw new InvalidOperationException("Process changed during socket inspection.");
    }
    private static bool Overlaps(IPAddress observed,IPAddress expected)
    {
        if(observed.IsIPv4MappedToIPv6) observed=observed.MapToIPv4();
        return observed.Equals(expected)||observed.Equals(IPAddress.IPv6Any)||
            (expected.AddressFamily==AddressFamily.InterNetwork && observed.Equals(IPAddress.Any));
    }
    private static Binding[] Windows(int pid)
    {
        const string command="$ErrorActionPreference='Stop'; "+
            "$t=@(Get-NetTCPConnection -State Listen | ForEach-Object { [pscustomobject]@{ip=$_.LocalAddress;port=$_.LocalPort;pid=$_.OwningProcess;udp=$false} }); "+
            "$u=@(Get-NetUDPEndpoint | ForEach-Object { [pscustomobject]@{ip=$_.LocalAddress;port=$_.LocalPort;pid=$_.OwningProcess;udp=$true} }); "+
            "ConvertTo-Json -InputObject @($t+$u) -Compress";
        using var json=JsonDocument.Parse(AdcNativeServiceControl.Run(AdcNativeServiceControl.Ps(),
            ["-NoLogo","-NoProfile","-NonInteractive","-Command",command],TimeSpan.FromSeconds(10)));
        return json.RootElement.EnumerateArray().Select(x=>new Binding(IPAddress.Parse(x.GetProperty("ip").GetString()!),
            x.GetProperty("port").GetInt32(),x.GetProperty("udp").GetBoolean(),x.GetProperty("pid").GetInt32()==pid)).ToArray();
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
