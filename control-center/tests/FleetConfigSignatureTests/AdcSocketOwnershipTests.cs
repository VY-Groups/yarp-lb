using System.Net;
using System.Net.Sockets;

internal static class AdcSocketOwnershipTests
{
    internal static void Run()
    {
        // Native table layout regressions run on both platforms, with
        // real OS ownership checks below. Include foreign rows and IPv6.
        static void Layout(bool udp,bool v6)
        {
            int stride=v6?(udp?28:56):(udp?12:24);
            byte[] bytes=new byte[4+2*stride];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes,2);
            for(int i=0;i<2;i++)
            {
                var row=bytes.AsSpan(4+i*stride,stride);
                int offset=v6||udp?0:4;
                (v6?IPAddress.IPv6Loopback:IPAddress.Loopback).GetAddressBytes().AsSpan().CopyTo(row.Slice(offset));
                System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(row.Slice(v6?20:offset+4),443);
                if(!udp)System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(row.Slice(v6?48:0),2);
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(row.Slice(stride-4),(uint)(123+i));
            }
            var result=AdcSocketOwnership.ParseWindowsTable(bytes,udp,v6,123);
            if(result.Length!=2||!result[0].Owned||result[1].Owned||result.Any(x=>x.Port!=443||x.Udp!=udp||
                !x.Address.Equals(v6?IPAddress.IPv6Loopback:IPAddress.Loopback)))
                throw new Exception("FAIL: native owner table layout");
            try
            {
                _=AdcSocketOwnership.ParseWindowsTable(bytes.AsSpan(0,bytes.Length-1),udp,v6,123);
                throw new Exception("FAIL: truncated native owner table accepted");
            }
            catch(InvalidDataException){}
        }
        foreach(bool udpLayout in new[]{false,true})
            foreach(bool v6Layout in new[]{false,true})Layout(udpLayout,v6Layout);
        Console.WriteLine("PASS: native IPv4/IPv6 TCP/UDP owner tables preserve foreign owners and reject truncation");
        if(!AdcSocketOwnership.Canonical(IPAddress.Parse("::ffff:127.0.0.1")).Equals(IPAddress.Loopback)||
            AdcSocketOwnership.Canonical(IPAddress.IPv6Any).Equals(IPAddress.Loopback))
            throw new Exception("FAIL: mapped address canonicalization");
        AdcSocketOwnership.Binding[] quicRows=[new(IPAddress.IPv6Any,443,true,true),new(IPAddress.Any,443,true,true)];
        if(!AdcSocketOwnership.BindingConfirmed(quicRows,IPAddress.Loopback,443,true,true)||
           AdcSocketOwnership.BindingConfirmed(quicRows,IPAddress.Loopback,443,true,false)||
           AdcSocketOwnership.BindingConfirmed(quicRows,IPAddress.Loopback,443,false,true)||
           AdcSocketOwnership.BindingConfirmed([..quicRows,new(IPAddress.Parse("192.0.2.1"),443,true,false)],IPAddress.Loopback,443,true,true)||
           AdcSocketOwnership.BindingConfirmed([],IPAddress.Loopback,443,true,true))
            throw new Exception("FAIL: narrowly scoped MsQuic kernel ownership contract");
        Console.WriteLine("PASS: owned MsQuic datapath only; plain UDP wildcard and any foreign UDP owner refused");
        var identity=AdcNativeServiceControl.Identify(Environment.ProcessId);
        using var tcp=new TcpListener(IPAddress.Loopback,0);
        tcp.Start();
        using var udp=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
        int tp=((IPEndPoint)tcp.LocalEndpoint).Port;
        int up=((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        AdcListenerPlan.Entry[] rows=[new("tcp","127.0.0.1",tp,"TCP"),new("udp","127.0.0.1",up,"UDP")];
        AdcSocketOwnership.Require(identity,rows);
        Console.WriteLine("PASS: real TCP and UDP socket ownership");
        static void Reject(Action action,string name)
        {
            try{action();}
            catch(InvalidOperationException){Console.WriteLine("PASS: "+name);return;}
            throw new Exception("FAIL: "+name);
        }
        Reject(()=>AdcSocketOwnership.Require(identity with {StartUtcTicks=identity.StartUtcTicks+1},rows),
            "stale process identity refused");
        using var wildcard=new TcpListener(IPAddress.Any,0);
        wildcard.Start();
        Reject(()=>AdcSocketOwnership.Require(identity,[new("wildcard","127.0.0.1",((IPEndPoint)wildcard.LocalEndpoint).Port,"TCP")]),
            "wildcard listener cannot satisfy explicit plan");
        tcp.Stop();
        Reject(()=>AdcSocketOwnership.Require(identity,rows),"closed listener refused");
    }
}
