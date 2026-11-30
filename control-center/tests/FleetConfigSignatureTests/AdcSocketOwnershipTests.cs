using System.Net;
using System.Net.Sockets;

internal static class AdcSocketOwnershipTests
{
    internal static void Run()
    {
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
