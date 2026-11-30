using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

internal static class AdcProtocolReadinessTests
{
    internal static void Run()=>Exercise().GetAwaiter().GetResult();

    private static async Task Exercise()
    {
        static void Must(bool ok,string label)
        {
            if(!ok) throw new Exception("FAIL: "+label);
            Console.WriteLine("PASS: "+label);
        }
        static TcpListener Listen()
        {
            var listener=new TcpListener(IPAddress.Loopback,0);
            listener.Start();
            return listener;
        }
        static int Port(TcpListener listener)=>((IPEndPoint)listener.LocalEndpoint).Port;
        using var http=Listen();
        using var https=Listen();
        using var tcp=Listen();
        using var udp=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token=deadline.Token;
        using var key=RSA.Create(2048);
        var req=new CertificateRequest("CN=ADC test root",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true,false,0,true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign,true));
        using var root=req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1),DateTimeOffset.UtcNow.AddDays(1));
        using var leafKey=RSA.Create(2048);
        var leafReq=new CertificateRequest("CN=127.0.0.1",leafKey,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        var san=new SubjectAlternativeNameBuilder(); san.AddIpAddress(IPAddress.Loopback);
        leafReq.CertificateExtensions.Add(san.Build());
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new Oid("1.3.6.1.5.5.7.3.1")},true));
        using var signedLeaf=leafReq.Create(root,DateTimeOffset.UtcNow.AddMinutes(-1),DateTimeOffset.UtcNow.AddHours(1),[1,2,3,4]);
        using var withKey=signedLeaf.CopyWithPrivateKey(leafKey);
        // Schannel requires a usable certificate key container. Import a
        // disposable PFX rather than passing the generated CNG key directly.
        var pfx=withKey.Export(X509ContentType.Pfx);
        using var leaf=X509CertificateLoader.LoadPkcs12(pfx,null,X509KeyStorageFlags.DefaultKeySet);
        CryptographicOperations.ZeroMemory(pfx);
        var payload=Encoding.ASCII.GetBytes("ready");
        async Task ServeHttp(TcpListener listener,bool tls)
        {
            while(!token.IsCancellationRequested)
            {
                using var client=await listener.AcceptTcpClientAsync(token);
                try
                {
                    using var network=client.GetStream();
                    using var secure=tls?new SslStream(network):null;
                    if(secure is not null)
                        await secure.AuthenticateAsServerAsync(new SslServerAuthenticationOptions{ServerCertificate=leaf},token);
                    Stream stream=secure is null?network:secure;
                    using var reader=new StreamReader(stream,Encoding.ASCII,leaveOpen:true);
                    string? line;
                    do { line=await reader.ReadLineAsync(token); } while(!string.IsNullOrEmpty(line));
                    await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nready"),token);
                }
                catch(Exception e) when(e is IOException or System.Security.Authentication.AuthenticationException)
                { Console.WriteLine("fixture "+(tls?"HTTPS":"HTTP")+": "+e.GetType().Name+" "+e.Message); }
            }
        }
        async Task ServeTcp()
        {
            while(!token.IsCancellationRequested)
            {
                using var client=await tcp.AcceptTcpClientAsync(token);
                try
                {
                    using var stream=client.GetStream();
                    var buf=new byte[5];await stream.ReadExactlyAsync(buf,token);
                    await stream.WriteAsync(buf,token);
                }
                catch(IOException){}
            }
        }
        async Task ServeUdp()
        {
            while(!token.IsCancellationRequested)
            {
                var packet=await udp.ReceiveAsync(token);
                await udp.SendAsync(packet.Buffer.AsMemory(),packet.RemoteEndPoint,token);
            }
        }
        var tasks=new[]{ServeHttp(http,false),ServeHttp(https,true),ServeTcp(),ServeUdp()};
        try
        {
            var plan=AdcListenerPlan.Create(new(1,[
                new("gateway-http","127.0.0.1",Port(http),"HTTP"),
                new("gateway-https","127.0.0.1",Port(https),"HTTPS"),
                new("gateway-admin","127.0.0.2",19443,"ADMIN"),
                new("gateway-metrics","127.0.0.2",19444,"METRICS"),
                new("tcp","127.0.0.1",Port(tcp),"TCP"),
                new("udp","127.0.0.1",((IPEndPoint)udp.Client.LocalEndPoint!).Port,"UDP")]));
            var rows=new AdcProtocolReadiness.Probe[]{
                new("gateway-http","/health",[],payload),
                new("gateway-https","/health",[],payload,Convert.ToHexString(SHA256.HashData(leaf.RawData)),root),
                new("tcp","",payload,payload),
                new("udp","",payload,payload)};
            var probe=new AdcProtocolReadiness(rows,TimeSpan.FromSeconds(3),Console.WriteLine);
            Must(await probe.VerifyAsync(plan,token)==(true,true),"actual HTTP HTTPS TCP UDP application responses verified");
            rows[1]=rows[1] with {CertificateSha256=new string('A',64)};
            Must(await new AdcProtocolReadiness(rows,TimeSpan.FromSeconds(3),Console.WriteLine).VerifyAsync(plan,token)==(false,true),
                "wrong TLS pin prevents gateway readiness");
            rows[1]=rows[1] with {CertificateSha256=Convert.ToHexString(SHA256.HashData(leaf.RawData))};
            rows[3]=rows[3] with {Expected=Encoding.ASCII.GetBytes("wrong")};
            Must(await new AdcProtocolReadiness(rows,TimeSpan.FromSeconds(3),Console.WriteLine).VerifyAsync(plan,token)==(true,false),
                "wrong UDP application response prevents L4 readiness");
            bool missing=false;
            try{new AdcProtocolReadiness(rows.Take(3),TimeSpan.FromSeconds(3)).RequireCoverage(plan);}
            catch(InvalidDataException){missing=true;}
            Must(missing,"missing listener probe rejected");
        }
        finally
        {
            deadline.Cancel();
            try{await Task.WhenAll(tasks);}catch(OperationCanceledException){}
        }
    }
}
