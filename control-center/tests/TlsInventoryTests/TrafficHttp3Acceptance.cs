using System.Net;
using System.Net.Http;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Logging;

internal static class TrafficHttp3Acceptance
{
    internal static int SelectDualTransportPort(
        Func<(int Port, IDisposable Reservation)> reserveTcp,
        Func<int, IDisposable> reserveUdp,
        int maxAttempts = 32,
        Func<(int Port, IDisposable Reservation)>? reserveUdpCandidate = null,
        Func<int, IDisposable>? reserveTcpAtPort = null)
    {
        ArgumentNullException.ThrowIfNull(reserveTcp);
        ArgumentNullException.ThrowIfNull(reserveUdp);
        if (maxAttempts < 1) throw new ArgumentOutOfRangeException(nameof(maxAttempts));
        // An optional *paired* UDP-first route is required: a UDP ephemeral
        // port can be outside a Windows UDP exclusion range even when every
        // TCP-ephemeral candidate is denied for the UDP listener (WSAEACCES
        // 10013). Alternating both OS allocators avoids silently skipping
        // the real HTTP/3 acceptance or increasing its pass threshold.
        if ((reserveUdpCandidate is null) != (reserveTcpAtPort is null))
            throw new ArgumentException("UDP-first fallback requires both reservation callbacks");

        SocketException? lastFailure = null;
        for (var attempt = 0; attempt < maxAttempts; attempt++)
        {
            var useUdpFirst = reserveUdpCandidate is not null && attempt % 2 == 0;
            var acquireCandidate = useUdpFirst ? reserveUdpCandidate! : reserveTcp;
            var acquireOther = useUdpFirst ? reserveTcpAtPort! : reserveUdp;
            try
            {
                var (port, firstReservation) = acquireCandidate();
                ArgumentNullException.ThrowIfNull(firstReservation);
                using (firstReservation)
                {
                    try
                    {
                        using var secondReservation = acquireOther(port);
                        ArgumentNullException.ThrowIfNull(secondReservation);
                        return port;
                    }
                    catch (SocketException ex) when (ex.SocketErrorCode is
                        SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
                    {
                        lastFailure = ex;
                    }
                }
            }
            catch (SocketException ex) when (ex.SocketErrorCode is
                SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
            {
                lastFailure = ex;
            }
        }

        throw new InvalidOperationException(
            $"Could not reserve a loopback TCP+UDP port after {maxAttempts} attempts.", lastFailure);
    }

    internal static int GetAvailableDualTransportPort()
    {
        static (int Port, IDisposable Reservation) ReserveCandidate(
            SocketType socketType, ProtocolType protocol)
        {
            var socket = new Socket(AddressFamily.InterNetwork, socketType, protocol);
            try
            {
                socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                return (((IPEndPoint)socket.LocalEndPoint!).Port, socket);
            }
            catch { socket.Dispose(); throw; }
        }

        static IDisposable ReserveAtPort(
            SocketType socketType, ProtocolType protocol, int port)
        {
            var socket = new Socket(AddressFamily.InterNetwork, socketType, protocol);
            try
            {
                socket.Bind(new IPEndPoint(IPAddress.Loopback, port));
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }

        return SelectDualTransportPort(
            reserveTcp: () => ReserveCandidate(SocketType.Stream, ProtocolType.Tcp),
            reserveUdp: port => ReserveAtPort(SocketType.Dgram, ProtocolType.Udp, port),
            reserveUdpCandidate: () => ReserveCandidate(SocketType.Dgram, ProtocolType.Udp),
            reserveTcpAtPort: port => ReserveAtPort(SocketType.Stream, ProtocolType.Tcp, port));
    }

    private sealed class TestCertificate : IDisposable
    {
        public X509Certificate2 Certificate { get; }
        private readonly ECDsa signingKey;
        private readonly string? cngUniqueName;
        private readonly CngProvider? cngProvider;

        public TestCertificate(X509Certificate2 certificate, ECDsa signingKey)
        {
            Certificate = certificate;
            this.signingKey = signingKey;
            if (signingKey is ECDsaCng cng)
            {
                cngUniqueName = cng.Key.UniqueName;
                cngProvider = cng.Key.Provider;
            }
        }

        public void Dispose()
        {
            Certificate.Dispose();
            signingKey.Dispose();
            if (!OperatingSystem.IsWindows() || cngUniqueName is null || cngProvider is null) return;
            DeleteWindowsKey(cngUniqueName, cngProvider);
        }

        [SupportedOSPlatform("windows")]
        private static void DeleteWindowsKey(string name, CngProvider provider)
        {
            using var key = CngKey.Open(name, provider, CngKeyOpenOptions.UserKey);
            key.Delete();
        }
    }

    public static async Task RunAsync()
    {
        static void Check(bool condition, string message)
        {
            if (!condition) throw new Exception("FAIL: " + message);
        }

        Check(TrafficHttpProtocols.Parse("1.1") == Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http1,
            "legacy HTTP/1.1 mode remains unchanged");
        Check(TrafficHttpProtocols.Parse("2") == Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http2,
            "legacy HTTP/2 mode remains unchanged");
        Check(TrafficHttpProtocols.Parse("3") == Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http1AndHttp2AndHttp3,
            "HTTP/3 mode retains HTTP/1.1 and HTTP/2 over TCP");
        try
        {
            _ = TrafficHttpProtocols.Parse("invalid");
            throw new Exception("FAIL: invalid listener protocol was accepted");
        }
        catch (InvalidOperationException) { }

        if (!QuicConnection.IsSupported)
        {
            Console.WriteLine("SKIP: real QUIC protocol requests require MsQuic, which is unavailable on this runner; H1/H2/H3 configuration parser checks passed");
            return;
        }

        var key = OperatingSystem.IsWindows()
            ? CreatePersistedWindowsKey()
            : ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var eku = new OidCollection { new("1.3.6.1.5.5.7.3.1") };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(2));
        using var testCertificate = new TestCertificate(certificate, key);

        var builder = WebApplication.CreateBuilder();
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        var port = GetAvailableDualTransportPort();
        int httpPort; do { httpPort=GetAvailableDualTransportPort(); } while(httpPort==port);
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback,httpPort,listen=>listen.Protocols=Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http1);
            options.Listen(IPAddress.Loopback, port, listen =>
        {
            listen.Protocols = TrafficHttpProtocols.Parse("3");
            listen.UseHttps(new HttpsConnectionAdapterOptions
            {
                ServerCertificate = testCertificate.Certificate,
                SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                HandshakeTimeout = TimeSpan.FromSeconds(10)
            });
        });
        });
        await using var app = builder.Build();
        app.MapGet("/protocol", (HttpContext context) => Results.Text(context.Request.Protocol));
        await app.StartAsync();
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                RemoteCertificateValidationCallback = (_, _, _, _) => true
            }
        };
        using var client = new HttpClient(handler);
        var endpoint = new Uri($"https://127.0.0.1:{port}/protocol");

        async Task AssertProtocolAsync(Version version, string expected)
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, endpoint)
            {
                Version = version,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact
            };
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var response = await client.SendAsync(message, timeout.Token);
            var actual = await response.Content.ReadAsStringAsync(timeout.Token);
            Check(response.IsSuccessStatusCode && response.Version == version && actual == expected,
                $"configured listener negotiates {expected}; status={response.StatusCode}, version={response.Version}, body={actual}");
            Check(response.Headers.TryGetValues("Alt-Svc", out var headers) &&
                headers.Any(value => value == $"h3=\":{port}\""),
                $"{expected} response advertises HTTP/3 on the configured TLS port; received={string.Join("|", response.Headers.SelectMany(header => header.Value.Select(value => header.Key + ":" + value)))}");
        }

        await AssertProtocolAsync(HttpVersion.Version11, "HTTP/1.1");
        await AssertProtocolAsync(HttpVersion.Version20, "HTTP/2");
        await AssertProtocolAsync(HttpVersion.Version30, "HTTP/3");
        // Exercise the shipping ADC readiness checker, not merely the
        // existing permissive test client. Trust only the fixture certificate,
        // require normal name/chain verification plus the exact leaf pin.
        var plan=AdcListenerPlan.Create(new(1,[
            new("gateway-http","127.0.0.1",httpPort,"HTTP"),
            new("gateway-https","127.0.0.1",port,"HTTPS3"),
            new("gateway-admin","127.0.0.2",19443,"ADMIN"),
            new("gateway-metrics","127.0.0.2",19444,"METRICS")]));
        byte[] Body(string text)=>System.Text.Encoding.UTF8.GetBytes(text);
        var rows=new AdcProtocolReadiness.Probe[]{
            new("gateway-http","/protocol",[],Body("HTTP/1.1")),
            new("gateway-https","/protocol",[],Body("HTTP/3"),
                Convert.ToHexString(SHA256.HashData(testCertificate.Certificate.RawData)),testCertificate.Certificate)};
        using var adcDeadline=new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var actual=await new AdcProtocolReadiness(rows,TimeSpan.FromSeconds(5),Console.WriteLine).VerifyAsync(plan,adcDeadline.Token);
        Check(actual.GatewayReady,"actual ADC HTTP/3 probe passes with pinned TLS and exact protocol");
        var isolatedPlan=AdcListenerPlan.Create(new(1,[
            new("gateway-http","127.0.0.1",httpPort,"HTTP"),
            new("gateway-https","127.0.0.1",port,"HTTPS3"),
            new("gateway-admin","::1",19443,"ADMIN"),
            new("gateway-metrics","::1",19444,"METRICS")]));
        var isolationChecker=new AdcProtocolReadiness(rows,TimeSpan.FromSeconds(5),Console.WriteLine);
        using(var isolationDeadline=new CancellationTokenSource(TimeSpan.FromSeconds(20)))
            Check(await isolationChecker.VerifyQuicManagementIsolationAsync(isolatedPlan,isolationDeadline.Token),
                "actual QUIC address filter denies management IP between two authenticated h3 handshakes");
        // Deliberately expose a raw h3 listener on the management address
        // at the same numeric UDP port, presenting the original traffic
        // certificate. The production checker must refuse this exposure.
        await using(var exposed=await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint=new IPEndPoint(IPAddress.IPv6Loopback,port),
            ApplicationProtocols=[SslApplicationProtocol.Http3],
            ConnectionOptionsCallback=(_,_,_)=>ValueTask.FromResult(new QuicServerConnectionOptions
            {
                DefaultStreamErrorCode=0x100,DefaultCloseErrorCode=0x100,
                ServerAuthenticationOptions=new SslServerAuthenticationOptions
                {ApplicationProtocols=[SslApplicationProtocol.Http3],ServerCertificate=testCertificate.Certificate}
            })
        }))
        {
            using var exposedDeadline=new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var accepting=exposed.AcceptConnectionAsync(exposedDeadline.Token).AsTask();
            try
            {
                Check(!await isolationChecker.VerifyQuicManagementIsolationAsync(isolatedPlan,exposedDeadline.Token),
                    "real exposed management h3 listener prevents isolation acceptance");
                await using var accepted=await accepting;
                Check(accepted.NegotiatedApplicationProtocol==SslApplicationProtocol.Http3,
                    "negative control received actual management h3 handshake");
            }
            finally
            {
                exposedDeadline.Cancel();
                if(!accepting.IsCompletedSuccessfully)
                    try{await accepting;}catch(OperationCanceledException){}catch(QuicException){}
            }
        }
        rows[1]=rows[1] with{CertificateSha256=new string('A',64)};
        using(var wrongIsolationDeadline=new CancellationTokenSource(TimeSpan.FromSeconds(20)))
            Check(!await new AdcProtocolReadiness(rows,TimeSpan.FromSeconds(5),Console.WriteLine)
                .VerifyQuicManagementIsolationAsync(isolatedPlan,wrongIsolationDeadline.Token),
                "wrong certificate pin cannot establish QUIC isolation");
        var wrong=await new AdcProtocolReadiness(rows,TimeSpan.FromSeconds(5),Console.WriteLine).VerifyAsync(plan,adcDeadline.Token);
        Check(!wrong.GatewayReady,"actual ADC HTTP/3 probe rejects wrong pin");
        Console.WriteLine("ADC_HTTP3_READINESS_ACCEPTANCE_PASS");
        Console.WriteLine("PASS: real TLS listener accepted HTTP/1.1, HTTP/2 and QUIC HTTP/3");
    }

    [SupportedOSPlatform("windows")]
    private static ECDsa CreatePersistedWindowsKey()
    {
        var parameters = new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyUsage = CngKeyUsages.Signing
        };
        var key = CngKey.Create(CngAlgorithm.ECDsaP256, "GatewayCore-HTTP3-" + Guid.NewGuid().ToString("N"), parameters);
        return new ECDsaCng(key);
    }
}
