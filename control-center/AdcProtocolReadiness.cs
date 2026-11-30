using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

/// <summary>
/// Locally provisioned, non-mutating application checks. An exact probe must
/// exist for each data-plane listener. Socket reachability alone is not readiness.
/// Service PID/socket ownership and the management plane are separate checks.
/// </summary>
internal sealed class AdcProtocolReadiness
{
    internal sealed record Probe(string Id, string Path, byte[] Request, byte[] Expected,
        string? CertificateSha256 = null, X509Certificate2? CustomRoot = null);
    private readonly Dictionary<string,Probe> probes;
    private readonly TimeSpan timeout;
    private readonly Action<string>? diagnostic;

    internal AdcProtocolReadiness(IEnumerable<Probe> configured,TimeSpan timeout,Action<string>? diagnostic=null)
    {
        if(timeout<=TimeSpan.Zero || timeout>TimeSpan.FromSeconds(5))
            throw new ArgumentOutOfRangeException(nameof(timeout));
        this.timeout=timeout;
        this.diagnostic=diagnostic;
        probes=new(StringComparer.Ordinal);
        foreach(var probe in configured)
        {
            if(probe is null || !System.Text.RegularExpressions.Regex.IsMatch(probe.Id,@"\A[A-Za-z0-9_-]{1,64}\z") ||
                probe.Request is null || probe.Request.Length>512 ||
                probe.Expected is not {Length:>=1 and <=4096} ||
                (probe.CertificateSha256 is not null && !System.Text.RegularExpressions.Regex.IsMatch(probe.CertificateSha256,@"\A[A-F0-9]{64}\z")) ||
                !probes.TryAdd(probe.Id,probe with {Request=(byte[])probe.Request.Clone(),Expected=(byte[])probe.Expected.Clone()}))
                throw new InvalidDataException("Invalid or duplicate readiness probe.");
        }
        if(probes.Count is <1 or >56) throw new InvalidDataException("Invalid readiness probe count.");
    }

    internal void RequireCoverage(AdcListenerPlan plan)
    {
        var data=plan.Entries.Where(x=>x.Protocol is not ("ADMIN" or "METRICS")).ToArray();
        if(!data.Select(x=>x.Id).ToHashSet(StringComparer.Ordinal).SetEquals(probes.Keys))
            throw new InvalidDataException("Every data listener must have exactly one locally approved probe.");
        foreach(var entry in data)
        {
            var p=probes[entry.Id];
            if(entry.Protocol is "HTTP" or "HTTPS" or "HTTPS3")
            {
                if(string.IsNullOrEmpty(p.Path) || p.Path.Length>512 || p.Path[0]!='/' ||
                    p.Path.StartsWith("//",StringComparison.Ordinal) || p.Path.Any(c=>char.IsControl(c)||c=='\\'||c=='#') ||
                    p.Request.Length!=0 || (entry.Protocol=="HTTP" ? p.CertificateSha256 is not null || p.CustomRoot is not null :
                    p.CertificateSha256 is null))
                    throw new InvalidDataException("Invalid locally approved HTTP readiness contract.");
            }
            else if(p.Path!="" || p.Request.Length==0 || p.CertificateSha256 is not null || p.CustomRoot is not null)
                throw new InvalidDataException("Invalid locally approved L4 readiness contract.");
            if(entry.Protocol=="UDP" && p.Expected.Length>512)
                throw new InvalidDataException("UDP readiness response exceeds bound.");
        }
    }

    private bool CertificateMatches(X509Certificate? cert,System.Net.Security.SslPolicyErrors errors,Probe probe)
    {
        var match=cert is not null && probe.CertificateSha256==Convert.ToHexString(SHA256.HashData(cert.GetRawCertData()));
        if(errors!=System.Net.Security.SslPolicyErrors.None || !match)
            diagnostic?.Invoke(probe.Id+": TLS validation "+errors+", pinMatch="+match);
        return errors==System.Net.Security.SslPolicyErrors.None && match;
    }

    private async Task<bool> Check(AdcListenerPlan.Entry entry,Probe p,CancellationToken cancel)
    {
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(cancel);
        deadline.CancelAfter(timeout);
        var token=deadline.Token;
        var address=IPAddress.Parse(entry.Ip);
        try
        {
            if(entry.Protocol is "HTTP" or "HTTPS" or "HTTPS3")
            {
                using var handler=new SocketsHttpHandler{AllowAutoRedirect=false,UseProxy=false,UseCookies=false};
                if(entry.Protocol!="HTTP")
                {
                    // Set private trust before the TLS handshake so platform
                    // chain construction uses the intended root. Still require
                    // the TLS stack's name validation and exact leaf pin.
                    if(p.CustomRoot is not null)
                    {
                        var chain=new X509ChainPolicy
                        {
                            TrustMode=X509ChainTrustMode.CustomRootTrust,
                            RevocationMode=X509RevocationMode.NoCheck
                        };
                        chain.CustomTrustStore.Add(p.CustomRoot);
                        chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                        handler.SslOptions.CertificateChainPolicy=chain;
                    }
                    handler.SslOptions.RemoteCertificateValidationCallback=(_,cert,_,errors)=>CertificateMatches(cert,errors,p);
                }
                using var client=new HttpClient(handler){Timeout=Timeout.InfiniteTimeSpan};
                var uri=new UriBuilder(entry.Protocol=="HTTP"?"http":"https",address.ToString(),entry.Port).Uri;
                var target=new Uri(uri,p.Path);
                if(target.Scheme!=uri.Scheme || target.Host!=uri.Host || target.Port!=uri.Port)
                    throw new InvalidDataException("Readiness path changed authority.");
                using var request=new HttpRequestMessage(HttpMethod.Get,target)
                {
                    Version=entry.Protocol=="HTTPS3"?HttpVersion.Version30:HttpVersion.Version11,
                    VersionPolicy=HttpVersionPolicy.RequestVersionExact
                };
                using var reply=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,token);
                if(reply.StatusCode!=HttpStatusCode.OK||reply.Version!=request.Version) return false;
                using var body=await reply.Content.ReadAsStreamAsync(token);
                var received=new byte[p.Expected.Length];
                await body.ReadExactlyAsync(received,token);
                return received.AsSpan().SequenceEqual(p.Expected) &&
                    await body.ReadAsync(new byte[1],token)==0;
            }
            if(entry.Protocol=="TCP")
            {
                using var client=new TcpClient(address.AddressFamily);
                await client.ConnectAsync(address,entry.Port,token);
                using var stream=client.GetStream();
                await stream.WriteAsync(p.Request,token);
                var received=new byte[p.Expected.Length];
                await stream.ReadExactlyAsync(received,token);
                return received.AsSpan().SequenceEqual(p.Expected);
            }
            using var udp=new UdpClient(address.AddressFamily);
            udp.Connect(address,entry.Port);
            await udp.SendAsync(p.Request.AsMemory(),token);
            var datagram=await udp.ReceiveAsync(token);
            return datagram.RemoteEndPoint.Equals(new IPEndPoint(address,entry.Port)) &&
                datagram.Buffer.AsSpan().SequenceEqual(p.Expected);
        }
        catch(OperationCanceledException) when(!cancel.IsCancellationRequested)
        { diagnostic?.Invoke(entry.Id+": deadline expired"); return false; }
        catch(Exception e) when(e is IOException or SocketException or HttpRequestException or
            System.Security.Authentication.AuthenticationException or PlatformNotSupportedException)
        { diagnostic?.Invoke(entry.Id+": "+e.GetType().Name+" / "+e.InnerException?.GetType().Name); return false; }
    }

    private enum QuicAdmission { Accepted, NoListener, Unverified }

    // MsQuic dispatches by local destination IP AND ALPN. An unmatched
    // listener returns no_application_protocol, surfaced by .NET as a
    // plain AuthenticationException without a numeric status. Never accept
    // other TLS failures or a certificate callback as proof of isolation.
    private async Task<QuicAdmission> CheckQuicAdmission(AdcListenerPlan.Entry entry,
        IPAddress destination,Probe p,CancellationToken cancel)
    {
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(cancel);
        deadline.CancelAfter(timeout);
        bool certificateSeen=false,certificateAccepted=false;
        var tls=new System.Net.Security.SslClientAuthenticationOptions
        {
            TargetHost=entry.Ip,
            ApplicationProtocols=[System.Net.Security.SslApplicationProtocol.Http3],
            RemoteCertificateValidationCallback=(_,cert,_,errors)=>
            {
                certificateSeen=true;
                return certificateAccepted=CertificateMatches(cert,errors,p);
            }
        };
        if(p.CustomRoot is not null)
        {
            var chain=new X509ChainPolicy{TrustMode=X509ChainTrustMode.CustomRootTrust,
                RevocationMode=X509RevocationMode.NoCheck};
            chain.CustomTrustStore.Add(p.CustomRoot);
            chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            tls.CertificateChainPolicy=chain;
        }
        // .NET currently exposes this specific ALPN error only as a resource
        // message. Scope the UI culture to this async operation and fail
        // closed on unknown messages/runtime changes; no broad auth catch
        // or substring match is treated as denial.
        var culture=System.Globalization.CultureInfo.CurrentUICulture;
        try
        {
            System.Globalization.CultureInfo.CurrentUICulture=System.Globalization.CultureInfo.InvariantCulture;
            await using var connection=await System.Net.Quic.QuicConnection.ConnectAsync(
                new System.Net.Quic.QuicClientConnectionOptions
                {
                    RemoteEndPoint=new IPEndPoint(destination,entry.Port),
                    ClientAuthenticationOptions=tls,DefaultStreamErrorCode=0x100,DefaultCloseErrorCode=0x100
                },deadline.Token);
            return certificateSeen&&certificateAccepted?QuicAdmission.Accepted:QuicAdmission.Unverified;
        }
        catch(System.Security.Authentication.AuthenticationException ex) when(!certificateSeen&&
            string.Equals(ex.Message,"Application layer protocol negotiation error was encountered.",StringComparison.Ordinal))
        {return QuicAdmission.NoListener;}
        catch(OperationCanceledException) when(!cancel.IsCancellationRequested)
        {return certificateSeen?QuicAdmission.Unverified:QuicAdmission.NoListener;}
        catch(System.Net.Quic.QuicException ex) when(!certificateSeen&&ex.QuicError is
            System.Net.Quic.QuicError.ConnectionRefused or System.Net.Quic.QuicError.ConnectionTimeout)
        {return QuicAdmission.NoListener;}
        catch(Exception ex) when(ex is System.Security.Authentication.AuthenticationException or IOException or
            SocketException or PlatformNotSupportedException)
        {diagnostic?.Invoke(entry.Id+": unverified QUIC admission: "+ex.GetType().Name);return QuicAdmission.Unverified;}
        finally {System.Globalization.CultureInfo.CurrentUICulture=culture;}
    }

    internal async Task<bool> VerifyQuicManagementIsolationAsync(AdcListenerPlan plan,CancellationToken cancel)
    {
        var https=plan.Entries.Where(x=>x.Protocol=="HTTPS3").ToArray();
        if(https.Length==0)return true;
        if(!System.Net.Quic.QuicConnection.IsSupported)return false;
        RequireCoverage(plan);
        var management=IPAddress.Parse(plan.Entries.Single(x=>x.Protocol=="ADMIN").Ip);
        var results=await Task.WhenAll(https.Select(async entry=>
        {
            var p=probes[entry.Id];
            var traffic=IPAddress.Parse(entry.Ip);
            // Same destination port, h3 ALPN, TLS target, trust and pin.
            // Change only destination IP. Bracket the negative probe with
            // fresh authenticated positive handshakes, not pooled HTTP.
            if(await CheckQuicAdmission(entry,traffic,p,cancel)!=QuicAdmission.Accepted)return false;
            var denied=await CheckQuicAdmission(entry,management,p,cancel);
            if(denied!=QuicAdmission.NoListener)
            {
                diagnostic?.Invoke(entry.Id+": management QUIC admission not isolated: "+denied);
                return false;
            }
            if(await CheckQuicAdmission(entry,traffic,p,cancel)!=QuicAdmission.Accepted)return false;
            diagnostic?.Invoke(entry.Id+": management QUIC denied between authenticated data handshakes");
            return true;
        }));
        return results.All(x=>x);
    }

    internal async Task<(bool GatewayReady,bool L4Ready)> VerifyAsync(AdcListenerPlan plan,CancellationToken cancel)
    {
        RequireCoverage(plan);
        // Per-listener deadline plus one bounded parallel batch; no retries
        // and no unbounded response buffering. Failure of any required probe
        // prevents that engine from being marked ready.
        var results=await Task.WhenAll(plan.Entries.Where(x=>probes.ContainsKey(x.Id)).Select(async entry=>
        {
            var ok=await Check(entry,probes[entry.Id],cancel);
            diagnostic?.Invoke(entry.Id+" "+entry.Protocol+": "+(ok?"ready":"not ready"));
            return (L4:AdcListenerPlan.IsL4(entry),Ok:ok);
        }));
        return (results.Where(x=>!x.L4).All(x=>x.Ok),results.Any(x=>x.L4)&&results.Where(x=>x.L4).All(x=>x.Ok));
    }
}
