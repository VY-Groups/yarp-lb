using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

/// <summary>Read-only management proof using existing operator authentication
/// and approved client certificate. Credentials are provided by the trusted
/// host policy, never by the signed deployment request. No login bypass.</summary>
internal sealed class AdcManagementReadiness
{
    private readonly X509Certificate2 clientCertificate;
    private readonly string serverPin;
    private readonly X509Certificate2? root;
    private readonly Func<(string Session,string Privacy)> credentials;
    private readonly AdcInitialManagementSession? initialSession;
    internal AdcManagementReadiness(X509Certificate2 clientCertificate,string serverPin,
        X509Certificate2? root,Func<(string Session,string Privacy)> credentials,
        AdcInitialManagementSession? initialSession=null)
    {
        if(!clientCertificate.HasPrivateKey || !FleetRolloutJournal.IsDigest(serverPin))
            throw new InvalidDataException("Management TLS credentials invalid.");
        this.clientCertificate=clientCertificate;
        this.serverPin=serverPin;
        this.root=root;
        this.credentials=credentials;
        this.initialSession=initialSession;
    }

    internal static bool Matches(byte[] bytes,AdcDeploymentJournal.Snapshot expected)
    {
        if(bytes.Length is <1 or >4096)return false;
        try
        {
            using var doc=JsonDocument.Parse(bytes);
            var value=doc.RootElement;
            int fields=expected.GatewayListenerSettingsSha256 is null?3:4;
            if(expected.HasPersistence)fields++;
            if(value.ValueKind!=JsonValueKind.Object ||
                value.EnumerateObject().Select(x=>x.Name).Distinct(StringComparer.Ordinal).Count()!=fields ||
                value.EnumerateObject().Count()!=fields)return false;
            if(expected.GatewayListenerSettingsSha256 is not null &&
                (!value.TryGetProperty("gatewayListenerSettingsSha256",out var settings) ||
                 settings.ValueKind!=JsonValueKind.String ||
                 settings.GetString()!=expected.GatewayListenerSettingsSha256))return false;
            if(expected.HasPersistence&&
                (!value.TryGetProperty("gatewayAuthoritySha256",out var authority)||
                 authority.ValueKind!=JsonValueKind.String||authority.GetString()!=expected.GatewayAuthoritySha256))return false;
            return value.TryGetProperty("ready",out var ready)&&ready.ValueKind==JsonValueKind.True &&
                value.TryGetProperty("planSha256",out var plan)&&plan.ValueKind==JsonValueKind.String&&
                plan.GetString()==expected.PlanSha256 &&
                value.TryGetProperty("gatewayConfigSha256",out var gateway)&&gateway.ValueKind==JsonValueKind.String&&
                gateway.GetString()==expected.GatewayConfigSha256;
        }
        catch(JsonException){return false;}
    }

    // Controller reads the existing role-private report via its protected
    // platform adapter and supplies independently observed native identity.
    // Receipt acceptance must not use a stale process or merely disk pins.
    internal static bool MatchesL4Authority(byte[] bytes,AdcDeploymentJournal.Snapshot expected,
        int pid,long startUtcTicks,DateTimeOffset now)
    {
        if(!expected.HasPersistence||pid<=0||bytes.Length is <1 or >196608)return false;
        try
        {
            using var document=JsonDocument.Parse(bytes);
            var value=document.RootElement;
            if(value.ValueKind!=JsonValueKind.Object||
               value.EnumerateObject().Count()!=9||
               value.EnumerateObject().Select(x=>x.Name).Distinct(StringComparer.Ordinal).Count()!=9)
                return false;
            return value.GetProperty("schema").GetInt32()==1&&
                value.GetProperty("configSha256").GetString()==expected.L4ConfigSha256&&
                value.GetProperty("authoritySha256").GetString()==expected.L4AuthoritySha256&&
                value.GetProperty("authorityReady").ValueKind==JsonValueKind.True&&
                value.GetProperty("running").ValueKind==JsonValueKind.True&&
                value.GetProperty("processId").GetInt32()==pid&&
                Guid.TryParseExact(value.GetProperty("instance").GetString(),"N",out _)&&
                value.GetProperty("publishedUtc").GetDateTimeOffset() is var at&&
                at<=now.AddSeconds(1)&&at>=now.AddSeconds(-10)&&at.UtcDateTime.Ticks>=startUtcTicks&&
                value.GetProperty("members").ValueKind==JsonValueKind.Array&&
                value.GetProperty("members").GetArrayLength() is >=1 and <=320;
        }
        catch(Exception ex) when(ex is JsonException or InvalidOperationException or KeyNotFoundException or FormatException or OverflowException)
        {return false;}
    }

    private static bool CookieValue(string value)=>value is {Length:>0 and <=8192} &&
        value.All(c=>c>=0x21&&c<=0x7e&&c is not ('"' or ',' or ';' or '\\'));

    private SocketsHttpHandler CreateHandler(CookieContainer? cookies=null)
    {
        var handler=new SocketsHttpHandler{AllowAutoRedirect=false,UseProxy=false,UseCookies=cookies is not null};
        if(cookies is not null)handler.CookieContainer=cookies;
        handler.SslOptions.ClientCertificates=new X509CertificateCollection{clientCertificate};
        if(root is not null)
        {
            var chain=new X509ChainPolicy{TrustMode=X509ChainTrustMode.CustomRootTrust,
                RevocationMode=X509RevocationMode.NoCheck};
            chain.CustomTrustStore.Add(root);
            chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            handler.SslOptions.CertificateChainPolicy=chain;
        }
        handler.SslOptions.RemoteCertificateValidationCallback=(_,cert,_,errors)=>
            errors==System.Net.Security.SslPolicyErrors.None&&cert is not null&&
            Convert.ToHexString(SHA256.HashData(cert.GetRawCertData()))==serverPin;
        return handler;
    }
    internal async Task<bool> VerifyAsync(AdcDeploymentBundle observed,CancellationToken cancellationToken,
        bool propagateInitialRefusal=false)
    {
        var admin=observed.Plan.Entries.Single(x=>x.Protocol=="ADMIN");
        var targetBuilder=new UriBuilder("https",admin.Ip,admin.Port,"/admin/api/adc-deployment-readiness");
        if(observed.Identity.HasPersistence)targetBuilder.Query="persistence=1";
        var target=targetBuilder.Uri;
        using var handler=CreateHandler();
        using var http=new HttpClient(handler){Timeout=Timeout.InfiniteTimeSpan};
        (string session,string privacy) tokens;
        try
        {
            tokens=initialSession is null?credentials():
                await initialSession.GetAsync(target,CreateHandler,cancellationToken);
        }
        catch(AdcInitialManagementRefusal) when(!propagateInitialRefusal)
        {return false;}
        catch(Exception ex) when(ex is IOException or HttpRequestException or InvalidDataException or OperationCanceledException)
        {return false;}
        var (session,privacy)=tokens;
        if(!CookieValue(session)||!CookieValue(privacy))return false;
        using var request=new HttpRequestMessage(HttpMethod.Get,target)
        {Version=HttpVersion.Version11,VersionPolicy=HttpVersionPolicy.RequestVersionExact};
        request.Headers.Add("Cookie","GatewayCoreYarpAdmin="+session+"; GatewayCorePrivacy="+privacy);
        request.Headers.CacheControl=new System.Net.Http.Headers.CacheControlHeaderValue{NoCache=true,NoStore=true};
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,deadline.Token);
            if(response.StatusCode!=HttpStatusCode.OK||
                response.Content.Headers.ContentType?.MediaType!="application/json"||
                response.Content.Headers.ContentLength>4096)return false;
            using var stream=await response.Content.ReadAsStreamAsync(deadline.Token);
            var bytes=new byte[4097];int offset=0;
            while(offset<bytes.Length)
            {
                int read=await stream.ReadAsync(bytes.AsMemory(offset),deadline.Token);
                if(read==0)return Matches(bytes[..offset],observed.Identity);
                offset+=read;
            }
            return false;
        }
        catch(OperationCanceledException) when(!cancellationToken.IsCancellationRequested){return false;}
        catch(Exception e) when(e is IOException or HttpRequestException or System.Security.Authentication.AuthenticationException){return false;}
    }
}
