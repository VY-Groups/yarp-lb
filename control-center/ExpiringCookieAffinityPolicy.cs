using System.Globalization;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Model;
using Yarp.ReverseProxy.SessionAffinity;

/// <summary>Time-limited affinity credentials only, never authentication.
/// Identical application name, purpose and authorized DP key ring are required
/// across peers. No key material is copied or exposed by this policy.</summary>
public sealed class ExpiringAffinityTokens(IDataProtectionProvider provider)
{
    private ITimeLimitedDataProtector For(string clusterId, string cookieName, TimeSpan lifetime) =>
        provider.CreateProtector("GatewayCore.Affinity.v1", clusterId, cookieName,
            lifetime.Ticks.ToString(CultureInfo.InvariantCulture)).ToTimeLimitedDataProtector();

    public string Issue(string clusterId, string cookieName, TimeSpan lifetime, string destinationId,
        DateTimeOffset expiry) => For(clusterId, cookieName, lifetime).Protect(destinationId, expiry);

    public string? Read(string clusterId, string cookieName, TimeSpan lifetime, string token)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 2048) return null;
        try
        {
            var id = For(clusterId, cookieName, lifetime).Unprotect(token, out _);
            return id.Length is > 0 and <= 80 ? id : null;
        }
        catch (CryptographicException) { return null; }
        catch (FormatException) { return null; }
        catch (ArgumentException) { return null; }
    }
}

public sealed class ExpiringCookieAffinityPolicy(ExpiringAffinityTokens tokens, TimeProvider clock) : ISessionAffinityPolicy
{
    public const string PolicyName = "GatewayCoreExpiringCookie";
    private static readonly object Affinitized = new();
    public string Name => PolicyName;

    public AffinityResult FindAffinitizedDestinations(HttpContext context, ClusterState cluster,
        SessionAffinityConfig config, IReadOnlyList<DestinationState> destinations)
    {
        if (!context.Request.IsHttps || config.Cookie?.MaxAge is not { } lifetime)
            return new(null, AffinityStatus.AffinityKeyExtractionFailed);
        if (!context.Request.Cookies.TryGetValue(config.AffinityKeyName, out var token))
            return new(null, AffinityStatus.AffinityKeyNotSet);
        var id = tokens.Read(cluster.ClusterId, config.AffinityKeyName, lifetime, token);
        if (id is null) return new(null, AffinityStatus.AffinityKeyExtractionFailed);
        foreach (var destination in destinations)
        {
            if (!string.Equals(destination.DestinationId, id, StringComparison.Ordinal) ||
                TrafficLifecycle.IsDraining(destination)) continue;
            context.Items[Affinitized] = true;
            return new(new[] { destination }, AffinityStatus.OK);
        }
        return new(null, AffinityStatus.DestinationNotFound);
    }

    public void AffinitizeResponse(HttpContext context, ClusterState cluster, SessionAffinityConfig config,
        DestinationState destination)
    {
        if (context.RequestAborted.IsCancellationRequested || !context.Request.IsHttps ||
            context.Items.ContainsKey(Affinitized) || TrafficLifecycle.IsDraining(destination) ||
            config.Cookie?.MaxAge is not { } lifetime) return;
        var value = tokens.Issue(cluster.ClusterId, config.AffinityKeyName, lifetime,
            destination.DestinationId, clock.GetUtcNow().Add(lifetime));
        context.Response.Cookies.Append(config.AffinityKeyName, value, new CookieOptions
        {
            Path = "/", Secure = true, HttpOnly = true, MaxAge = lifetime,
            SameSite = config.Cookie.SameSite == SameSiteMode.Strict ? SameSiteMode.Strict : SameSiteMode.Lax
        });
    }
}


// The expiring header is purpose-separated from cookies; never authentication.
public sealed class ExpiringHeaderAffinityPolicy(ExpiringAffinityTokens tokens,TimeProvider clock) : ISessionAffinityPolicy
{
    private static readonly object Affinitized=new(),Issued=new();
    public string Name => SecureAffinityDraft.HeaderPolicy;
    private static bool Lifetime(ClusterConfig cluster,out TimeSpan age)
    {
        age=default;
        var metadata=cluster.Metadata;
        if(metadata is null||!metadata.TryGetValue(SecureAffinityDraft.LifetimeKey,out var raw)||
            !SecureAffinityDraft.TryLifetime(raw,out var minutes))return false;
        age=TimeSpan.FromMinutes(minutes);
        return true;
    }
    public AffinityResult FindAffinitizedDestinations(HttpContext context,ClusterState cluster,
        SessionAffinityConfig config,IReadOnlyList<DestinationState> destinations)
    {
        if(!context.Request.IsHttps||!Lifetime(context.GetReverseProxyFeature().Cluster.Config,out var age))
            return new(null,AffinityStatus.AffinityKeyExtractionFailed);
        if(!context.Request.Headers.TryGetValue(config.AffinityKeyName,out var values))
            return new(null,AffinityStatus.AffinityKeyNotSet);
        context.Request.Headers.Remove(config.AffinityKeyName);
        var id=values.Count==1?tokens.Read(cluster.ClusterId,config.AffinityKeyName,age,values[0]??""):null;
        if(id is null)return new(null,AffinityStatus.AffinityKeyExtractionFailed);
        foreach(var destination in destinations)
        {
            if(destination.DestinationId!=id||TrafficLifecycle.IsDraining(destination))continue;
            context.Items[Affinitized]=true;
            return new(new[]{destination},AffinityStatus.OK);
        }
        return new(null,AffinityStatus.DestinationNotFound);
    }
    public void AffinitizeResponse(HttpContext context,ClusterState cluster,SessionAffinityConfig config,
        DestinationState destination)
    {
        // YARP invokes this response transform after copying upstream headers.
        // Do not depend on a delayed callback to publish the initial credential.
        var snapshot=context.GetReverseProxyFeature().Cluster.Config;
        foreach(var name in context.Response.Headers.Keys.Where(SecureAffinityDraft.ReservedHeader).ToArray())
            context.Response.Headers.Remove(name);
        context.Response.Headers["Cache-Control"]="no-store";
        if(!context.Request.IsHttps||context.RequestAborted.IsCancellationRequested||
            context.Items.ContainsKey(Affinitized)||TrafficLifecycle.IsDraining(destination)||
            context.Response.StatusCode is < 200 or >= 400 || !Lifetime(snapshot,out var age))return;
        var credential=tokens.Issue(snapshot.ClusterId,config.AffinityKeyName,age,
            destination.DestinationId,clock.GetUtcNow().Add(age));
        context.Items[Issued]=credential;
        context.Response.Headers[config.AffinityKeyName]=credential;
    }

    public static void PrepareResponse(HttpContext context,ClusterConfig snapshot)
    {
        var key=snapshot.SessionAffinity!.AffinityKeyName;
        context.Response.OnStarting(()=>{
            // Scrub any late origin values. Preserve only the credential
            // generated by the trusted YARP response transform for this request.
            foreach(var name in context.Response.Headers.Keys.Where(SecureAffinityDraft.ReservedHeader).ToArray())
                context.Response.Headers.Remove(name);
            context.Response.Headers["Cache-Control"]="no-store";
            if(!context.RequestAborted.IsCancellationRequested&&context.Response.StatusCode is >= 200 and < 400 &&
                context.Items.TryGetValue(Issued,out var value)&&value is string credential)
                context.Response.Headers[key]=credential;
            return Task.CompletedTask;
        });
    }
}

public sealed class StatelessKeyAffinityPolicy : ISessionAffinityPolicy
{
    public string Name=>SecureAffinityDraft.KeyPolicy;
    public static string? Extract(HttpContext context,string mode)
    {
        if(!context.Request.IsHttps)return null;
        if(mode==SecureAffinityDraft.SourceIp)return context.Connection.RemoteIpAddress?.MapToIPv6().ToString();
        if(mode==SecureAffinityDraft.HeaderKey)
            return context.Request.Headers.TryGetValue(SecureAffinityDraft.RoutingHeader,out var h)&&
                h.Count==1&&SecureAffinityDraft.ValidRoutingKey(h[0])?h[0]:null;
        if(mode==SecureAffinityDraft.QueryKey)
            return context.Request.Query.TryGetValue(SecureAffinityDraft.RoutingQuery,out var q)&&
                q.Count==1&&SecureAffinityDraft.ValidRoutingKey(q[0])?q[0]:null;
        return null;
    }
    public AffinityResult FindAffinitizedDestinations(HttpContext context,ClusterState cluster,
        SessionAffinityConfig config,IReadOnlyList<DestinationState> destinations)
    {
        var metadata=context.GetReverseProxyFeature().Cluster.Config.Metadata;
        if(metadata is null||!metadata.TryGetValue(SecureAffinityDraft.Marker,out var mode))
            return new(null,AffinityStatus.AffinityKeyExtractionFailed);
        var key=Extract(context,mode);
        if(key is null)return new(null,AffinityStatus.AffinityKeyExtractionFailed);
        var eligible=destinations.Where(d=>!TrafficLifecycle.IsDraining(d)).ToArray();
        if(eligible.Length==0)return new(null,AffinityStatus.DestinationNotFound);
        var ids=eligible.Select(d=>d.DestinationId).ToArray();
        var weights=eligible.Select(d=>{
            var m=d.Model.Config.Metadata;
            if(m is null||!m.TryGetValue("Weight",out var raw))return 1;
            if(!LoadBalancingCore.TryWeight(raw,out var weight))throw new InvalidOperationException("Invalid affinity weight.");
            return weight;
        }).ToArray();
        var index=LoadBalancingCore.PickRendezvousIndex(cluster.ClusterId+"\u001f"+mode+"\u001f"+key,ids,weights);
        return new(new[]{eligible[index]},AffinityStatus.OK);
    }
    public void AffinitizeResponse(HttpContext context,ClusterState cluster,SessionAffinityConfig config,DestinationState destination){}
}
