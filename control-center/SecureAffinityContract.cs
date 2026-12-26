using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Yarp.ReverseProxy.Configuration;

public sealed class SecureAffinityContract : IProxyConfigFilter
{
    public const string Marker = "ADC.Persistence.Profile";
    public const string SecureCookie = "SecureCookie";
    public static string KeyName(string id) => "__Host-GatewayCore-" + id;

    public static string? Validate(JsonObject clusters) => SecureAffinityDraft.Validate(clusters);

    private static bool ValidAge(TimeSpan age) => SecureAffinityDraft.ValidAge(age);

    public ValueTask<ClusterConfig> ConfigureClusterAsync(ClusterConfig cluster, CancellationToken cancel)
    {
        var affinity = cluster.SessionAffinity;
        var key = affinity?.AffinityKeyName;
        string? mode=null,lifetime=null;
        cluster.Metadata?.TryGetValue(Marker,out mode);
        cluster.Metadata?.TryGetValue(SecureAffinityDraft.LifetimeKey,out lifetime);
        if(cluster.Metadata is { } metadata && metadata.TryGetValue(SecureAffinityDraft.SharedRequired,out var shared) &&
            !SecureAffinityDraft.ValidShared(shared,mode,affinity?.Policy,affinity?.Enabled==true,affinity?.FailurePolicy))
            throw new InvalidOperationException("Invalid required shared persistence profile.");
        if(SecureAffinityDraft.Advanced(mode)||SecureAffinityDraft.AdvancedPolicy(affinity?.Policy)||
            SecureAffinityDraft.ReservedHeader(key)||lifetime is not null)
        {
            if(!SecureAffinityDraft.ValidAdvanced(cluster.ClusterId,mode,affinity?.Policy,affinity?.Enabled==true,
                key,affinity?.FailurePolicy,affinity?.Cookie is not null,lifetime))
                throw new InvalidOperationException("Invalid advanced persistence profile.");
            return ValueTask.FromResult(cluster);
        }
        var marked=mode==SecureCookie;
        if (marked || affinity?.Policy == ExpiringCookieAffinityPolicy.PolicyName ||
            (key?.StartsWith("__Host-GatewayCore-", StringComparison.Ordinal) ?? false))
        {
            var cookie = affinity?.Cookie;
            if (!marked || affinity?.Enabled != true || key != KeyName(cluster.ClusterId) ||
                affinity.Policy is not ("Cookie" or ExpiringCookieAffinityPolicy.PolicyName) || affinity.FailurePolicy is not ("Redistribute" or "Return503Error") ||
                cookie?.Domain is not null || cookie?.Path != "/" || cookie.HttpOnly != true ||
                cookie.SecurePolicy != CookieSecurePolicy.Always ||
                cookie.SameSite is not (SameSiteMode.Lax or SameSiteMode.Strict) ||
                cookie.MaxAge is not { } age || !ValidAge(age))
                throw new InvalidOperationException("Invalid secure persistence profile.");
        }
        return ValueTask.FromResult(cluster);
    }

    public ValueTask<RouteConfig> ConfigureRouteAsync(RouteConfig route, ClusterConfig? cluster, CancellationToken cancel) =>
        ValueTask.FromResult(route);
}
