# GatewayCore 0.1 — Traffic engine and platform boundary

## Scope of this engineering update

**Code added**: two YARP `ILoadBalancingPolicy` implementations, deterministic/pure selection core, destination weight editor, reviewed-change validation, authenticated capability inventory API, and a corresponding browser page. This update **does not** install a firewall, DNS server, WAF, packet proxy, metrics collector, Redis, or Kubernetes controller.

**Windows acceptance still pending**: `dotnet build`, pure algorithm test project, HTTP traffic distribution, changed-membership behavior, CSRF/RBAC, approved change rollout to each gateway, and backend failover drills. Do not forward CA production traffic until these tests pass.

## What the new policies actually do

| Policy | Algorithm | When to use | Limitations |
|---|---|---|---|
| `WeightedRandom` | Cryptographically uniform random draw over the sum of 1–100 destination weights | Simple canary/weighted traffic between healthy HTTP destinations | Per-request share is statistical, not exact; requests are not sticky |
| `SourceIpHash` | Weighted rendezvous hash of immediate TCP peer address and destination ID | HTTP traffic with real, trusted client-IP visibility and stable backend IDs | Firewall SNAT collapses clients onto one identity; changed membership can remap some users; do not use to protect transaction state |
| `WeightedRoundRobin` | Cyclic weighted ticket sequence over available non-draining destinations | Predictable request distribution with stable membership and weights | Local cursor, bursty at unequal weights, no distributed scheduling |
| `WeightedLeastRequests` | Minimum (outstanding HTTP requests + 1) / effective weight | Unequal backend capacity and varying HTTP request duration | Local counts only; equal scores use random tie-breaking, not a fixed traffic ratio or TCP connection count |
| `RoundRobin` | Built-in | Equal-weight backend distribution | No per-destination weight |
| `LeastRequests` | Built-in | Uneven request duration | Not TCP connection count, not EWMA latency |
| `PowerOfTwoChoices` | Built-in/default | General healthy-destination selection | Not actual least-response-time routing |
| `FirstAlphabetical` | Built-in | Prefer one destination with failover | **Not** active-active request spreading |

### Weight metadata

In the browser: **Backends → Add/Edit backend → Traffic weight (1–100)**. To apply weighting, select `WeightedRandom`, `WeightedRoundRobin`, `WeightedLeastRequests` or `SourceIpHash` for the **Cluster**. Example:

```json
{
  "ReverseProxy": {
    "Routes": {
      "sample": { "ClusterId":"sample", "Match":{"Hosts":["api.example.com"],"Path":"/api/{**remainder}"} }
    },
    "Clusters": {
      "sample": {
        "LoadBalancingPolicy": "WeightedRandom",
        "Destinations": {
          "api01": { "Address":"https://api01.internal.example.com:5001/", "Metadata":{"Weight":"80"} },
          "api02": { "Address":"https://api02.internal.example.com:5001/", "Metadata":{"Weight":"20"} }
        }
      }
    }
  }
}
```

All addresses are placeholders. The existing management app adds edits to a draft. A different authorized administrator must approve a change. Certificates must validate; proxy applications must not bypass authentication/authorization.

### Source IP warnings

The custom `SourceIpHash` only uses `context.Connection.RemoteIpAddress`, **not any raw, spoofable X-Forwarded-For header**. If your perimeter firewall performs source NAT, several users may be hashed as the firewall, and all use the same destination. A properly tested trusted-forwarded-headers configuration can modify this property, but must only trust known upstream addresses and proxies. Never enable this policy merely by guessing client identity.

YARP's available destination list is already filtered through configured health policies before the load-balancing selection is called. Neither custom policy repairs stateful applications or implements failover for in-flight requests.

## Install in existing GatewayCore 0.1 lab

1. Back up `C:\YARP\GatewayCoreYarp` and `C:\ProgramData\GatewayCoreYarp\ControlPlane` securely.
2. Stop the running .NET gateway and open elevated Windows PowerShell.
3. Extract this ZIP, review `PRECHECK.ps1` and `INSTALL.ps1`, then run them. The installer does not overwrite `appsettings.json`, and it backs up source under `C:\YARP\Backups`.
4. If the C# compilation passes, run `VERIFY-TRAFFIC-EXPANSION.ps1` **before** starting the gateway. It runs the pure algorithm tests too; the unauthenticated HTTP check only runs if a gateway is separately started.
5. Start the gateway with `dotnet run --no-build --no-launch-profile`. Open `http://127.0.0.1:8080/dashboard` **on the same server**, then sign in.
6. Open **Traffic Engine & modules** to view declared status, not manufactured availability.
7. Under **Clusters**, select an approved algorithm. Under **Backends**, set validated weights. Submit changes and obtain independent approval.
8. For acceptance, run repeatable HTTP traffic through both healthy test backend instances and record per-destination observations. Disable one backend, verify requests go only to the surviving healthy destination after health detection, then restore the backend and observe reintegration.
9. Verify configuration revision consistency across any additional gateway. This package does not make distributed rollout atomic.

## Validate from Windows Server (runtime compilation required)

```powershell
cd C:\YARP\GatewayCoreYarp
dotnet build --no-restore
cd C:\Users\Administrator\Desktop\GatewayCore-YARP-ControlCenter-0.1-Traffic-Expansion
dotnet restore .\tests\LoadBalancingCoreTests\LoadBalancingCoreTests.csproj --ignore-failed-sources
dotnet run --project .\tests\LoadBalancingCoreTests\LoadBalancingCoreTests.csproj --no-restore
```

`LoadBalancingCoreTests` has no external NuGet references. Your gateway still needs the YARP and LDAP packages in the local feed for a restored build. For detailed use, see README.md.

## Rejected shortcuts

- No fabricated switch to turn YARP into a TCP/UDP balancer, authoritative DNS, anycast BGP router, DDoS appliance or OWASP CRS engine.
- No blanket automatic retries for POST signing, RA approvals, OCSP updates, or eKYC submissions.
- No arbitrary remote command endpoint for Windows enrollment.
- No public exposure of the local control-plane HTTP listener.
- No assertion that selecting a custom algorithm alone is proof of production readiness.


## Advanced HTTPS persistence (Phase 3)

`SecureCookie` / `GatewayCoreExpiringCookie` remains unchanged. New `SecureHeader` uses `GatewayCoreExpiringHeader`, `AffinityKeyName: X-GatewayCore-Affinity-<cluster-id>`, `Metadata: ADC.Persistence.Profile = SecureHeader` and `ADC.Persistence.LifetimeMinutes` as a canonical string 1–1440, explicit `Redistribute` or `Return503Error`, and no Cookie block. Clients retain and resend the protected header over HTTPS. It is removed before upstream forwarding, origin-supplied reserved response headers are removed, and responses are marked no-store. A valid credential is not renewed every request. Server-side expiration uses the time-limited protector without a session table or cleanup worker. Shared authorized Data Protection application name, purpose and key ring allow independent peers to decrypt an existing credential; no production keys copied. Live gateway failover, custody and application session replication require separate evidence.

`SourceIp`, `HeaderKey`, `QueryKey` use `GatewayCoreKeyHash`, explicit failure policy, no Cookie block or lifetime metadata, and respective `AffinityKeyName` values `GatewayCorePeerIp`, `X-GatewayCore-Route-Key`, `gc_route_key`. IP uses the effective connection peer address, never raw untrusted forwarding headers. Header/query values are single non-secret ASCII routing keys, 1–128 characters (`A-Z`, `a-z`, digits, `-_.~`). The gateway consumes the query routing key before forwarding to the origin, preserving other query components. Do not use credentials, personal identifiers or secrets as URL keys; normal URL logging may expose them. Weighted rendezvous selects among eligible non-draining destinations; matching cluster identity, backend IDs, weights and membership give the same mapping without stored per-client entries. Changes to health or membership can remap clients. No TTL applies to deterministic key hashing. HTTPS required. Reviewed and signed snapshot validators enforce the same contract. Dedicated frontend configuration remains pending; use approved API/configuration. Fresh exact-head CI and independent review required.


## Adaptive HTTP capacity selection (Phase 3)

`Adaptive` is opt-in via the reviewed cluster or service-group policy editor. It ranks eligible non-draining origins by projected local requests times bounded smoothed successful GET/HEAD forwarding duration, divided by effective reviewed weight (including existing recovery ramp). Timing excludes local admission wait. Unknown or stale samples use a neutral 50 ms, successful samples are clamped to 1–60000 ms and expire after 60 s, and one ordinary request in eight explores eligible members. No synthetic application request, replay, fleet-wide load claim or mutation of the signed configured weight. Existing session-affinity selection and destination admission retain precedence; hard request limits are still enforced by the admission registry. Windows/Linux real L7, frontend reproducibility and independent review required.


## Experimental bounded shared HTTP persistence (development candidate)

An explicit protected host configuration can opt exactly one already-reviewed SourceIp HTTPS cluster into the bounded Redis store. It must use the reviewed GatewayCoreKeyHash policy and Return503Error, and the exact typed ClusterConfig SHA-256 must match the independently approved runtime snapshot. The operator must provision matching settings on every gateway; changing the reviewed cluster requires an independently approved new digest and rollout. No mutable control-plane API changes the host configuration.

Set GATEWAY_ADC_PERSISTENCE_FILE to an absolute owner-only settings file, and GATEWAY_ADC_PERSISTENCE_SHA256 to its independently approved uppercase SHA-256. JSON fields: clusterId, clusterSha256 (uppercase digest of the exact typed ClusterConfig serialized with default System.Text.Json options), fleetScope (distinct approved fleet identifier), redis (single authenticated TLS standalone primary, no sentinel/replica), hmacKeyBase64 (32 random shared bytes), capacity (1–4096), lifetimeMinutes (1–1440). Do not place secrets in environment variables, logs or source control. Provision the same protected HMAC key and authority on both nodes. The normal TLS certificate chain/name validation remains mandatory. The private-file reader checks file permissions; the host must also provision protected parent directories and independent pins.

This initial runtime integration uses the actual socket peer, never forwarded headers, and stores only a scoped HMAC digest and origin ID. It narrows already-eligible destinations before normal affinity, load balancing and admission. Each HTTP gateway permits at most 64 concurrent shared persistence lookups without a waiting queue. Excess requests fail closed without invoking Redis; completion or exceptions release the reservation. Redis unavailability, inconsistent state, full table, mismatched snapshot or a stored origin no longer eligible returns local 503; no local fallback, live binding eviction or automatic reassignment. Existing bindings expire at the fixed Redis server-clock lifetime. This is a single-primary prototype; do not use an unfenced replica promotion, stale restore or evicting Redis configuration. Redis persistence, noeviction and authority fencing are operator prerequisites, not verified by this code. No native TCP/UDP integration or full live two-gateway acceptance is claimed. Exact typed snapshot fingerprint generation, protected service provisioning and partition/recovery acceptance remain required before shipping.

### Required shared persistence configuration

A reviewed HTTP cluster must include metadata `ADC.Persistence.SharedRequired` with exact string value `true`, together with the SourceIp profile, GatewayCoreKeyHash and Return503Error. A gateway lacking the matching protected authority refuses this cluster with HTTP 503 rather than silently using stateless affinity. The role-protected read-only GET /admin/api/virtual-servers/persistence-fingerprint/{id} reports the exact typed runtime cluster digest for independent host provisioning. The observation is not a signature, approval or deployment. No secret material is returned. The host settings file and pin must still be independently provisioned. The browser editor exposes the required-shared flag in the reviewed draft workflow.
