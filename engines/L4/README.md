# Standalone TCP / UDP engine — experimental 0.1

This is a separate .NET 10 process, **not YARP middleware**. It binds explicit TCP and UDP listeners; TCP forwards bidirectional streams with half-close propagation, health-probed connect-time fallback, explicit per-backend admission drain, configurable idle timeout, and opt-in PROXY protocol v1; UDP uses per-client source IP/port sessions with backend replies routed to their original client. Both use round-robin across configured backends. It bounds active TCP streams and UDP sessions to 1,024 each per listener by default and expires idle sessions after 30 seconds of inbound inactivity by default, with a one-second periodic sweep even when no datagrams arrive.

## Capability and configuration matrix

| Capability | Status | Configuration and boundary |
| --- | --- | --- |
| TCP stream pass-through and half-close | Supported | Round-robin; connect-time backend fallback only. An established stream is never replayed. |
| TCP health | Supported, connect-only | `ProbeIntervalSeconds`; not application, TLS, or transaction readiness. |
| UDP relay and source-endpoint affinity | Supported | Round-robin for new endpoints; existing sessions remain pinned until idle expiry or process stop. Opaque datagrams are forwarded unchanged. |
| UDP application health | Optional | `UdpProbePayload` and `UdpProbeExpectedResponse` must both be configured; a passing probe gates new sessions only. |
| Backend drain | Supported at startup | `DrainNewConnections` excludes a backend from new TCP streams or UDP sessions. Live drain controls are not implemented. |
| Admission and idle limits | Supported | Per listener: 1,024 TCP streams / UDP sessions by default; 1–4,096 allowed. TCP and UDP idle timeouts are configurable; excess TCP connections close and excess UDP endpoints drop without an application queue. |
| Safe listener binding | Supported | IPv4 literal addresses only. Loopback by default; non-loopback requires `AllowNonLoopbackListeners: true`. |
| PROXY protocol | Optional TCP v1 only | `SendProxyProtocolV1` defaults to false and requires a backend that explicitly understands the header. |
| TLS termination, TLS passthrough SNI routing, and PROXY v2 | Unsupported | This engine does not inspect or terminate TLS. |
| UDP fragmentation controls and multi-host shared state | Unsupported | No fragmentation policy or cross-process session/config coordination is provided. |

The matrix describes this experimental process, not the YARP Control Center's operational capabilities. Keep L4 marked **partial** in the Control Center until enrollment, monitoring, and rollback are verified.

The Windows/Linux socket acceptance includes a TCP half-close case: after the client sends its request and shuts down only its send direction, the backend must observe EOF, produce a complete response, and close its send direction; the client must receive that response through EOF. This verifies bidirectional FIN propagation in the loopback lab only. It does not demonstrate packet-loss behavior or WAN reliability.

## Lab execution

```powershell
dotnet build engines/L4/L4Proxy.csproj -c Release
dotnet engines/L4/bin/Release/net10.0/L4Proxy.dll "C:\absolute\path\to\l4.json"
```

Listener addresses default to loopback-only; **non-loopback binding requires** `AllowNonLoopbackListeners: true`. Only IPv4 literal addresses are supported. No secrets, production ports or example internet-facing listeners are included. Real TCP and UDP socket tests, including configurable TCP health/drain/idle/PROXY v1 checks, are configured to run on both OSes in GitHub Actions.

## Additional TCP listener fields

- `TcpIdleTimeoutSeconds` (default 300, permitted 1–3600): total-connection idle timeout, refreshed by data in either direction; actively used connections are not replayed after a failure.
- `ProbeIntervalSeconds` (default 2, permitted 1–60): TCP connect checks with a 500 ms limit. A target that fails probes is excluded from new connections while at least one target is healthy; if every probe fails, the engine attempts non-draining targets at connect time to prevent probe-induced total unavailability.
- `SendProxyProtocolV1` (default false): prefixes the backend connection with a `PROXY TCP4` line. Only enable for a trusted backend that explicitly expects PROXY v1. Do not enable against ordinary TCP services.
- Backend `DrainNewConnections` (default false): prevents *new* streams from using that target, without interrupting already established streams. This is static config at process startup in version 0.1; a coordinated, zero-loss live drain API is NOT implemented.

TCP checks are connect-only, NOT application readiness, TLS or real traffic SLOs. UDP application checks are optional as described below.

## UDP listener fields

- `UdpIdleTimeoutSeconds` (default 30, permitted 1–3600): monotonic idle timeout refreshed by inbound datagrams. The periodic sweep retires unused upstream sockets without waiting for another packet; a new datagram after expiry establishes a new round-robin relay. Expired or failed datagrams are not replayed. New sessions exclude draining backends; all-drained listeners drop new datagrams. The signed engine configuration validator enforces the same timeout range as the engine.
- UDP application health is opt-in. Set both `UdpProbePayload` and `UdpProbeExpectedResponse` to non-empty UTF-8 strings of at most 512 bytes, plus optional `UdpProbeIntervalSeconds` (default 2, permitted 1–60). The engine sends the exact payload to each non-draining backend and requires an exact response within 500 ms. Failed probes remove a backend only from **new** sessions; existing UDP source-affinity sessions remain pinned and are never replayed. A passing probe restores eligibility. If all probes fail, the engine attempts non-draining backends (availability-first fallback); this is not proof of application health. The probe protocol must be explicitly supported by each backend and must be safe to invoke repeatedly. If either payload field is omitted, UDP health probes are disabled.

## Boundaries

**Not production certified.** Does not yet include protocol-independent application readiness, live rolling drain controls, PROXY v2, TCP/TLS passthrough SNI selection, UDP fragmentation controls beyond datagram size, multi-host state sharing, durable config approval/signing, per-client IP authentication, DDoS protection, observability, hot reload, or backpressure/SLO capacity tests. UDP health is only as meaningful as the operator-configured request/response contract. TCP failover is safe **only before a connection is established**, never replaying an established TCP stream. UDP never provides at-least-once delivery. Separate firewall, change control and host isolation are mandatory.

The Control Center capability API must continue marking L4 as **partial**, not complete, until operational enrollment, monitoring and rollback are verified.

## Bounded transport admission

`TcpMaxConnections` and `UdpMaxSessions` default to 1024 per listener; valid range 1–4096. The signed configuration validator uses the same bounds and rejects null/string values. TCP counts pending upstream connects and established streams; excess accepted sockets close immediately, with no upstream connect or application-byte replay. The kernel listen backlog is separate; no application waiting queue is provided. Established streams retain their slots through bidirectional shutdown; errors and idle expiry release slots. UDP drops new endpoints when the configured session table is full, preserving existing source affinity; idle expiry releases capacity. TCP admission emits one aggregate active/rejected summary on listener stop, not a per-rejection log. The process stops accepting on shutdown and permits established TCP streams up to five seconds to drain, then cancels their forwarding (up to two seconds additional cleanup). This is a process-local bound, not distributed quota, dynamic live drain, per-client admission, full DDoS defense or demonstrated capacity. Windows/Linux socket tests cover overload, preservation of existing streams/sessions, half-close slot recovery and UDP idle recovery. Physical soak and transport-level loss/reordering evidence remain open.

A listener bind or runtime failure shuts down sibling listeners and exits nonzero; startup must not advertise engine readiness if a configured listener fails to bind. The real-process fixture occupies a TCP port, verifies bounded nonzero exit and checks that sibling TCP/UDP ports can be rebound. This is local process failure containment, not physical failover.

The real-process fault fixture sends a unique TCP transaction to a backend that resets after receiving its bytes, then checks the next independent connection succeeds without replaying the old transaction. It also deliberately drops one UDP response, counts receipt on both backends, and checks source-affinity and new-endpoint routing without retransmission by the proxy. These are loopback software contracts, not packet-loss/WAN benchmarks.

The fixture also checks a refused upstream connection and an all-drained TCP listener: both close new downstream connections without forwarding application data. These do not test backend recovery after an established stream; the reset and UDP-drop cases separately verify no replay after forwarding begins.

Linux real-process SIGTERM acceptance exercises two established TCP streams: admission stops, one transaction finishes and half-closes during drain, the other is cancelled within the bounded shutdown budget, and the UDP port is released. Windows console-control shutdown is a separate acceptance requirement; Linux SIGTERM coverage must not be reported as Windows graceful-stop verification.

Windows acceptance now starts a shipping L4 process in its own console process group and sends a real `CTRL+BREAK` event. It checks that new TCP admission stops, an established transaction completes and half-closes during drain, a held stream is released within the shutdown bound, the process exits successfully, and the UDP listener can be rebound. This is real Windows console-control acceptance; it is not Windows Service Control Manager integration or physical host testing.

## Capacity-aware L4 selection

Listener `BalancingPolicy` defaults to `RoundRobin`. `WeightedRoundRobin` and opt-in `WeightedRandom` are supported for new TCP connections and UDP sessions; backend `Weight` defaults to 1, allowed 1–100. Weighted random draws an unbiased integer ticket over the eligible weight sum; it does not change existing connection/session identity or the connect-only fallback contract. Fresh Windows/Linux real-socket distribution, sticky UDP and drain tests are required. `WeightedLeastConnections` is TCP-only and selects the lowest projected (connecting + established + 1)/weight, with local per-listener counters. Established streams and UDP sessions never migrate. Existing connect-only fallback and health behavior are preserved; no application-byte replay. Signed staging validates the same policy and weight bounds. This change requires fresh real-socket CI and does not implement dynamic listener reconfiguration or fleet-wide counts.

## Weighted source-IP rendezvous selection

Opt-in `SourceIpHash` supports TCP and UDP with a stable ranked list calculated from the actual IPv4 socket peer and canonical backend IPv4 address/port. The source port is deliberately excluded. Distinct backend endpoints and weights 1–100 are required; backend configuration ordering does not change the ranking. Removing a candidate leaves the relative ranking of survivors unchanged. TCP can try the next ranked candidate only before application bytes; UDP keeps the existing per-source-endpoint relay until retirement and never replays a lost datagram. Existing eligibility, drain and all-unhealthy fallback rules remain unchanged. No forwarded header or synthetic identity is trusted. Identical effective membership and weights allow repeatable new-flow selection across nodes, not replicated live TCP/UDP sessions or coordinated health state. NAT may collapse multiple clients to one peer IP; physical failover remains unverified. Fresh real Windows/Linux acceptance and independent review required.

## Native priority groups and primary/backup selection

Opt-in `PrimaryBackup` accepts backend `Priority` values 0–15 (default 0; lower numbers preferred) and weights 1–100. New TCP connections rotate by weight within the highest-preference healthy group and can try other healthy candidates, in priority order, only during connection establishment before any application bytes. New UDP sessions use weighted rotation within the highest-preference healthy group only; UDP requires bounded application probe request and exact expected response. Duplicate endpoints and nonzero priority under another balancing policy are refused by both runtime and signed staging. Initially unverified targets are unavailable; if every target is unhealthy or draining, new TCP connections close and new UDP datagrams are dropped without upstream transmission. Successful probes restore eligibility automatically for new flows. Established TCP streams and existing UDP relays remain pinned, including after primary recovery; no payload or datagram replay. Existing non-priority policies retain their availability-first all-unhealthy fallback. Health/priority state is local, not fleet-wide consensus or live session migration. Real Windows/Linux acceptance must pass before review; physical failover remains under #36.

## Native latency-aware selection and recovery ramp

Opt-in `FastestResponse` and `Adaptive` use only successful bounded active probes, never client-supplied timing, synthetic application requests for TCP, or retransmission of application bytes. TCP samples connection-establishment time (not end-to-end application response); UDP requires configured application probe payload and exact expected response and measures its round-trip time. Samples use a bounded 20% EWMA, 1–500 ms clamp, monotonic timestamps and expiry after twice the maximum sequential probe-cycle budget (interval + eight seconds for up to 16 targets). Unknown, failed, stale and draining targets cannot receive new flows under these policies. A probe failure or expired sample resets the EWMA and recovery clock.

`FastestResponse` ranks by smoothed latency divided by recovery fraction; `Adaptive` additionally multiplies by projected local active TCP connections or UDP relays (+1), divided by configured weight. Equal scores rotate; only TCP connect-before-payload fallback is allowed. Optional `SlowStartSeconds` (0–600, default 0) increases recovery fraction from 0.1 to 1 over the configured duration after the first fresh successful sample, including startup. This is a scoring penalty, not a guaranteed traffic percentage or hard admission rate. It never deliberately refuses a sole healthy backend. No migration of established flows or application replay. UDP relay counts are incremented at creation and decremented exactly once at close; counts and probe measurements are local, not distributed state or customer SLA evidence. Signed staging validates the opt-in policy, distinct endpoint identities, probe contract and slow-start bounds. Fresh Windows/Linux actual runtime acceptance and independent review required.

## Native backend capacity

Optional per-backend `MaxActiveFlows` (0–4096, default 0) limits connecting and established TCP streams or active UDP relays within that listener. It does not count probes and does not replace listener-wide bounds. A capped listener rejects duplicate canonical backend endpoints, even under otherwise non-hashing policies. Healthy saturated backends cannot trigger the legacy all-unhealthy fallback; priority backup groups may admit new flows if higher groups have no capacity. TCP reservations are atomic and released on connect failure or stream completion; UDP reservations transfer once to the relay and release on close, error, timeout or shutdown. Existing sessions are not evicted or migrated on overload. Full pools reject new TCP streams and drop new UDP datagrams without replay; no unbounded waiting queue. Bounds are node-local and per-listener, not shared backend-wide across listeners or fleet nodes. Fresh real Windows/Linux CI required.

## Shutdown admission probe race

Ubuntu post-merge job 141203073252 (run 46216940819, main b8c2df92) encountered a real connection reset during the SIGTERM admission-probe connect, after both established streams were verified and the signal delivered. The acceptance harness previously handled only connection refusal and terminated on reset. A reset is not evidence that the listening socket is closed; the shared Linux/Windows probe now records it and continues only within the original three-second deadline until actual connection refusal. The test exercises reset followed by refusal, persistent resets and successful connections, and retains the real process drain, established transaction, EOF, bounded shutdown and UDP release assertions. No shipping engine changes or relaxed acceptance gates; the exact reason for the kernel reset is not inferred from this trace. Fresh Windows and Ubuntu real-socket CI required.

## Native service lifecycle

The L4 process now registers a Windows SCM host as GatewayCoreL4 when launched by SCM, propagating native stop to the existing bounded drain path. Console and Linux SIGTERM operation remain unchanged. ops/systemd/gatewaycore-l4.service is an opt-in isolated service template; provision the dedicated gateway-l4 identity and protected matching plan/config before enabling it. It does not install itself. The disposable hosted CI fixture starts the actual L4 binary via SCM/systemd, verifies real TCP and UDP echo, stops and checks listener release, forces a real bind conflict, restores exact old plan/config bytes and verifies the restarted service. SCM Running or systemd active alone is not readiness. This test is L4-only, and restoration is controlled by the fixture, not the cross-engine coordinator. Shipping dual-engine authority, service ownership/ACL checks, signed rollout, HTTP/HTTPS and automatic coordinator rollback remain separate acceptance gates.


## Experimental shared native source-IP persistence

For specifically selected SourceIpHash listeners only, GATEWAY_L4_PERSISTENCE_FILE and GATEWAY_L4_PERSISTENCE_SHA256 point to a protected, independently pinned JSON configuration. Fields: fleetScope, configurationSha256 (uppercase SHA-256 of the exact local L4 configuration bytes), redis (authenticated standalone TLS primary connection string), hmacKeyBase64 (shared 32 random bytes), listenerNames (1–20 exact native names), capacity (1–4096 per listener), lifetimeSeconds (1–86400). Use protected owner-only file and parent directory, restrictive Windows ACLs and no links. Identical fleet scope, keys and logical listener settings except bind address/port are required across nodes. UDP listeners must have exact application probes. The shared table stores only HMAC client digests and canonical endpoint digests; local per-listener/backend capacity, health and drain checks remain mandatory. Unavailable/invalid authority, full table, or unavailable bound endpoint refuses new TCP flows or drops new UDP datagrams. Existing TCP connections and UDP relays are not migrated or replayed; existing UDP endpoint sessions remain until local expiry. An inline new UDP binding lookup can delay other datagrams up to the configured Redis command timeout; not a throughput or real-time guarantee. Concurrent lookups are bounded to 64 per process, no waiting admission queue. Fixed expiry is not sliding. Use one fenced authoritative primary with persistence and no eviction; no replica promotion or stale restore guarantee. No production credential provisioning, physical performance, or real two-gateway acceptance claimed until CI and independent review.

### Mandatory native shared authority

Set `RequireSharedPersistence: true` on each approved SourceIpHash listener that must use the shared authority. The signed schema rejects a different policy and requires application probes for UDP. The protected host file's selected listener names must exactly match the required listener set. Missing settings or independent pin prevents process readiness before socket reservation; partial provisioning cannot silently enable local source hashing. The native preflight editor exposes this flag. Existing listeners without the flag retain their previous behavior.
