# ADC roadmap requirements tracker

Baseline: customer main 961b4385f68f535671c48de6d3b3d4fc03220542, frozen candidate run 46130189104 (33/33). The completed software candidate is not completion of broader ADC roadmap. Scope below follows the owner-directed order; no new runtime capability is implied by UI exposure. Physical and production acceptance is tracked only in #36.

## Phase 1 — ADC frontend redesign

Current comparison: Overview has a route-to-cluster-to-destination snapshot but no dedicated ADC navigation, search or contextual direct operations. Reusable objects exist as snapshots. Independent engines and host bindings must not be conflated with route objects. The capability register contains older baseline terminology and is not live deployment evidence. Existing reviewed editor and API contracts must be reused; no direct live-write shortcut.

| ID | Requirement and acceptance | Evidence implementation | Gate status |
|---|---|---|---|
| P1-01 | Dedicated responsive service-map navigation; approved revision and draft state visible; show actual route, listener reference, cluster, policy, member address/weight/role/configured state, empty and unreferenced groups. Search by route/host/group/member. Never imply live VIP/health. | app.ts/app.js, index.html, style.css; existing Chromium + live Kestrel test | Accepted in #592; exact head 560bf023 (53/53) |
| P1-02 | Direct route/group/member/policy/monitor/persistence/listener actions use existing reviewed editors; drain/resume and enable/disable remain local draft; cancellation and reload preserve approved state. Viewer has no map mutation affordances. | ADC browser workflow in tests/E2E/management.spec.mjs; existing API change approval tests | Accepted in #592; exact head 560bf023 (53/53) |
| P1-03 | API-backed explicit implemented/partial/unavailable coverage; list scope limits and evidence reference; separate L4/DNS and snapshot catalogs; no feature-deployment or production claim. | CapabilityRegistry.cs; real_control_center.py and Chromium feature coverage checks | Accepted in #592; exact head 560bf023 (53/53) |
| P1-04 | Authenticated API: anonymous access denied, all roles inspect same approved state, no mutation on map/coverage inspection; approval workflow requires different administrator; browser shows approved route and read-only Viewer after approval. | real_control_center.py + management.spec.mjs; existing real API approval/RBAC/CSRF tests | Accepted in #592; exact head 560bf023 (53/53) |
| P1-05 | Exact-head Windows/Linux build, frontend reproducibility, real Chromium and API checks, no regressions, independent approval, merged-main verification. Capture exact head/run evidence before marking phase complete. | control-center-ci.yml, e2e-real-control-center.yml, required repository checks | Accepted; merge a0e525f4, 38/38 post-merge checks |

## Later phases (do not start before Phase 1 acceptance)

| Phase | Current state | Remaining acceptance |
|---|---|---|
| 2 Virtual servers and reusable objects | Partial: isolated L7 sockets, reusable catalogs, independent snapshots and signed fleet materialization | Typed L4/L7 registry and conflicts, safe object-reference lifecycle, migration, deletion guards, runtime binding/rollback and browser/API tests |
| 3 Advanced balancing and persistence | Partial: tested bounded HTTP/TCP algorithms and secure HTTPS affinity | Complete agreed advanced profiles, protocol-specific selection and persistence, expiration/recovery, actual runtime and failover evidence |
| 4 Health monitors and templates | Partial: HTTP/TCP compound probes and reusable snapshots | Bounded protocol-specific monitors, reusable lifecycle, validated application templates and positive/negative actual traffic |
| 5 Network management | Partial: inventory, Linux VLAN observation, VIP fencing | Authorized platform IP/interface/VLAN/routing/NAT/SNAT lifecycle, preflight, journal/rollback and actual OS tests; physical environment under #36 |
| 6 Security and access | Partial: TLS/CIDR, WAF, quotas; app SSO unavailable | Application identity-aware access, policy enforcement, isolation, security regressions, bounded admission and upstream mitigation; no appliance throughput claim |
| 7 Observability, CLI, SOP and training | Partial: local telemetry, diagnostics CLI and operator manual | Unified service analytics, scoped CLI, audit/privacy, validated offline docs and training workflows, final integrated regression and release handoff |

Every implementation item requires a reviewed PR, exact-head evidence, backend/API/browser/traffic tests as appropriate, no weakening of security/approval or production gates, and merged-main verification. Update this tracker with exact commit and workflow links after review. Earlier frozen artifacts remain the physical-test baseline until a new candidate is explicitly accepted.

## Phase 2 — active development (reconciled main 3599f6d0)

Phase 1 merged after independent approval at 560bf023031e3145ef1df05c82fa72d48b11576f (53/53); main a0e525f49dd9a930c5ca3114061871b965ecb040 (38/38 checks, 13/13 workflows). Browser/API Actions run `46137456705` and full application Actions run `46137456594`.

| ID | Acceptance criterion | Implementation / evidence | Status |
|---|---|---|---|
| P2-01 | Opt-in persistent reusable group link; legacy independent snapshots unchanged; materialized enabled/disabled membership, address, weight, role, policy and active monitor match reviewed catalog. Reject dangling and divergent references on controller and signed receiver. | ServiceGroupCatalog, FleetAdcContract, unit tests | Merged in #593 at 88b493ec; final integrated evidence pending |
| P2-02 | Guided linked creation, explicit synchronization and unlink; retained member drain/disabled state and unrelated settings preserved; deletion blocked while linked. No unapproved live write. | Existing reviewed draft, browser and real API acceptance | Merged in #593 at 88b493ec; final integrated evidence pending |
| P2-03 | Unified typed L4/L7 listener model with conflict checks (HTTP3 UDP included), protected management and metrics, actual runtime binding and restart/rollback contract. | Existing VirtualServiceBinding, GatewayListenerIsolation, EngineConfigContract | Typed startup contract merged in #594 at 8f15b509; integrated native rollback pending |
| P2-04 | Complete cross-engine reusable object lifecycle, migration, signed fleet rollout/recovery and real socket/browser/API acceptance. | Pending integration and exact-main evidence | Pending |
| P2-06 | Operator candidate plan editor from the ADC service map, current-plan initialization or explicit legacy placeholders, positive and negative real browser validation, Viewer exclusion, no writes or deployment claims. | app.ts/app.js, management.spec.mjs, operator SOP | Merged in #596 at 9a511950; integrated evidence pending |
| P2-05 | Authenticated validation-only listener transition preflight; reserved gateway identities, protected base, approved route deletion/protocol guards, transport conflict checks, unchanged approved config; legacy migration preview makes no runtime claim. | AdcListenerPlan, preflight API, FleetConfigSignatureTests, real API and Chromium | Merged in #595 at b8c2df92; integrated evidence pending |

The linked HTTP group increment does not create a unified L4/L7 registry or claim Phase 2 complete. No runtime mutation without reviewed materialization; physical #36 unchanged.

| P2-07 | Reversible transition receipt with normalized plan identity, forward/reverse static route compatibility and shipping gateway socket-shape checks; legacy migration cannot claim rollback. | AdcListenerPlan, authenticated preflight, FleetConfigSignatureTests and real Chromium | Merged in #598 at fe74760d; integrated evidence pending |

P2-07 is a validation contract increment; signed distribution, durable deployment journal, real process restart, rollback and full cross-engine lifecycle remain pending.

#598 regression candidate: repeat 6 artifact shows isolated 1023ms survivor heartbeat gap overlapping two canceled probes. Lab ingress timeout 600ms, interval 250ms, fall=2 unchanged; new 1050ms readiness-only sole-survivor regression. Existing measured 2s kill, 400/400, graceful, non-replay and all-down gates remain. No production-default or root-cause claim; fresh CI required.


P2-08 proposed: local durable deployment intent and exact snapshot evidence state machine, private file and exclusive writer, restart/reopen and negative tests. No privileged caller, signed distribution, real service restart or runtime rollback yet. CI and independent review pending.


P2-08 reviewer correction: Windows private-state directory, file ACL and owner enforcement with real permissive directory/journal/lock rejection tests. Reconciled to #598 merged baseline; fresh exact-head CI and independent review required.


P2-09 proposed: target-bound signed exact-byte deployment bundle, authority-scoped coordinator, backup readback, verified commit and compensation/recovery contract. Fault injection tests use a deterministic runtime adapter; actual protected backup implementation, signed transport, Windows/Linux service adapters, runtime socket verification and integrated acceptance remain pending.


P2-10 proposed: schema-2 journal persists exact raw manifest digest; immutable transaction archive with protected ACL/no-follow storage, flushed non-overwrite publication and exact-byte readback. Real filesystem regression tests. No live service file restoration or process restart claim; CI and review pending.


P2-11 proposed: native L4 Windows SCM service host and isolated Linux systemd template; real hosted SCM/systemd TCP/UDP start/stop/bind-conflict/exact-byte restoration fixture. No cross-engine coordinator wiring or production installation claim. Fresh CI and review pending.


P2-12 proposed: coordinator directly uses protected backup archive; fixed-file runtime verifies private files, preserves security metadata, orders dual-engine stop/write/start and compensates unreadable partial configuration. Real filesystem automatic rollback test with service fault double; native owned service adapters and real protocol probes remain pending. Fresh CI/review required.


P2-13 proposed: complete per-data-listener protocol probe coverage, bounded actual HTTP/TLS/TCP/UDP application checks, certificate pin/chain/name verification, exact HTTP/3 version and fail-closed missing/wrong response. Real loopback protocol fixture tests, not shipping engine integration. Native owned dual-engine control, management readiness, HTTP/3 positive and automatic real-service rollback remain pending.


P2-14 proposed: fixed-name native SCM/systemd controller with locally pinned service definition, authority checks, bounded native commands and stable process identity. Actual disposable L4 controller smoke wired into hosted service workflow; not yet executed on this head. Full dual-engine/fenced adapter, socket ownership, shipping runtime rollback remain pending.


P2-15 proposed: single native deployment composition root, explicit trusted policy boundary, per-engine process/socket ownership checks before and after actual protocol probes; real local TCP/UDP ownership negatives and native L4 owned socket smoke. No shipping policy registration or actual dual-engine rollback claim. Fresh CI/review required.


P2-16 proposed: authenticated isolated management readiness route and bounded mTLS client verifying loaded manifest and active gateway config hash, with existing session/privacy credentials and no bypass. Unit evidence and browser negative checks. Positive native service management proof and protected production credential lifecycle pending.


P2-17 proposed: concrete protected host approval, exact transaction and snapshot allowlist, local exclusive lock and existing authenticated persistent FleetQuorum.Assert integration, shipping L4 config validation and authenticated management probe. Explicit privileged composition entry point; external quorum acquisition/release, trusted gateway validator/probe provisioning, shipping registration and actual dual-service acceptance remain pending.


P2-18 proposed: durable acquisition intent and actual existing FleetQuorum acquire/assert/recover/release adapter; approval schema 2 minimum epoch, signature before acquisition, exact terminal journal required for immutable completion, lost response and unresolved-state tests. No live Raft fault or real dual-engine acceptance claim. Single-node transaction scope only; shipping registration remains pending.


P2-19 proposed: real existing pinned-mTLS Raft acceptance exercises actual ADC lifecycle under majority/minority partition, restart and completion; real QUIC Kestrel acceptance invokes actual ADC readiness checker and TLS pin rejection. Terminal evidence in quorum fixture synthetic; no integrated service rollback claim. Shipping gateway listener settings fourth-file transaction gap identified. CI and review pending.

## Main reconciliation — 2026-11-30

The original frozen physical candidate is unchanged. Main verified at `3599f6d0079f45d7daaa9579258bf39ffef893be` (five reported push workflows passed). The earlier proposed entries above are historical development descriptions; the following merge evidence supersedes their proposed status, not their acceptance limits.

| Scope | PR head | Merge on main | Status |
|---|---|---|---|
| P2-03 typed socket startup | #594 `f936f72a` | `8f15b509` | Merged; integrated native rollback pending |
| P2-05 preflight | #595 `3e94604d` | `b8c2df92` | Merged |
| P2-06 candidate editor | #596 `fa3dc8a3` | `9a511950` | Merged |
| L4 shutdown regression | #597 `da2f6d4f` | `527429c7` | Merged |
| P2-07 reversible transition | #598 `7725132b` | `fe74760d` | Merged |
| P2-08 deployment journal | #599 `d688ef1e` | `6c7d11e6` | Merged |
| P2-09 signed coordinator | #600 `c13aabf6` | `8f6e2e6d` | Merged; adapter integration pending |
| P2-10 durable archive | #601 `d47c88d6` | `bed1b1b1` | Merged; live restore integration pending |
| P2-11 native L4 | #602 `7d122daf` | `3599f6d0` | Merged; cross-engine integration pending |
| P2-12–19 | #603–610 | Not merged | Incomplete; native deployment, independent production identities, licensed authority and full acceptance pending |

Exact main push workflow evidence: Actions runs `46376787507`, `46376787584`, `46376787498`, `46376787525`, `46376787682`. No Phase 3–7 completion inferred. #36 remains the sole physical/production acceptance gate. Phase 2 must pass actual Windows/Linux integrated acceptance, independent review and merged-main verification before it is marked complete.

## Integrated main evidence — 2026-11-30

Main `c61618d89e6e2fd6445b5d93365be6730d95a285` contains #603–610: #603 `50927df9`, #604 `7fde7cd0`, #605 `73a7b29e`, #606 `cda77fbd`, #607 `74e0a56b`, #608 `31523493`, #609 `60bbd15c`, #610 `c61618d8`. These supersede the historical not-merged entries. Native dual-engine acceptance (Actions run `46405134540`) passed all three jobs: actual ordinary Windows SCM and Linux systemd signed deployment and rollback, and licensed Linux native deployment/rollback under real three-member Raft. Browser/API acceptance (Actions run `46405134476`) and L4 socket acceptance (Actions run `46405134153`) passed. At inspection 18 of 19 push workflows passed; separate quorum workflow (Actions run `46405134395`) was running. P2-03 and P2-08–19 are implemented and merged with the above evidence and limits. P2-04 and overall Phase 2 remain open: independently provisioned service identities and protected customer install/credential lifecycle, licensed Windows integrated authority, complete cross-engine object lifecycle and final independently reviewed exact-main evidence. The deployment operator supports dedicated single-node transactions, not an all-fleet atomic commit. Physical acceptance #36 and the frozen physical candidate are unchanged.

P2-20 proposed: protected shipping operator path-layout validation before distributed acquisition, and actual Windows/Linux hard-link refusal regression. No service-principal, production installer, Windows licensed quorum or full Phase 2 completion claim. Fresh exact-head CI and independent review required.

P2-21 proposed: native process-principal binding to SCM account SID / systemd UID, plus read-only shipping identity verification of distinct non-shared Gateway, L4 and controller principals. Existing real L4 lifecycle fixture exercises actual configured principal checks; contract tests reject shared and built-in engine identities. Separate identity provisioning, actual dual-engine access separation, Windows licensed authority acceptance and final integrated review remain required. Fresh CI and independent review pending.

P2-22 proposed: fresh offline account/storage commissioning. Linux creates locked distinct non-login users and read-only shared configuration group; Windows registers distinct virtual service accounts disabled and protects per-role state directories. Hosted tests exercise actual Linux credential access and actual Windows SCM registration and ACL readback; platform tools and documentation staged in offline handoff. No active runtime access integration or installer activation claim. Exact-head CI, protected credential import, distinct-identity dual-engine rollback, licensed Windows Raft and independent review remain pending.

P2-23 proposed: opt-in schema-2 commissioned active configuration access, fixed paths and independent pinned service principal checks, exact Linux group/owner/mode and Windows approved service SID reader ACL checks, existing native stopped-engine replacement and recovery path. No changes to private credential/backup/journal validation. Actual commissioned service environment, configuration import, native independent-principal traffic and rollback, and licensed Windows authority still require acceptance. Fresh CI and independent review pending.

P2-24 proposed: fixed inventory, independently hash-pinned local bootstrap import on Windows/Linux, private sources and no-overwrite role-specific outputs; Linux commissioning fixes read traversal for no-follow private-file reads while keeping controller files isolated. Hosted import tests reject wrong digest, tampering and repeat import, and check exact active file readback. Synthetic certificate bytes are not valid startup credentials. Actual certificate validation, service environment and activation, license/quorum provisioning, independent-identity native rollback and Windows licensed acceptance remain open.

P2-25 proposed: managed Linux Gateway runtime recognizes only fixed commissioned paths under the dedicated non-root account; refuses direct routing publication. Hosted dual-engine acceptance adds actual imported TLS/DP credentials and independent Linux native service identities with real traffic and signed rollback/commit using the disposable local fixture authority. Fresh exact-head evidence required. Commercial separate-principal quorum, Windows managed runtime/activation, license provisioning and installer integration remain open.

P2-26 proposed: Windows managed Gateway fixed service-SID/environment and separate DPAPI state; fresh provisioning refuses legacy state, records disabled service environment; hosted Windows independent native rollback/commit fixture using real imported disposable TLS and local signed authority. CI evidence pending. Commercial authority and installer lifecycle still open.

P2-27 proposed: fixed private permanent controller licensing lifecycle and separately pinned quorum credential import, real read-only authenticated majority verification, local controller deploy/recover requiring schema-2 provisioned active storage. No engine license key sharing or mutation of quorum during verification. Commercial role-specific engine licensing, transactional installer activation, licensed native end-to-end acceptance and final CI/review remain open.

P2-28 proposed: permanent non-root Linux Gateway/L4 commercial role entitlement commands, precommit signed feature/binding/deployment scope checks, fixed role storage and managed commercial L4 startup paths; real licensed hosted role provisioning tests under both accounts, cross-binding refusal and private key access denial. Windows role commissioning, transactional installer activation, and licensed independent-identity integrated rollback remain open.

P2-29 proposed: Windows permanent virtual service-account DPAPI role licensing through fixed controller-written SCM one-shot job, no listeners, role-specific state, fixed import binding/features/scope and replay nonce. Disabled-service orchestration retains job marker on unconfirmed stop and never copies keys. Signed-package hosted SCM acceptance and transactional traffic activation remain open.

P2-30 proposed: protected fresh activation intent, same local host lock and Raft transaction authority, pinned initial snapshot and signed grant, native L4/Gateway start and authenticated readiness, stopped-baseline rollback with durable terminal receipt and exact recovery. Automatic startup-mode transitions, initial management bootstrap, upgrade rollback, real integrated licensed activation and independent review remain open.

P2-31 proposed: initial activation optional pinned private administrator input, real isolated pinned mTLS bootstrap/login, exact policy revision acknowledgement, CSRF and real in-memory session cookies; refuses interactive OTP/SSO rather than bypassing it. Ordinary deployment continues to require the pre-provisioned session file. Fresh actual signed-package integrated startup and rollback, boot configuration and existing-install upgrades remain open.

P2-32 proposed: post-commit native automatic startup, exact Windows startup-mode projection and pinned Linux systemd enablement; durable intent and recovery, restore manual boot on partial failure without changing active runtime. Native reboot acceptance, full commercial installer and upgrade rollback remain open.

## Phase 4 — linked monitor profile synchronization (proposed)

The Control Center can explicitly synchronize a changed monitor profile to
runtime groups linked through service-group templates. The draft operation
preflights all targets, preserves unrelated group and destination settings,
and leaves independent snapshots unchanged. Operators review and submit the
result through the existing two-person approval flow. Backend and signed
fleet validation still reject divergent linked snapshots. Browser regression
covers cancellation, synchronization and snapshot isolation. Exact-head CI
and independent review remain required.

### Phase 4 — native authoritative DNS monitoring (candidate)

Native UDP listeners can opt into an application-aware DNS A/AAAA probe
through `UdpDnsProbe: { "Name": "health.example.test", "ExpectedAddress": "192.0.2.1" }`.
The address must be a canonical IPv4/IPv6 literal, the query name an ASCII
hostname without a trailing dot. The native editor and signed agent validator
reject mixed text/DNS probes; the existing 1–60 second interval and 500 ms
per-backend deadline apply. The query is non-recursive, with a fresh random
transaction ID and a connected UDP socket. Only bounded direct authoritative
answers for the exact question, class, type and expected address are accepted;
aliases, delegated/recursive answers and additional sections are unsupported.
New sessions are suppressed when no DNS-validated backend is healthy. Existing
UDP sessions keep their existing lifecycle; legacy text probes retain their
previous availability behavior. Protected health evidence uses the existing
observed status, not the probe query or response contents.

This is a native monitor increment, not a unified reusable L4/L7 profile
lifecycle. Exact-head Windows/Linux and browser CI plus independent review
are required. No signed rollout, production or physical HA acceptance claim.

### Phase 4 — native TCP application response monitoring (candidate)

A TCP listener can opt into a bounded raw-byte request and expected response
prefix with `TcpApplicationProbe`. The signed schema and startup validate
canonical Base64, 512-byte limits, protocol, and incompatibility with PROXY
v1. A server-first banner may use an empty request. The 500 ms combined
connect/write/read deadline does not treat a successful connect or partial
response as application readiness. The prefix may span multiple TCP reads.
New streams require fresh successful evidence; the engine rechecks before
and after connecting upstream and never replays or drops an established
stream merely because a probe fails. Legacy connect-only listeners keep their
previous fallback behavior. Probe bytes are not included in health evidence.
The candidate editor supports save/load and remains validation-only.

Real-socket tests cover wrong, fragmented, partial and delayed responses,
new-flow refusal, established-flow preservation and recovery. This does not
implement HTTP-aware status/body matching, TLS probes, a unified cross-engine
profile registry or deployment. Hosted exact-head CI and independent review
remain required.

### Phase 4 — reusable native monitor snapshots (candidate)

Native configurations may add at most 100 exact-ID `MonitorProfiles` entries.
Each is a protocol and a bounded `Settings` snapshot of the existing TCP
application-prefix, UDP text, or direct authoritative UDP DNS probe fields
(including the respective explicit interval). A listener may set
`MonitorProfile` to link its inline monitor fields to an exact profile ID.
The signed agent validator and native startup share one validation contract.
Editing a referenced profile without explicitly synchronizing all linked
snapshots fails; removing the link retains the inline settings independently.
Deleting a still-referenced profile or crossing TCP/UDP is refused. A profile
does not implicitly change forwarding or native persistence scope: the
existing inline monitor policy remains authoritative after validation.
The native draft editor can save, apply linked or independent snapshots,
synchronize, unlink and delete unused profiles. All operations remain unsigned
drafts until complete validation and reviewed deployment. A single combined
L4/L7 catalog remains pending. No change to deployment approval or physical gate #36.
