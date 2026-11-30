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

## Phase 2 — active development (base a0e525f4)

Phase 1 merged after independent approval at 560bf023031e3145ef1df05c82fa72d48b11576f (53/53); main a0e525f49dd9a930c5ca3114061871b965ecb040 (38/38 checks, 13/13 workflows). Browser/API Actions run `46137456705` and full application Actions run `46137456594`.

| ID | Acceptance criterion | Implementation / evidence | Status |
|---|---|---|---|
| P2-01 | Opt-in persistent reusable group link; legacy independent snapshots unchanged; materialized enabled/disabled membership, address, weight, role, policy and active monitor match reviewed catalog. Reject dangling and divergent references on controller and signed receiver. | ServiceGroupCatalog, FleetAdcContract, unit tests | Merged in #593 at 88b493ec; final integrated evidence pending |
| P2-02 | Guided linked creation, explicit synchronization and unlink; retained member drain/disabled state and unrelated settings preserved; deletion blocked while linked. No unapproved live write. | Existing reviewed draft, browser and real API acceptance | Merged in #593 at 88b493ec; final integrated evidence pending |
| P2-03 | Unified typed L4/L7 listener model with conflict checks (HTTP3 UDP included), protected management and metrics, actual runtime binding and restart/rollback contract. | #594 merged listener contract, safe startup and signed API staging; coordinated runtime restart/rollback remains pending | Partial; #594 exact-head 69 passed, 1 skipped, independent approval; main verification pending |
| P2-04 | Complete cross-engine reusable object lifecycle, migration, signed fleet rollout/recovery and real socket/browser/API acceptance. | Pending integration and exact-main evidence | Pending |
| P2-06 | Operator candidate plan editor from the ADC service map, current-plan initialization or explicit legacy placeholders, positive and negative real browser validation, Viewer exclusion, no writes or deployment claims. | app.ts/app.js, management.spec.mjs, operator SOP | Proposed; CI and review pending |
| P2-05 | Authenticated validation-only listener transition preflight; reserved gateway identities, protected base, approved route deletion/protocol guards, transport conflict checks, unchanged approved config; legacy migration preview makes no runtime claim. | AdcListenerPlan, preflight API, FleetConfigSignatureTests, real API and Chromium | Implementation proposed; exact-head CI and independent review pending |

The linked HTTP group increment does not create a unified L4/L7 registry or claim Phase 2 complete. No runtime mutation without reviewed materialization; physical #36 unchanged.

## Execution handoff — 2026-11-28 (GitHub check-run snapshots)

This handoff is stored on a dedicated engineering branch so it does not invalidate running acceptance heads. Do not merge this branch wholesale; incorporate the evidence into the tracker on the next eligible implementation/reconciliation branch. Refresh actual refs, checks, reviews and owner freeze before any mutation. The earlier frozen release and issue #36 are unchanged.

| Item | Exact revision | Evidence / observed checks | Gate |
|---|---|---|---|
| #594 | f936f72ae8257ba7726162c69f1497677732d8fc | 69 passed, 1 skipped, approved by designated independent reviewer on that head; merged | Increment accepted, not full Phase 2 |
| main | 8f15b509f7e9f6f5c549be0169de1fdcb1b30cfd | tree identical to approved #594 head; 38 passed, 10 running, 0 failed at last refresh | Post-merge CI pending |
| #595 | 3e94604d0d37c6b01077c1837a066ed97524fd63 | prior bae4eeef 57 passed, 1 skipped; reconciled by two-parent commit preserving its exact source tree; retargeted main, marked ready and requested independent review; fresh 2 passed, 8 running, 46 queued, 1 skipped, 0 failed | Wait for required checks and independent exact-head approval; no merge before main passes and freeze cleared |
| #596 | 48b77e7cf51ca4935bd4461d1c16f45bb8d4a094 | prior 41fe6ef0: 46 passed, 1 skipped, 2 failed; Windows job 141059702602 and Ubuntu 141059702418 generated JS reproducibility; applied actual pinned TypeScript 5.9.3 compiler diff, verified committed JS blob 2a85de6677568dd5f77fcff47e20bdc88614e41d matches compiler output prefix 2a85de6; no source/test relaxation; reconciled #595 ancestry; fresh 2 running, 43 queued | Draft, retarget after #595 accepted; fresh checks/review pending |

Next action: recheck main 8f15b509, inspect any failures at actual job logs; then #595 exact-head required checks and independent review, merge only if eligible and verify main. Retarget/reconcile #596 preserving both trees; verify frontend reproducibility and actual browser acceptance before review/merge. Then complete coordinated editable listener/reusable object lifecycle, signed plan distribution and recoverable safe runtime binding; proceed Phases 3–7 and final offline release checks in dependency order. Do not close incomplete issues or claim physical/production availability. External gates: independent review and CI execution, plus any active owner freeze. No further code phase accepted by this snapshot.

## Subsequent verified gates — 2026-11-28

- main 8f15b509: all 48 check runs successful; post-merge verification complete for #594.
- #595 3e94604d: 57 successful, 1 skipped; reviewer comment on old head bae4eeef is not approval of reconciled head. Await genuine approval.
- #596 48b77e7c: 46 successful, 1 skipped, 2 failed. Generated JavaScript failures resolved; Windows HA repeat 5/10 (job 141068001471) and aggregate evidence gate (141070847441) fail. Prior log investigation identified healthy-edge routability after slow upstream request, before gateway termination; root cause not established. Do not relax thresholds or classify as transient without evidence.
- Next: isolate HA failure from diagnostic evidence, implement regression-backed correction, rerun required checks. Preserve reviewed heads and frozen artifacts. No phase completion or production acceptance claim.

## 2026-11-29 — HA artifact investigation and correction

- main 8f15b509: 52/52 checks passed. #595 3e94604d remains 57 passed, 1 skipped; requested independent approval still missing. No merge.
- Failed #596 artifact 15275117079, run 46173841777: ingress logged two active probe timeouts and both gateways Unhealthy at 18:14:14.482 UTC. All 100 post-slow requests returned 503 (no available destinations), after successful 700ms response. No proven underlying reason for simultaneous probe delay. This rules in active health ejection as the immediate mechanism.
- #596 new head 8863d5a6aef212ba213396cd1365f29ac06cea80: lab ingress uses existing RiseFall rise=1/fall=2, unchanged probe interval/timeout and original acceptance thresholds; new simultaneous one-shot readiness probe cancellation, continuous zero-error data traffic, counter tests, and HA documentation. Fresh required CI and independent review pending. Snapshot: {"skipped":1,"queued":28,"in_progress":20,"success":2}.
- Next: inspect fresh Windows 10x HA, Linux integration, frontend and other required checks; correct any failures without lowering measured gates. Review/merge #595 only after exact-head approval and freeze clearance; then reconcile #596 to verified main. Complete coordinated listener/reusable objects, then phases 3–7 and offline release. Physical #36 unchanged.

## 2026-11-29 — #595 merged; #596 reconciliation; L4 integration blocker

- #595 merged at b8c2df9298df7fb259c283ea6c7fa3f9d6784b3b. Its merge tree is identical to 3e94604d. Main checks: {"success":43,"failure":1,"in_progress":1}. Ubuntu L4 job 141203073252 failed; do not declare integrated main green.
- #596 old head 8863d5a6: 51 passed, 1 skipped; reviewer requested reconcile and clarified HA fixture evidence only. Reconciled non-force to main at ce264c060dea2105a4082a9c522fc16a69eb93cf with identical source tree; compare 11 ahead, 0 behind, only intended nine files. Fresh checks {"skipped":1,"queued":17,"in_progress":18,"success":15}. Draft, no merge until main L4 fixed, re-reconciled if needed, exact CI and independent approval.
- #597 da2f6d4f190cf66237d5d4d16594310ef9388f24 created independently from main. Failed Ubuntu stack is SocketError.ConnectionReset at ValidateGracefulShutdown connect line 376 after signal delivery. Test previously only handled refusal. Shared probe continues through reset within original three-second limit, still requires actual refusal, includes regression for reset/refusal and no false success; shipping engine unchanged. Underlying reason for reset not proven. Fresh checks {"queued":17,"in_progress":1}; independent review requested. Next: verify both OS L4 real-socket checks and all required CI; review/merge only if eligible and freeze cleared, verify main; then reconcile #596 with accepted main and rerun CI before review/merge. Complete Phase 2 runtime deployment thereafter. #36 unchanged.

## 2026-11-29 — #597 merged; #596 reconciled; P2-07 implementation

- #597 merged as 527429c70477d4941228db2f0470822a65ef483b after exact head da2f6d4f review/CI. Exact checks {"success":19}; merged-main checks {"success":18}. This accepts the L4 shutdown probe harness correction, not production behavior.
- #596 previous ce264c06 finished 51 passed, 1 skipped. Reconciled with #597 using its exact two blobs and both parent histories; head fa3dc8a39c2fa89e1a3aae3dd45c012ebc0bc347 is zero behind main, compare only nine intended files. Draft retained; fresh checks {"skipped":1,"queued":13,"in_progress":19,"success":26}. Obtain exact-head approval after full CI and verify main after eligible merge.
- #598 stacked draft head 9a54e7e47bc25ab7ff16460c0f0d30f703d4f330 adds reversible static transition receipt and shipping gateway shape checks, unit and actual Chromium API tests, docs. Fresh checks {"queued":53,"in_progress":1}. No deploy or rollback runtime claim. Next: exact-head checks/review #596, retarget #598 after parent merge, then durable signed coordinated plan/engine deployment journal with real restart/rollback acceptance. No changes to frozen artifacts/trust pins or #36.

## #598 HA investigation — 2026-11-30

Exact head 9a54e7e47bc25ab7ff16460c0f0d30f703d4f330: 55 passed, 1 skipped, 2 failed (Windows repeat 6/10 job 141213424595 and aggregate 141215246768, run 46220359846). Downloaded artifact 15293802206: isolated probe injection 2800/2800 and graceful 1920/1920 passed; last observed fault failure 1520.3 ms, within 2s. Later surviving gateway-2 probe canceled twice at 03:32:46.504 and 03:32:47.005 UTC and marked Unhealthy at 03:32:47.006. All 400 final requests returned 503 due to no available destinations. Subsequent gateway-2 ping responses logged 200; precise transport/scheduling cause unproven. No source correction claimed. Next isolate probe timeout under sustained load/single survivor, reproduce and correct without weakening existing zero-error, fail-closed or 2s gates. #598 remains draft stacked on #596, no merge or frozen changes.

## 2026-11-30 — #596 merged, #598 survivor correction candidate

- #596 merged as 9a5119502ade66233cea974295061220dcead054; current main check snapshot {"success":34,"in_progress":4}. #598 now retargeted/reconciled, exact head 7725132be3bf384fb27bf49671a4f7c6938cdbaa, zero behind main, fresh checks {"skipped":1,"queued":40,"in_progress":16,"success":1}.
- Artifact independently inspected: gateway-2 isolated 1023.34ms heartbeat gap (03:32:46.049–47.073 UTC), 22 pending work items on resumption; both canceled probes overlap this gap, other process heartbeats continued. Underlying GC/OS/transport cause is unproven.
- Lab ingress probe timeout tuned 250→600ms; interval 250ms, fall=2, passive reserve and original measured <=2s, 400/400, graceful, no-replay and all-down gates unchanged. Added actual sole-survivor 1050ms readiness-only interruption regression with canceled probe, recovery and zero failed data requests. No production default change. Review comment posted; draft retained until all required checks pass. Next inspect Windows matrix / Linux real HA and all other exact-head gates, fix genuine failures, independent approval, merge only when freeze and main verification permit. Physical #36 unchanged.

## 2026-11-30 — P2-08 deployment journal implementation

- #598 exact head 7725132be3bf384fb27bf49671a4f7c6938cdbaa left unchanged; checks {"success":57,"skipped":1,"in_progress":1}.
- #599 stacked draft a3d9973e0e6f1cffaa64ff00b79331b6ed62c38f: local protected deployment journal pins normalized plan, gateway/L4 config digests, approved revision, sequence and transaction; intent before side effect; exact dual-engine evidence for terminal transition; reopen, stale/replay, wrong digest, unready engine, corrupt and competing owner tests. CI {"queued":19,"in_progress":19}. No privileged coordinator, signed distribution, actual runtime observation/restart/rollback or physical acceptance claim.
- Next: verify #598 CI and independent approval, merge only when main/freeze eligible. Reconcile #599 after parent merge and verify exact-head tests; implement privileged signed coordinator and runtime recovery separately. Completion-gates automation read unavailable (action 404); no main or frozen changes, new distinct PR branch only. #36 remains open.

## 2026-11-30 — P2-09 signed deployment coordinator

- #598 exact head 7725132be3bf384fb27bf49671a4f7c6938cdbaa: {"success":58,"skipped":1}. Marked ready and requested independent final review from designated reviewer. No merge by this execution.
- #599 a3d9973e0e6f1cffaa64ff00b79331b6ed62c38f: {"success":41,"skipped":1}. Draft awaiting accepted parent; no source change.
- #600 stacked draft c9d023f9268034df1f949957fbb63fbe5838d234: immutable bounded signed bundle, target-specific purpose/transaction namespace using existing V2 envelope, exact engine config hashes and normalized manifest identity, signed exact manifest bytes, authority-scoped journal coordinator with backup readback, verified commit and compensating recovery. Deterministic adapter tests tampered/expired/wrong-target grants, partial replacement, failed rollback, recovery and replay. CI {"queued":16,"in_progress":20,"success":2}. Not wired to shipping process; real protected backup, approved trust/fencing adapter, signed distribution, Windows SCM/Linux systemd restart, independent live socket/health evidence and actual rollback remain required. Recovery currently pins normalized manifest identity and both exact engine config digests; exact manifest bytes on recovery need persistence/verification in the next backup increment. No full Phase 2 claim.
- Next: inspect exact-head CI and independent approval #598, verify freeze before any merge; reconcile #599 then #600 in order. Implement protected durable backup store and privileged adapter with real process acceptance. No main/frozen/trust pin or #36 change.

## 2026-11-30 — P2-10/P2-11 rollback archive and native L4 service

- #598 7725132b: 58 passed, 1 skipped; ready, independent final review pending. #599 a3d9973e: 41 passed, 1 skipped; #600 c9d023f9: 41 passed, 1 skipped. All unmerged. Keep dependency order and verify freeze before main mutations.
- #601 stacked draft 4552da1436dcc04cd87b723f1a1e78e5387341e3: schema-2 journal pins exact raw manifest hash, protected immutable backup file with Windows ACL and Linux no-follow single-link validation, no overwrite, flush/readback, exact identity and tamper tests. 26 success, 14 running, 1 skipped at snapshot. Backup store not yet wired to coordinator or live file replacement; directory-metadata power-loss guarantees not established.
- #602 stacked draft 3ec29c7bb860431935f1e930a150b16862c35c29: native Windows L4 SCM lifetime host, opt-in Linux systemd service template and real hosted service start/stop/TCP+UDP echo/bind-failure/restoration/restart acceptance script. 2 running, 4 queued at snapshot. Initial fixture Windows registry literal corrected before full verification. Real test outcomes pending; fixture manually restores L4 files, does not establish automatic cross-engine rollback. No shipping installer integration yet.
- Next: verify exact heads and reviewer findings, merge/reconcile only in dependency order; implement authority-bound protected backup integration, safe active file replacement preserving ACLs, gateway/L4 service ownership and dual-engine coordinated stop/start, real authenticated HTTP/HTTPS and TCP/UDP process/socket verification, failure injection and automatic rollback. No main, frozen artifact, trust pin or #36 change.

## P2-12 — protected file runtime and actual backup integration

- Live PR snapshots: {"598":{"head":"7725132be3bf384fb27bf49671a4f7c6938cdbaa","c":{"success":58,"skipped":1},"f":[],"merged":true,"draft":false},"599":{"head":"a3d9973e0e6f1cffaa64ff00b79331b6ed62c38f","c":{"success":41,"skipped":1},"f":[],"merged":false,"draft":true},"600":{"head":"c9d023f9268034df1f949957fbb63fbe5838d234","c":{"success":41,"skipped":1},"f":[],"merged":false,"draft":true},"601":{"head":"4552da1436dcc04cd87b723f1a1e78e5387341e3","c":{"success":41,"skipped":1},"f":[],"merged":false,"draft":true},"602":{"head":"3ec29c7bb860431935f1e930a150b16862c35c29","c":{"success":13},"f":[],"merged":false,"draft":true},"603":{"head":"5eef030572db20c0aa49b60c3551cb0c9c4a7163","c":{"queued":34,"in_progress":4},"f":[],"merged":false,"draft":true}}.
- #603 stacked draft 5eef030572db20c0aa49b60c3551cb0c9c4a7163: concrete protected rollback archive integration; undispatched baseline drift refuses overwrite, partial invalid config can be compensated from verified prior archive; fixed protected files with Windows security-descriptor-preserving replacement and Linux inode-preserving flushed writes; both services confirmed stopped before each file, L4 starts before gateway, readback before and after readiness probes. Real filesystem test with service fault double proves exact restore/security metadata/order; does not prove actual SCM/systemd cross-engine orchestration or protocol readiness. CI pending unless listed above. No main or frozen changes. Next: inspect full #603 CI, reviewer findings, dependency-order approvals and reconciliations; implement owned native dual-engine service adapter with real independent protocol health observations and full process failure/recovery tests. Preserve authority, signed transport, installer and physical #36 gates. Linux in-place writes not atomic; power-loss directory durability unverified.
