# Managed native distributed persistence authority (Phase 3 candidate)

The offline import is a separate, no-overwrite operation, not a signed deployment
or an installer activation. Both commissioned native services must be registered, bound to their expected
independent accounts, stopped and prevented from concurrent activation by the
site's offline maintenance procedure before import. This one-shot importer
checks stopped service state before and after writing; it is not a replacement
for the signed coordinator's deployment lock or a live rotation transaction.
Use the independently approved uppercase SHA-256 digest of the exact settings
bytes, not a digest computed from an untrusted staging file by the import process.
The controller-private directory is `/var/lib/gatewaycore-adc/controller/persistence-import`
(root-owned, mode 0700), with exactly one `gateway.json` or `l4.json` input
(root-owned, mode 0600, no links).

Run the installed, independently release-verified Gateway executable with
`--adc-import-persistence gateway APPROVED_SHA256` or
`--adc-import-persistence l4 APPROVED_SHA256` as root. The importer verifies
the digest, rejects duplicate JSON fields, creates the fixed role-specific
`config/persistence.json` and `config/persistence.sha256` files root-owned
and mode 0640 with the respective role group, then verifies exact readback.
Do not put Redis credentials in the signed routing configuration, service
environment, command line or logs. The existing role-specific JSON format and
runtime checks for TLS authentication, required policy, lifetime, capacity and
snapshot binding remain mandatory. Staging credentials remain controller-private
and must be handled according to the site's credential retention procedure.

Managed native runtime verifies the exact role identity, uses the fixed pair and refuses
environment overrides, an incomplete
pair or an invalid pin. A completely absent pair is opt-out; existing required-policy
refusal still applies. The controller must reconcile a partial import after a crash
offline; do not overwrite or automatically delete existing authority files.
On Windows the controller-private staging directory is `%ProgramData%\\GatewayCoreADC\\controller\\persistence-import`, with protected administrator/SYSTEM DACLs. Run the same import command as elevated administrator. The role-specific config directory and file DACL must allow only administrator/SYSTEM and the exact role SID; the role reader cannot write or access the other role's files. Managed SCM runtime resolves the fixed pair; environment overrides are refused. The hosted Windows identity fixture tests import and DACL readback, including writable-reader refusal. Actual signed licensed Windows traffic with the authority is still required.

No live rotation, installer integration, signed
authority-changing transaction, or real Redis recovery under the signed
coordinator is claimed in this increment.


## Authority rotation transaction foundation

The explicitly versioned authority-bearing snapshot binds both protected role
settings SHA-256 digests to the signed before/after grant and schema-4 intent.
The corresponding schema-3 private backup archive retains the exact previous
role bytes. The optional fixed-file runtime adapter updates both settings and
both derived pins only while the existing coordinator holds authority and both
engines are stopped. The same rollback path restores partial settings/pin writes.
The prior three-/four-file grant serialization remains unchanged when both new
digests are absent. Existing history cannot be implicitly enrolled or upgraded
to an authority-bearing history.

The in-process coordinator fixture exercises protected files, signed authority
tampering/omission, injected startup failure and partial pin, exact archive
readback and successful same-route rotation; it uses service-control doubles.
This increment does not expose the new schema through the shipping controller
policy, perform licensed native traffic acceptance, implement signed initial
history enrollment or prove release upgrade/reboot recovery. The four-file
operator remains unchanged pending those gates. Never manually invoke the
adapter or mutate an active authority pair during operation.


## Role-loaded readiness foundation

An authority-bearing management probe requests `?persistence=1` from the
existing authenticated mTLS-only Gateway deployment readiness endpoint. The
loaded authority digest is returned only after the in-memory reviewed cluster
matches and a serial bounded Redis PING succeeds. Legacy response shape is
unchanged. The licensed L4 private process evidence includes the loaded digest
and recent Redis PING status only when configured. Controller parsing verifies
the actual process ID, start time, current config digest, loaded authority
digest and freshness. The existing general health report accepts these two
optional fields but does not expose them through its sanitized dashboard
response. No credentials or connection strings are returned.

PING proves current connectivity, not capacity or successful persistence
assignment; real signed HTTP/TCP/UDP binding/rollback acceptance remains
mandatory. The dedicated shipping operator below now consumes this proof; signed
legacy history enrollment and real native traffic acceptance remain separate gates.


## Dedicated licensed shipping rotation candidate

The new operator policy uses schema 3 and purpose `persistence-rotation`
with exactly two additional controller-private candidate paths in the
`persistence` object (`gateway` and `l4`). Only licensed controller
`deploy` / `recover` accepts this policy. Approval schema 4 and the
external signed grant bind both authority digests for before and after.
The fixed commissioned role files and derived pins are the four additional
active paths. Candidate, active and control paths must be distinct.
The existing local lock, fleet fence, signature, signed configuration,
management mTLS and all protocol probes remain mandatory. A missing or
stale role-loaded proof prevents terminal commit. The ordinary forward
legacy deployment/migration/upgrade path refuses commissioned authority
inputs rather than silently ignoring them. Previously journaled recovery
remains available.

An existing legacy deployment history cannot be implicitly promoted to
schema 4. A reviewed signed enrollment transition and installer integration
are still required for existing installations. New schema-4 history must
start from independently approved, actually ready authority-bearing
baseline; do not delete prior history to bypass this restriction. Real
licensed dual-engine Redis assignment, crash/reboot and rotation acceptance
must pass before this draft can be shipped. Rotation does not revoke old
Redis credentials; keep the old authority usable until commit and rollback
window closure under the site's credential lifecycle procedure.

## Signed history enrollment

A distinct licensed schema-3 purpose `persistence-enrollment` uses approval and terminal journal schema 5 and a separate signature purpose. It attests already commissioned, running paired authority inputs without changing routing bytes, credentials, pins or service state. A prior exact terminal schema-3 journal is required; it is archived verbatim before publishing the new terminal baseline. The next ordinary schema-4 rotation follows that baseline and monotonically increasing sequence. Interrupted enrollment before publication can be retried only with the original fence and a valid grant; after publication recovery completes the exact durable fence receipt. Do not use enrollment to activate a candidate, delete history or bypass offline commissioning. Real licensed traffic and reboot acceptance remain outstanding.

## Licensed real Redis acceptance candidate

A separate hosted Linux job provisions real independently licensed native services, authenticated TLS Redis with old/new role credentials and the original three-member Raft authority. It retains the mandatory initial signed activation, authenticates through the management API, commissions fixed role settings offline and runs actual HTTPS/TCP/UDP persistence assignment. The signed rotation changes both credentials while preserving existing Redis bindings and fixed expiry scores. A second signed candidate deliberately has an invalid Gateway credential after a valid L4 change; the original settings and pins and Redis bindings must recover. The fixture checks actual service restart, exact terminal schema-4 receipt and released fence, not merely PING. The standard licensed test remains a separate required scenario. This is a fresh history test, not proof of legacy history enrollment on running native services or Windows licensed rotation.

## Signed commercial offline import entry points

The Windows signed Setup exposes `authority persistence-import gateway|l4 APPROVED_SHA256`. The authenticated Linux finalizer accepts the existing seven release-verification arguments with the exact fixed role staging file in place of POLICY, followed by `persistence-import-gateway` or `persistence-import-l4`. Both verify the installed release before and after import, use the existing installation lock, require stopped and disabled commissioned services, and require exact importer readback. The controller must first prepare the existing administrator-only/root-only staging directory and place exactly one protected role input there; neither wrapper accepts arbitrary credential destination paths. The role settings remain offline and no activation occurs. Signed fixture tests cover wrong pin, successful readback and duplicate refusal. This is not live Windows Redis rotation, transactional first installation or reboot/upgrade support.

## Paired first-install provisioning

For a fresh stopped/disabled installation, stage exactly gateway.json, l4.json and pair.json in the protected persistence-import directory. The pair.json object maps those two role file names to their independently approved uppercase SHA256 digests. Supply the independently approved pair.json digest to signed Setup using `authority persistence-import pair SHA256`, or to the authenticated Linux finalizer using the fixed pair.json path and `persistence-import-pair` proof. Both role inputs and all four absent destinations are checked before any write; the existing role ACL/readback rules apply and caught failures compensate only newly created outputs. Single-role commands remain compatible. This is the paired offline provisioning increment, not an atomic filesystem transaction across four paths or proof of recovery after process termination. Do not activate a partially commissioned host. Binding both authorities to the signed initial activation receipt, fenced activation compensation and interrupted-install recovery remain required before P1 can close.

## Authority-bound initial activation candidate

A dedicated licensed schema-3 policy purpose `persistence-initial-activation` uses an independently pinned schema-4 approval and signed grant. The active and candidate snapshots must carry the same exact Gateway and L4 authority digests: this path starts the pre-provisioned baseline, never rotates credentials. The existing active/candidate path isolation, role-protected file readback, activation fence and durable receipt are retained. Successful native readiness must also prove the loaded Gateway and L4 authority; boot enablement and reboot proof use the authority-bearing baseline. A changed authority cannot be treated as a terminal recovery. Unit fault-injection scenarios cover both legacy and authority-bearing receipts; real licensed first-install acceptance and crash recovery of the earlier offline import itself remain separate requirements. Legacy initial activation stays compatible for existing acceptance; it is not a substitute for the new authority-bound contract.

### Durable paired first-install recovery

The fixed controller-private `persistence-pair-install.json` receipt records the independently pinned manifest, both role digests and the state (prepared, ready, activating, rolling-back, rolled-back, committed). The pair gate serializes controller operations. A matching retry of a prepared pair validates the full staged inventory and existing exact files, recovers reserved partial temporary files and publishes remaining destinations; normal duplicate ready imports still refuse. The schema-3 authority-bound activation binds the receipt to the signed approval transaction and policy digest. Its durable service outcome precedes paired compensation, which verifies stopped services and exact recorded files, records rollback intent, removes only the recorded role files under the original fence, and records completion before fence release. Terminal retries do not start services again. Legacy role imports remain separate. Synthetic interruption regression coverage is not a real process-kill or power-loss test; full installer/boot failure compensation, actual OS interruption, and licensed native acceptance remain required.

### Process interruption and integrated automatic startup

The disposable Linux acceptance now pauses the actual paired importer after its first durable file publication, terminates the process with SIGKILL and retries the same pinned inventory. No shipping CLI or environment variable enables this fault seam. Authority-bound initial activation now enables both boot definitions before publishing a successful service outcome or releasing its original fence. A refused enablement or interrupted nonterminal activation restores the recorded manual/disabled boot baseline under that same fence before stopping engines and compensating paired provisioning. The legacy boot lifecycle is unchanged. Unit fault injection covers a failure after a startup mutation; actual licensed first-install, native boot mutation interruption and OS reboot remain separate required acceptance.

### Pristine authority-bound first installation candidate

The local read-only command `--adc-offline-persistence-fingerprint CLUSTER_ID APPROVED_GATEWAY_CONFIG_SHA256` observes a reviewed typed YARP cluster from the fixed protected Gateway configuration while both independent native services are stopped. It requires the exact independently supplied configuration digest, never starts a listener or creates an administrator, and returns only the typed cluster fingerprint. It is not authorization to activate or import credentials. Live authenticated runtime readiness still proves the actual loaded authority and exact cluster identity. The licensed Linux Redis fixture now provisions the signed pair before its first activation and checks the authenticated live fingerprint against the offline observation before real traffic and rotation. Legacy OTP/SSO refusal coverage remains in the separate non-persistence licensed installation fixture; no legacy security check was removed from that path. Full native CI, pristine Windows paired activation, authority-aware upgrades, and OS reboot acceptance remain required.

The Linux licensed persistence job runs independent pristine positive/rotation and refusal matrix scenarios. The negative scenario supplies a deliberately mismatched approved privacy version, requires the actual signed activation to reach a durable fenced terminal rollback, checks that both native services remain stopped and manual, verifies the exact four newly provisioned authority files are absent and the non-authority configuration is unchanged, repeats recovery without mutating the terminal receipt, and verifies no administrator or Redis binding was created. Each matrix instance starts with a distinct disposable runner and never deletes a production receipt to simulate reinstallation.

### Hosted Windows paired persistence acceptance

The separate manually dispatched hosted Windows workflow preserves every existing automatic Windows SCM/DPAPI and two-version gate. It requires an independently reviewed, TLS-capable native Windows Redis server/CLI package in a same-repository artifact named `adc-windows-redis-tls`. Supply its artifact workflow run ID and independent uppercase SHA-256 of `sha256.json`. The artifact must contain a flat exact inventory of `redis-server.exe`, `redis-cli.exe`, and any native DLLs, each with its uppercase SHA-256; no unlisted files, links or unexpected file types are accepted. The fixture re-verifies and privately stages all files before execution, binds the server only to loopback with real TLS and distinct role credentials, trusts and removes only its own disposable CA, and runs independent positive/rotation and refusal scenarios through signed Setup, real licensed SCM identities and real Raft. The workflow does not fetch an arbitrary executable URL, bypass TLS, install a mock server, use a self-hosted runner, or replace any existing required check. No approved artifact is supplied by this change, so actual Windows paired activation/rotation acceptance remains unverified until the independently pinned package is available and both matrix jobs pass.

### Authority-bound two-version binary upgrade

The dedicated schema-3 host policy purpose `persistence-two-version-upgrade` requires a licensed detached worker, a schema-4 approval and exact protected active/candidate authority settings. Both authority identities must remain unchanged across the signed upgrade; rotation or enrollment remains a separate operation. The preparation receipt uses schema 2 and the existing private schema-3 archive includes the two authority payloads. Both settings and their digest files are restored under the original fence while both services are stopped and startup inhibited; readback validates exact bytes, ownership and pins before service startup. Runtime observation checks both the authenticated Gateway authority and the actual independent L4 role evidence, plus exact signed release, configuration, PID identity and startup modes. Terminal history and release use the matching schema-4 snapshot; reboot proof is read-only and requires a distinct actual boot identity and the same terminal release/authority evidence. Fault-injection tests cover paired rollback, refusal of authority substitution, and simulated reboot verification. Real two-source paired native execution and actual OS reboot remain required; no legacy migration gate, trust pin or existing release was changed.

### Native paired upgrade and disposable VM reboot proof

The native controller test fixture accepts `paired-upgrade-rollback` and
`paired-upgrade-commit` with explicit licensed two-source and persistence gates.
The private candidate must contain exact copies of both commissioned role
authority payloads. This selects the schema-3 upgrade policy and schema-4
approval and verifies schema-4 terminal history. The combined hosted driver
and independently reviewed authority-capable prior source are still required;
the legacy previous-source pins have not been changed.

On a separately provisioned **disposable native VM**, run
`python tests/AdcNative/authority_upgrade_reboot.py before --disposable-vm`
with the required arguments shown by `--help`. Supply independently recorded
SHA256 pins for the original terminal receipt, policy, signed launcher, and
Linux release trust, and the exact distinct source commits and detached worker.
Preserve all files and original pins, perform an actual OS reboot externally,
then run the same command with `after` instead of `before`. The harness
requires same-boot refusal, exact native boot identity change, signed readiness,
signed terminal recovery and repeat readiness with the original policy and
receipt unchanged. Run for both committed and rolled-back upgrades on separate
Windows and Linux disposable VMs. The harness does not reboot a host, change
trust, fabricate receipts, or claim interrupted nonterminal recovery. Real
native runs and the combined licensed Redis traffic driver remain required.

### Combined licensed Redis and distinct-source upgrade driver

The dedicated manual `adc-paired-two-version.yml` workflow requires an
independently reviewed authority-capable previous source SHA; it builds that
exact checkout and the distinct workflow target with the same disposable
licensing and release authority. Existing legacy pins and automatic checks
are unchanged. Windows additionally requires the independently pinned native
TLS Redis artifact from the existing Windows paired fixture; disabling that
job is Linux-only evidence, not Windows acceptance.

The combined mode performs the real pristine signed paired activation and
preserves its automatic startup policy. It requires real HTTPS/TCP/UDP
assignment and a three-protocol Redis binding/expiry baseline, then injects
a blocked Gateway VIP listener into a signed upgrade candidate while keeping
the L4 bytes and both authority inputs unchanged. It verifies the previous
engine assembly bytes, all approved active files, exact role authority
settings/pins and Redis binding/expiry inventory after fenced rollback.
A second signed candidate uses a free VIP, verifies distinct target engine
assembly bytes and repeats the live protocol and authority checks after
commit. The signed native fixture also checks terminal history, fence
release, native process replacement, idempotent recovery and same-boot
refusal. Existing standalone rotation and boot-fault fixtures are retained.
This hosted workflow tears down its disposable resources; it does not
perform a real OS reboot. Actual native runs, reviewed source selection,
Windows artifact availability and disposable VM reboot/power-loss acceptance
remain outstanding.

### Exact-byte integrity pin security acceptance

The paired manifest uses SHA-256 as an integrity digest of complete protected role files, not as a password verifier. The signed installer validates the independently pinned manifest and both exact role files before creating the durable pair receipt or any authority output. The licensed disposable Redis fixture uses independently generated 192-bit random old/new authentication tokens and 256-bit random HMAC keys; no digest is an authentication mechanism. The new signed-pair negative scenario changes only the L4 credential to the other valid fixture credential while retaining the original manifest pin. It requires refusal, absent receipt, and no published or pending authority files; it then restores the exact original protected input and requires normal signed import. This regression is not an alert dismissal, production password policy, or proof of managed split-credential rotation. Independent security disposition and actual Windows/Linux signed fixture execution remain required. Do not log raw role bytes, credential values, or include fixture configuration in public artifacts.

### Managed sidecar inventory refusal before signed lifecycle support

Managed commissioning, role resolution and the deployment adapter refuse the
fixed `persistence.json.redis-credential` entry (including a dangling link) until
the signed managed split-credential lifecycle inventories and durably recovers
it. An orphan sidecar is not opt-out. A refusal never reads, adopts or deletes
the sidecar, and does not publish new authority files. Hosted Linux and Windows
import/readback regressions exercise refusal with a sidecar before commissioning
and beside an existing exact authority pair, and verify that the original
inventory remains unchanged and acceptance resumes after the disposable test
removes its own marker. This is a fail-closed inventory prerequisite, not
implementation or approval of managed split-credential rotation.

### Split-format preflight boundary

Until a separately signed and durably recoverable sidecar lifecycle exists, managed role imports and shipping signed deployment validation refuse non-null or differently-cased split Redis verifier fields, including partial declarations. Exact L4 null fields retain their legacy runtime meaning (absent); Gateway does not accept either field. The refusal occurs before publishing a fresh import intent or replacing active settings; it does not inspect or erase a credential sidecar. Legacy settings remain subject to existing independent pins, role isolation and loaded-authority checks. This is fail-closed preflight hardening, not implementation of managed split-credential rotation. The disposable native import regressions require no published role files or prepared paired receipt after an independently pinned unsupported declaration.


## Split credentials during two-version upgrade

The schema-3 `persistence-two-version-upgrade` host policy now also accepts the paired protected `gatewayCredential` and `l4Credential` candidate paths. Both must be present when the schema-4 approved snapshot contains split credential digests. The settings, pins and credential digests must be identical in the before and after snapshots. Binary exchange cannot introduce, remove, substitute or rotate a credential. The protected rollback archive retains both role credentials; restoration uses the original fence, stopped/inhibited services, existing role-specific ACLs and exact byte readback. The active bundle verifies both credentials against their independently pinned verifiers before either service can be accepted as ready.

The hosted Linux pull-request regression builds the fixed, previously CI-tested split-capable source `dd57db74a17338b6f08963fb83be46a8db0a0545` and the current candidate with disposable release authority. It checks real HTTPS/TCP/UDP traffic and unchanged Redis bindings after forced rollback and commit. This is a developer regression baseline rather than an independently approved release. The existing manual two-version workflow retains the independently reviewed previous source input; select split credentials only when that source supports split provisioning. Windows still requires the reviewed TLS Redis artifact and manifest pin. Actual OS reboot proof and physical production acceptance remain separate.


## Windows reviewed Redis test artifact intake

The intake is a separate, test-only packaging path. It does not approve a Redis implementation, run binaries, alter production trust, or execute licensed lifecycle acceptance. The source must be an independently reviewed ZIP containing a flat inventory of exactly `redis-server.exe`, `redis-cli.exe`, and any required DLLs. The intended package must support the fixture's real TLS, ACL, append-only persistence and Windows paths. Keep source provenance, applicable licensing/redistribution terms, upstream signatures/checksums and independent review evidence outside the runtime ZIP; never include secrets, certificates, Redis configuration, installers or extra executables.

1. Verify the reviewed flat ZIP independently and record its uppercase SHA-256. If redistribution is authorized, make the exact ZIP available as a release asset in this repository (the intake accepts only its numeric asset ID, not an arbitrary URL). Do not publish confidential or unlicensed material to a public repository. The workflow must be available for manual dispatch on the repository's default branch; select the reviewed workflow source when running it.
2. Dispatch **ADC Windows Redis TLS artifact intake** with `reviewed_asset_id` and `reviewed_archive_sha256`. It executes synthetic inventory regression tests on both hosted operating systems, downloads the same-repository asset, verifies the full archive pin, and builds `adc-windows-redis-tls` without executing the package. A failed check publishes no usable artifact. The artifact expires after seven days.
3. Download the resulting artifact and independently compare its file names and SHA-256 values with the reviewed package; independently hash the exact generated `sha256.json`. Record the intake run ID and that independently verified uppercase manifest hash. The candidate hash in the intake summary is not an independent approval.
4. Dispatch **ADC Windows licensed paired persistence acceptance** using that run ID and manifest hash. Require all four matrix scenarios: paired commit/rotation, paired refusal, split commit/rotation, split refusal. For the two-version workflow, independently approve an exact split-capable previous source commit, set `split_credentials=true` and `run_windows=true`, and supply the same artifact run ID and manifest hash. Require real licensed Windows HTTPS/TCP/UDP commit and rollback evidence. The artifact consumer still refuses non-manual execution, incomplete inventories, wrong hashes and unexpected files.

The same safe intake parser can be run offline to review a local archive before uploading an authorized release asset:

```sh
python tests/AdcNative/windows_redis_package.py --archive reviewed.zip --archive-sha256 <INDEPENDENT_UPPERCASE_SHA256> --destination adc-windows-redis-tls
````

The parser accepts only regular files with the two fixed executable names and DLLs, a maximum of 64 members, 128 MiB per file and 256 MiB cumulative decompressed content. It refuses links, reparse attributes, reserved Windows device names, duplicate names (case-insensitive), encrypted entries, unexpected file types, traversal, missing files, incorrect pins, and pre-existing output directories. The runtime artifact validator uses the same inventory policy and revalidates every member before staging. Intake CI uses synthetic byte fixtures, not a real Redis binary, so passing these tests alone is not licensed Windows acceptance.

### Salted paired-import pins

A paired manifest may bind each role input with
`pbkdf2-sha256$600000$SALT_HEX$VERIFIER_HEX`, using a fresh random 16-byte
salt and a 32-byte PBKDF2-HMAC-SHA256 output, both encoded in uppercase hex.
The independently approved SHA256 of the complete pair.json remains mandatory.
The importer verifies each private staged input before resolving the existing
protected receipt's byte digest and checks the input again during publication.
Legacy uppercase SHA256 file pins remain supported for existing installations
and interrupted transactions. Prefer the salted format for credential-bearing
inputs. Protect the staging directory, manifest and controller receipt from
unauthorized access, including when using the salted format.
