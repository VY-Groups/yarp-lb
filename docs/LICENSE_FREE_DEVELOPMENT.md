# License-free development and acceptance

Owner direction, 28 December 2026: finish GatewayCore software functionality
before introducing customer licensing, pricing, subscriptions or activation.

## Default and signed standalone builds

A regular `dotnet build` or `dotnet publish` does not require a product license.
Signed standalone packages use the same independent release-integrity verifier,
but do not embed entitlement trust, open entitlement stores, or require an
activation key. They are controlled development/test packages, not production
releases or authorization to distribute historical source.

For each project, publish into a **new empty, private directory** using the
independently reviewed P-256 release public trust JSON and exact source SHA:

```sh
dotnet publish control-center/GatewayCoreYarp.csproj -c Release -o ./out/gateway \
  -p:GatewayCoreReleasePackage=true \
  -p:GatewayCoreReleaseTrustFile=/absolute/path/release-trust.json \
  -p:GatewayCoreReleaseSourceCommit=FULL_LOWERCASE_GIT_SHA
```

Repeat for `engines/L4/L4Proxy.csproj`, `engines/GslbDns/GslbDns.csproj`,
`engines/GslbObserver/GslbObserver.csproj`, and
`control-center/GatewayAgent/GatewayCoreGatewayAgent.csproj` as needed.
Do not set `GatewayCoreCommercial=true` or supply entitlement trust.
The publish step writes `gatewaycore.standalone` into the output. The independent
signing authority signs the complete immutable inventory including that file;
never use disposable CI signing keys for external delivery. A missing signature,
wrong source, modified inventory or missing standalone profile is refused before
startup. After independent distribution verification the runtime also checks
the exact signed inventory before opening mutable state or listeners:

```sh
dotnet ./out/gateway/GatewayCoreYarp.dll --verify-release
```

Expected marker: `STANDALONE_RELEASE_INTEGRITY_PASS FULL_LOWERCASE_GIT_SHA`.
Keep runtime configuration, private keys and logs outside the signed inventory.
Follow existing bootstrapping, protected storage, management login, RBAC,
network isolation and approval procedures; these remain mandatory. The CI
workflow performs published package verification for all five binaries,
real TCP/UDP forwarding, and Linux YARP management/HTTP traffic without an
entitlement store. Windows Gateway installer acceptance is not implied.

## Commissioned ADC transition (not complete)

Commercial enrollment historically served two distinct purposes: product
entitlements **and** the installation-bound authorization scope for the
controller, quorum and both separated service identities. Removing a license
check alone could admit an uncommissioned role or partitioned host. Therefore
the existing experimental managed ADC commissioning/release profile and its
acceptance evidence remain intact until their security authority is replaced.
The standalone marker is signed and the managed ADC package verifier rejects
it; managed runtime/quorum options and licensing/commissioning commands are
refused when using signed standalone packages.

The managed verifier also requires exactly one explicit
`GatewayCoreReleaseProfile=commercial-managed-v1` metadata attribute per
engine. Ordinary unprofiled builds, unknown/duplicate profiles and mixed
profiles are refused even if the package is correctly signed. Historical
pre-profile compatibility is disabled by default. An independent reviewer
may approve a specific historical *pair* by reviewing its exact source and
both signed inventories, building the separate verifier with
`GatewayCoreLegacyManagedSourceCommit`,
`GatewayCoreLegacyManagedGatewayManifestSha256` and
`GatewayCoreLegacyManagedL4ManifestSha256`, then independently pinning the
resulting verifier executable. The hashes are of the complete
`gatewaycore.integrity` signed envelopes, including their signature and
inventory, not just the application DLL. Historical role assembly names,
embedded release source and historical trust resources must also match.
No candidate metadata, runtime
flag, environment setting or signing key alone grants this exception.
A changed inventory or a re-signed envelope needs fresh independent approval.
CI uses only the already pinned historical source revisions and disposable
signatures; those fixture pins are never production approvals.

Required follow-on implementation:

1. Commission a unique deployment scope through a protected, independently
   approved local authority; bind it to the controller and each permanent role,
   with no commercial entitlement, expiry, activation server or seat count.
2. Replace licensed role commissioning and health/readiness proof with
   protected per-role identity and deployment-scope proof on Windows and Linux.
   Preserve different service accounts, DPAPI/private key ownership, DACLs and
   signed role configuration; do not synthesize licenses or borrow an identity.
3. Bind quorum/peer certificate identities and signed configuration grants to
   that deployment rather than the commercial license. Preserve replay
   prevention, majority fencing, session/RBAC/CSRF, and signed release trust.
4. Adapt signed Setup and Linux provisioning, upgrades, recovery and rollback
   to the new authority. Refuse downgrade/mixed profiles and test explicit
   state migration for existing licensed test installations.
5. Run all six Redis/Windows scenarios and the equivalent Linux managed
   acceptance without entitlement issuance. Retain the same signed activation,
   credential/refusal/rotation/interrupted transaction, distinct-source
   HTTPS/TCP/UDP, inventory and rollback requirements. Ordinary CI and
   independent review apply to the exact final candidate.

Do not remove or weaken the existing acceptance checks simply to report green
CI. License-free managed acceptance is a separate mandatory implementation
and verification milestone, not a claim made by this standalone package work.
Physical HA/capacity acceptance under #36 remains separate. No production
deployment is authorized by this development change.

### Independent deployment identity foundation (#681, first increment)

The new local commissioning entry points in the experimental managed build are
**not traffic activation commands**. They do not inspect, issue, import or
create commercial entitlement state. Build/release profile selection and all
existing managed runtime license checks remain unchanged until a reviewed
end-to-end replacement is available.

* Controller (fixed privileged principal):
  `--adc-controller deployment-identity init|key-pin`.
* Gateway and L4 on Linux (actual permanent non-root account):
  `--adc-role-identity init|key-pin`.
* Windows roles use a separate, controller-written read-only
  `config/identity-job.json` under the existing virtual SCM service. Its
  exact fields are `command`, `nonce`, `pin`, `challenge`; unset values
  are JSON null. The nonce is 32 uppercase hexadecimal characters.
  Only the actual permanent account may process the job. A concurrent
  legacy license job is refused. A nonce-correlated
  `state/identity-job-<nonce>.json` receipt records code and public output.
  This increment does not provide a production SCM job orchestration script:
  signed installed-package verification, exact service path checking,
  disabled/stopped transitions and crash reconciliation must be integrated
  before using this path outside disposable acceptance.

The three independently generated P-256 keys must have distinct SPKI SHA-256
pins. Key storage is separate from the legacy license directories. Windows
uses user-scoped DPAPI under the actual principal; Linux requires private
state paths and files. The fixed store is `deployment-identity` inside
controller state, Gateway state (Windows: `state/ControlPlane`) or L4
state. The private key is never included in a proof or copied between
principals.

The independently approved exact ASCII document has format
`GCDI1.<deployment-id>.<node-id>.<controller-pin>.<gateway-pin>.<l4-pin>`
(no newline). Deployment ID is a cryptographically random nonzero 32-byte
identifier in uppercase hexadecimal and node ID is 1–64 ASCII alphanumerics,
underscores or hyphens. An independent operator reviews the actual three
key pins, exact node and deployment ID, then provisions the SHA-256 of the
complete approval bytes through a separate trusted path. The deployment
scope is the SHA-256 of ASCII `GatewayCore/ADC/deployment/v1` followed
by a single LF character and the deployment ID; different node approvals can share one scope.
This is an administrative deployment approval, not a licensing issuer or
a self-approved entitlement.

Stage the exact document as the private store's `approval.in`; invoke
`import <approval-sha256>` under the same principal. It refuses a wrong
digest, duplicate role identity, wrong local key or existing approval.
`verify <approval-sha256>` reopens the private key and exact approval.
`proof <approval-sha256> <challenge>` signs a domain-separated envelope
bound to the exact approval, scope, role, challenge and P-256 public key.
The independent verifier must already trust the approval digest and consume
a freshly generated random 32-byte challenge only once. Proofs are not
configuration permission, fencing, authentication sessions or a replacement
for package signatures. Never accept the approval digest from the peer
whose proof is being checked.

An interrupted initialization/import fails closed; no automatic regeneration,
overwrite or repair is implemented. Preserve the directory for reviewed
recovery. Existing commercial-license state is not changed. There is no
migration, automated protected-state backup/recovery, new managed release
profile, quorum or runtime-health integration in this increment.
The hosted workflow compiles both roles on Windows/Linux, runs protected
store and cryptographic regressions, and exercises actual Linux service
principals. A separate Windows hosted test now exercises virtual SCM role
identity jobs with fresh nonce receipts, refused imports, distinct role
keys, user-scoped DPAPI refusal under the elevated controller, and
independently verified role proofs. The Windows fixture also stages valid
simultaneous legacy/identity markers, replays a successful nonce verbatim,
and attempts a valid approval import using that same consumed nonce before
commissioning. Each actual SCM refusal must have OS-audited application exit
78, unchanged protected tree/ACLs and receipts, no new receipt, no role
bind/listen audit events, and disabled/stopped service restoration. Positive
fresh-nonce jobs and process/TCP/UDP audit witnesses prevent an unrelated
startup failure or missing audit evidence from counting as acceptance; the
disposable runner's initial audit policy is restored. It uses disposable unsigned build
outputs, not a trusted installed release; production SCM orchestration,
signed installer commissioning and the six license-free signed managed
Redis scenarios remain separate gates.

### Protected deployment quorum commissioning (#681, second increment)

After all three role identities have been independently approved, the fixed
privileged controller can commission and verify a **read-only** Raft authority
without opening, issuing or importing any product license. The command remains
in the experimental managed executable while the separate signed deployment
release profile is under development. It does not start services, authorize a
configuration change, or acquire/release a fence.

1. Supply the independently approved exact deployment approval SHA-256 to
   `--adc-controller deployment-identity quorum-prepare <approval-pin>`.
   This reopens the controller key and its approved role before exclusively
   creating `controller/deployment-quorum-import`.
2. Stage the four private files `quorum.json`, `ca.pem`, `client.pem`,
   `client.key`, plus `quorum-import.json`, inside that protected directory.
   Configuration uses the existing three distinct pinned HTTPS members and
   cluster identity, the independent deployment scope, and the **final fixed
   absolute** paths inside `controller/deployment-quorum` for the three PEM
   files. Legacy quorum paths, VIP writer trust and a different scope are
   refused. The node-specific manifest contains exactly:
   `schema` (1), `approvalSha256`, `node`, `scope`, and `files` mapping
   each of the four exact filenames to its uppercase SHA-256 digest. The
   independently reviewed manifest digest must come from a separate trusted
   path; do not treat a hash computed from an unreviewed staged document as
   approval.
3. Run `--adc-controller deployment-identity quorum-import <approval-pin> <manifest-pin>`.
   It checks all pins before exclusive publication, uses the same shipping
   mTLS/cluster/member verification and requires a real consistent majority.
   A last-written exclusive commissioning marker binds both independent pins.
   A failure or interruption leaves no accepted marker and preserves the
   incomplete directory for reviewed recovery; do not delete or overwrite it
   automatically or assume the importer is restartable.
4. Run `--adc-controller deployment-identity quorum-verify <approval-pin> <manifest-pin>`.
   It reopens the protected controller identity, verifies the marker, hashes
   the complete installed inventory again, verifies fixed paths and requires
   a consistent authenticated majority. It uses the independent
   `/gatewaycore/adc-deployment/v1/` namespace with a read-only quorum instance
   and never accesses the legacy commercial fence namespace.

The disposable CI tests verify incorrect approval, cross-node/cross-scope
manifest, duplicate/missing inventory and credential tampering refusal,
legacy-path refusal, partial-install fail-closed behavior and actual Linux
controller commissioning against a separately created real three-member
mTLS Raft cluster. They require verification failure with two members paused,
successful verification after restoration, unchanged Raft keyspace, and
absence of legacy license/quorum directories. Disposable malformed records
prove the controller ignores the legacy namespace and actually refuses an
invalid record in its own exact deployment namespace. The cross-platform local
regressions are not live Windows quorum or signed installation acceptance.
Writable scope-bound fencing, signed configuration/peer proof migration,
keyless managed runtime, signed Windows and Linux installer commissioning,
reviewed recovery and all Redis lifecycle acceptance remain required.

### Scoped authenticated independent quorum authority (next #681 increment)

The earlier schema-1 read-only commissioning store stays compatible and
cannot open a deployment writer. The new schema-2 authority store is separate:
the permanent controller uses `deployment-identity quorum-authority-prepare`,
`quorum-authority-import <approval-pin> <manifest-pin>` and
`quorum-authority-verify <approval-pin> <manifest-pin>` under the same
controller entry point. Prepare takes the approval pin. Files are staged in
`controller/deployment-quorum-authority-import` and installed exclusively in
`controller/deployment-quorum-authority`; do not copy files over an existing
or interrupted store. The schema-2 manifest adds the SHA-256 digest of
`auth.json` to the previous exact inventory. All files use the same protected
controller directory and private-file checks, with fixed installed PEM paths.
`auth.json` contains exactly `access` (`reader` or `writer`) and `password`
(a separately generated 32-byte random uppercase hexadecimal secret). Generate
and transfer it through approved private provisioning, never a process
argument, repository, or logged command.

The independent etcd administrator must enable etcd RBAC and create distinct
users/roles. The literal account and sole role name is `gc-adc-` followed by the
full 32-byte deployment scope encoded as unpadded base64url, then
`-reader` or `-writer`. The authenticated etcd HTTP gateway rejects a nonempty client Common Name.
The client TLS certificate must have only the matching OU and no CN, so native
gRPC cannot authenticate an additional principal. Provision a separate certificate/key/password for each
role. The root credential and CA signing key never belong in a GatewayCore
store. With `K = /gatewaycore/adc-deployment/v1/<uppercase-hex-scope>`, grant
exactly two permissions:

| Role | Exact key | Receipt range (end exclusive) |
| --- | --- | --- |
| Reader | READ K | READ [K/completed/, K/completed0) |
| Writer | READWRITE K | READWRITE [K/completed/, K/completed0) |

Do not grant a broad scope prefix, another role, legacy/neighbor/VIP
namespace, root access, or any other key. The HTTP gateway authenticates
using an etcd token over pinned mTLS; the product checks the account's own
role/permission inventory on each request and refuses missing or widened
permissions. See the [etcd HTTP gateway authentication API](https://etcd.io/docs/v3.6/dev-guide/api_grpc_gateway/).
The independent administrator remains trusted to protect the cluster and
auth configuration; this does not establish protection against root-level
etcd or CA compromise. Native etcd access controls are scoped, not an
immutable-ledger guarantee against a compromised scoped writer.

Import and verify do not acquire a fence or authorize data-plane traffic.
The protected schema-2 writer-opening path requires the approved controller
identity, exact manifest and readiness marker, current scoped server grants
and a real authenticated majority before providing the persistent CAS fence
primitives. The hosted-only test binary exercises that actual opening path,
competing acquisitions, original-owner recovery, exact-epoch and exact-outcome
completion, replay refusal, former-owner replay without deleting a successor,
and actual majority loss/recovery. The disposable Raft fixture separately
tests server denial of unauthorized reads/writes and refusal after widened
permissions or disabled authentication. The shipping controller has **no
mutation command** using this writer until signed deployment policy, role
proofs and managed runtime/installer integration are implemented. The
independent reader/writer authority is not production approval, physical HA,
or the six-scenario license-free Redis acceptance.

### Signed operation admission and managed runtime preflight (next #681 increment)

This increment joins independent deployment identity and scoped persistent
Raft authority to the existing signed native host-policy/configuration grant
contract. It does not yet start managed listeners or perform native publication.
The independently approved privileged controller supplies the four SHA-256
pins through a trusted out-of-band approval channel; never choose the signer
pin from the untrusted permit itself.

Use the fixed controller entry point
`--adc-controller deployment-identity` with these operations:

1. `operation-stage <transaction> <identity-approval-pin>` creates a new
   protected `controller/deployment-operation-<transaction>` directory.
   The approved transaction must be `rollout_` plus 24 uppercase hex digits.
2. Place exactly `permit`, `signer.spki` (canonical P-256 DER public key),
   and `host-policy.json` in this directory through the existing protected
   provisioning process, as private single-link files. The independent signer
   uses the `AdcDeploymentOperationPermit.Sign` contract; private signer keys
   are never installed on the controller or runtime roles. The signature
   binds deployment scope, node, identity and quorum manifest digests, exact
   transaction, sequence and minimum fence epoch, policy, host approval and
   configuration grant hashes, the operation `deploy` and a deadline no
   more than five minutes ahead. This is not a commercial entitlement.
3. `operation-prepare <transaction> <identity-approval-pin>
   <quorum-manifest-pin> <permit-pin> <signer-pin>` revalidates the existing
   host-policy, grant and before/after configuration, then issues a random,
   permit-bound challenge. Under their actual permanent Linux identities
   or Windows SCM role jobs, Gateway and L4 must each produce their own
   existing deployment role proof for this exact challenge. Store only the
   ASCII proof payload (without console prefix/newline) as `gateway.proof`
   and `l4.proof` in the protected staging directory.
4. `operation-preflight` with the same five arguments verifies both roles
   and exact signed inputs, exclusively consumes the challenge before
   opening the scoped writer, then verifies consistent authenticated Raft
   majority and revalidates the protected inputs. No traffic listener, host
   configuration or fence is changed by the shipping command. A used or
   interrupted stage is deliberately not reusable; do not delete markers
   to retry. No automatic recovery or force-unlock CLI is provided.

The hosted Linux disposable fixture uses genuine permanent role proofs,
a separately signed synthetic protocol intent, the actual protected scoped
writer and real Raft CAS to assert exact transaction/epoch ownership and
refuse duplicate dispatch. Its synthetic policy does not establish a positive
native shipping-policy or installer acceptance; Windows tests exercise
protected staging refusal. Native managed operation execution, durable
terminal and interrupted-transaction recovery, signed installer enablement,
upgrade/rollback and Redis lifecycle acceptance remain separate gates.
