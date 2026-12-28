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
