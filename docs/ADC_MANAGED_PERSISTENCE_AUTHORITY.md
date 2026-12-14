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
