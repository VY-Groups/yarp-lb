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
mandatory. Shipping schema enrollment and use of the new L4 proof in the
signed coordinator remain separate integration gates.
