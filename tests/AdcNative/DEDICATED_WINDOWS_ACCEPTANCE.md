# Supplemental dedicated Windows acceptance — deferred (fail closed)

The mandatory signed Windows SCM/DPAPI and two-version upgrade workflows continue to run automatically on GitHub-hosted Windows for pull requests and main pushes. The hosted archive smoke is additional coverage, not a substitute. No missing, skipped or manual-only check is a pass.

The proposed dedicated self-hosted dispatch workflows and their fixture guard exceptions are deliberately not shipped. A workflow selected through workflow_dispatch may originate from an unreviewed ref. Inline checks, runner labels, environment names and machine-local marker files alone do not establish an independent trust boundary. Repository-level runner-group and environment controls cannot be verified by this change. No privileged self-hosted runner is scheduled by this PR; the existing hosted-only guards remain in effect.

## Prerequisites before enabling dedicated execution

- Independently verify repository/organization runner access policy that permits only explicitly approved trusted workflows at a protected ref. Do not rely on branch-controlled job conditions.
- Configure a protected environment with required independent approval, prevention of self-approval and a deployment branch policy limited to the approved protected ref. Record the actual settings and enforcement evidence, not just a name or variable.
- Provision an isolated, single-use disposable Windows X64 VM with no production credentials, customer network access or persistent state; record the machine-bound marker and destruction/cleanup procedure.
- Independently review the workflow and exact source/artifact pins. Test refusal of unapproved refs before any privileged runner receives a job, and verify the approved path on the disposable VM.
- Retain all existing hosted mandatory acceptance checks. Do not register the runner or enable a dedicated dispatch workflow before these gates are independently verified.

Existing hosted acceptance evidence remains valid only for its tested revisions. Record exact source, signed package inventory, real service identities, terminal receipts, fence completion and cleanup. Actual OS reboot and physical/environment acceptance remain tracked under issue #36. No change to trust pins, production authorization or required-check settings.
