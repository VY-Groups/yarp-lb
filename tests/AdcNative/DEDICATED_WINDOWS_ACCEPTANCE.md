# Supplemental dedicated Windows acceptance

The required signed Windows SCM/DPAPI and two-version upgrade workflows continue to run automatically on hosted Windows for pull requests and main pushes. Archive smoke is additional coverage, not a substitute. No missing, skipped or manual-only check is a pass.

The separately named dedicated workflows are optional supplemental manual executions, using the same signed acceptance harness. They require an independently provisioned ephemeral Windows X64 VM, the gatewaycore-disposable-acceptance runner label, the gatewaycore-disposable-windows-acceptance environment, GC_ADC_DEDICATED_VM_APPROVED=true, and the exact machine-bound disposable runner marker. Restrict runner access to authorized maintainers and reviewed sources. Do not use a persistent or customer production runner. No dedicated runner has been provisioned or tested in this PR. Manual workflow dispatch availability depends on default-branch workflow registration.

Record exact source, signed package inventory, real service identities, terminal receipts, fence completion, and cleanup evidence. Actual OS reboot and physical environment execution remain tracked in issue 36; signed software acceptance remains mandatory. No change to trust pins or required-check settings.
