# Proposed Windows CI-only previous-source baseline

This change is for independent review and complete signed two-version CI only. It is not a production package authorization or a change to either frozen customer/authority release.

- Original previous source: `3d2adcd1fef1a046064c3797b147e19a63f48487`.
- Proposed replacement: `7a6451f8a396e0b6abdda6e70a68b31f149a7776`, a direct descendant of the original source on `codex/adc-phase2-previous-release-controller-backport`.
- Current target parent: `011d25ae20cf3415ac850b28605e966b5eb196cf`.
- [Backport comparison](https://github.com/VY-Groups/yarp-lb/compare/3d2adcd1fef1a046064c3797b147e19a63f48487...7a6451f8a396e0b6abdda6e70a68b31f149a7776).
- [Verified baseline diagnostic, run 48333176624, job 148406931957](https://github.com/VY-Groups/yarp-lb/actions/runs/48333176624/job/148406931957). This completed actual signed previous-source activation, wrong-privacy rollback, durable receipts, real distributed fence release, positive authenticated readiness, automatic startup checks and cleanup.
- [Current signed Windows role-license acceptance](https://github.com/VY-Groups/yarp-lb/actions/runs/48332975626/job/148406207604) also succeeded.
- [Original source failure](https://github.com/VY-Groups/yarp-lb/actions/runs/48332976522/job/148406210200) timed out during activation before the two-version upgrade.

Only the Windows test's fixed source pin changes. The candidate and current target must still be different, separately compiled and independently signed and verified using the existing disposable CI authority. Retain the full signed upgrade workflow, including previous activation, upgrade failure restoration, successful upgrade, exact release inventory and subsequent ordinary deployment. Linux's previous-source pin is unchanged.

Approval required from a reviewer independent of the backport author. Before integrating the pin, confirm the exact candidate source diff, diagnostic evidence and new full two-version workflow result. Do not count the baseline-only diagnostic as integrated upgrade acceptance. No main merge or production trust changes while the existing release freeze remains active.
