# Windows signed acceptance performance

The existing independently approved service-definition hash is unchanged. The native fast path reads SCM configuration/status and the original environment/dependency registry fields; it is used only when the result reproduces the independently approved digest. Unsupported definitions use the existing full PowerShell inspection. Native fixture parity is required. No cached fence, process identity or configuration is trusted for a mutation.

`ADC_INITIAL_TIMING <stage> <milliseconds>` is a fixed-label monotonic interval, not an arbitrary diagnostic or credential dump. Compare exact-source logs to identify slow stages before changing deadlines.

The signed role workflow offers manually dispatched `rollback`, `positive`, and `integrated` scenarios on isolated disposable runners. Pull requests and main pushes retain integrated coverage (default). The signed two-version job still verifies both exact independently signed versions, including previous activation; only its redundant standalone archive unit invocation is removed (retained in signed role CI). Focused results are not a substitute for the integrated gate.

The previous source `3d2adcd1fef1a046064c3797b147e19a63f48487` is unchanged. The existing pin must be independently reviewed and its positive activation verified before upgrade acceptance can be claimed. A new baseline requires coordinated freeze release and independent approval; do not replace it simply to make CI pass.

Manual two-version dispatch also supports `baseline_only=true`. This executes the real signed previous release, its refusal/rollback, positive activation and inventory verification, emits a distinct previous-baseline marker, then cleans up. It cannot satisfy the integrated two-version gate. PR/main executions never select this mode.
