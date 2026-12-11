# BL-DELETE-CAUSAL-PROOF-COMPILER: delete the dead host Auto-DAG elaborator

- Date: 2026-12-11
- Stream: `bl-w9-k1` (`DECISION: PROACTIVE-BL-WORDLIST-AND-DEADPATH-KILL -> approved`)
- Scope: dead-path deletion only. The production verdict path is unchanged. Without an augmenter,
  `verifyCompositeReceipt` already used `parsed.data` as-is (`safeAuto.receipt === parsed.data`), so the
  replaced references keep the same behavior.

## Audit IDs

### BL-DELETE-CAUSAL-PROOF-COMPILER

- **Dead surface.** `src/server/causal-proof-compiler.ts` (714 LOC) and `src/server/composite-autodag.ts`
  (41 LOC) could only be reached through `CompositeVerifyOptions.autoDagAugmenter`. Nothing in `src/`,
  `scripts/`, or `worker/` ever set that option. The only production imports of the compiler were two
  `parsePersonaPrivilegeProfile` imports in `verify/replay/composite-grant-{account-aliases,helpers}.ts`.
  That function is a re-export from `composite-terminal.ts`, and both imports now point there directly.
- **Kernel edits.**
  - `composite-receipt.ts` drops the option, the augmenter branch, and the `rewiredEdgeCount` evidence field,
    which nothing reads.
  - `autoInferredEdgeCount` now counts only `inferSupplementalHostCausalEdges` output. That was already the
    only contribution in production.
  - `kernel/support/conversion-guards.ts` drops `enforceAutoDagEdgesOnly`. It was the edges-only boundary on
    the augmenter's output and had no other caller.
- **Corpus / harness.** The parity harnesses (`kernel-parity-pin`, `path-parity`, `kernel-fact-graph-shadow`,
  `kernel-mutation-fuzzer`) passed the augmenter, but production never did. As a result, 55 composite corpus
  cases pinned edges that the host had inferred, not edges the worker had cited.
  - Each of those cases now carries the exact augmenter output as worker-cited `composite.causalEdges`. All 55
    are digest `value_binding` edges.
  - Verdicts and FP stage/rejecter signatures are unchanged: 0 FP flips, 0 TP losses, 0 signature drift.
  - Standalone kernel tests that relied on inference now cite the same edges explicitly:
    `fix-kernel-dual-econ`, `fix-kernel-prec-v2`, `kernel-k1-conversion-soundness`, `suite-m2` Fix 1, and
    `v8-m2-r4-kernel` 4a/4b.
  - Pins that tested only the elaborator were deleted:
    - `sys-host-autodag` inference/negative tests
    - `suite-m2` Req 3 and Fix 2
    - `v8-m2-kernel-fixes` Fix 3b
    - the `kernel-soundness-fuzz` F2 compile property
    - the `kernel-purify-tcb` S6 edges-only check
    - the `v8-m2-r4-kernel` 4d case, whose `logical_key_ablation` edge only the augmenter could synthesize
- **Historical corpus.** The two paths move from `C2_EJECTED_KERNEL_FILES` to `DELETED_KERNEL_FILES` in
  `tests/check-contract-change-history.test.ts`, so `covers.files` entries that cite them stay valid.
- **Pin.** `tests/retired-causal-proof-compiler.test.ts` checks three things:
  - the module imports reject;
  - there is a compile-time absence pin on the option;
  - the four retired identifiers are semantic-regex tombstones.
- **Follow-ups, ticketed rather than expanded:**
  - `KERNEL-EXPLICIT-LOGICAL-KEY-ABLATION-TERM-EDGE`: this is a pre-existing gap on `main`.
    - **What happens:** a worker can cite a `state_transition_binding` whose verifier binding mode resolves to
      `logical_key_ablation`, from an unrelated pad write plus a same-persona denied control. `hasTermEdge`
      takes the `edgeIndex < explicitEdgeCount` branch, so a `dual_tenant_abac` receipt with free-form
      `oracleInput` confirms.
    - **What was covered:** R3-05 Must-Fix 2 only covered the augmenter-inferred form.
    - **What this branch does:** nothing. It does not change that gate.
  - `BL-DELETE-CAUSAL-PROOF-COMPILER-CASCADE`: `HostFactLog.getExchangeCapabilityFlow` (in kernel
    `host-fact-log.ts`) is now test-only. Its last production reader was the deleted compiler.
