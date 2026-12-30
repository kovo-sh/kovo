---
trigger: glob
globs:
  - 'src/server/**'
  - 'tests/sim/**'
description: 'Runtime contracts: every recall bug found in a pulse lands a deterministic sim scenario, plus a typed contract when host state broke.'
---

# Runtime Contracts

1. **Every post-pulse recall bug fix lands its guards in the same PR:** a deterministic scenario in `tests/sim/scenarios/` that fails without the fix, plus a typed runtime contract on the host state that broke. When no host state broke (prompt wording, a missing primitive), land the scenario alone, never an empty contract.
2. **Declare once, check at the seam:** call `defineContract('<layer>.<subject>.<rule>', severity)` at module scope with a literal id whose prefix is the file's layer in `scripts/layer-map.json`, then check it with `pre`, `post`, `invariant` or `unreachable` (all from `src/server/core/contracts/index.ts`).
3. **Pick the severity by who can cause the breach:**
   - `soundness`: a breach could make a verdict wrong. Recorded, then thrown; a `catch` around the check must rethrow it.
   - `hard_abort`: a state only host code can cause. Recorded, then thrown, and its trip line lets the supervisor stop the run. Never use it for anything a target can trigger.
   - `diagnostic`: caused by the target, or only suspicious. Recorded, never thrown: the check returns `false`, so the caller still needs its own refusal.
4. **Facts carry no raw text:** only numbers, booleans, `null`, `maskedFact(...)` and `tokenFact(...)`.
5. **Keep the run's scope:** work shared by several runs (pools, timers) starts in `withoutContractScope` and passes the owning run's scope to each check; library event callbacks go through `bindContractSnapshot`. Never use `async_hooks.createHook`.
6. **Kernel and protocol stay pure:** no file in `scripts/kernel-manifest.json` and nothing under `src/server/protocol/**` imports contracts; put the check in the nearest non-kernel caller. Kernel fixes still need their [R3-05](r3-05-kernel-review.md) pins.
7. **A scenario is one file:** export `scenario: LoopbackScenario` (a fault app plus its planned edge faults); adding the file registers it. It runs on the vulnerable and the hardened build, so it guards recall and 0 FP together. Use generic app names and no internal mocks.
8. **Prove the contract trips:** run the broken state in a test under `createContractScope({ kind: 'enforce', expectDiagnostics: [] })` and assert the trip. The static guard `scripts/static-invariants/runtime-contracts-hygiene.mts` checks the import fences, the id prefix and that some test names each id; it cannot tell whether that test trips it.
9. **Test cancel, reset and reuse on the real component:** when a coordinator cancels, resets or reuses a stateful component across calls, at least one `<5s` test drives the real driver or reviewer, with fakes only at the outer edges ([`test-ladder.md`](test-ladder.md)). Cancel or reset one call midway, then assert that an unrelated call and the close still finish cleanly. A stubbed component never counts alone: it cannot show state that leaks from one call to the next.
