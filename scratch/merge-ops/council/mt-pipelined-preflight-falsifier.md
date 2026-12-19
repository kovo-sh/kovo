# Pipelined merge-train preflight: falsifier found 1 disagreement in 500, build stopped

Brief: MT-THROUGHPUT (c), council report change 3. The change prepares batch k+1's merge-tree composition and its R3-05
preflight while batch k gates, and binds the result to (base sha, head shas, tree sha). Exit check 1 says to replay
the last 500 main first-parent merges and to stop with a findings note on any disagreement with
`scripts/check-kernel-review.ts`. One merge disagreed. This note covers that stop. No code changed on `main`.

## 1. Motivating Examples

**Story.** For each landed merge M, the falsifier asks: "if the train had prepared M's member on M's first parent, would
the pipelined preflight reach the same verdict as the checker on the commit that actually landed?" For 499 merges the
answer is yes. For one, the merge was not composed by the train. It was a hand-resolved `Merge branch 'main' into
<worker branch>` commit that main fast-forwarded to. The pipelined composition hits a real source conflict and gives
no R3-05 verdict at all. The checker, run on the hand-resolved tree, passes it.

**The disagreeing row (verbatim, `~/runs/mt-pipelined/falsifier/rows-*.jsonl` on the worker host):**

```json
{
  "m": "295faa6e509f2119d2a6db0abf5f6a59c05c8b6e",
  "subj": "Merge branch 'main' into kovo-job-1797530992605-859120-a0e2be94",
  "piped": "conflict",
  "plainOk": true,
  "plainRc": 0,
  "agree": false,
  "treeEqual": false,
  "pipedNote": "conflicts beyond the generated-JSON registry: src/server/verify/coding-prove/oracle-spec-registry.ts, tests/oracle-spec-registry-split-parity.test.ts"
}
```

The commit message itself lists the same two paths under `# Conflicts:`.

## 2. Findings

1. **Falsifier result over the last 500 first-parent merges** (window `15238a965f4e`..`2b8e26e02273`, all 500 covered):

   | pipelined `pass` | pipelined `conflict` | checker `ok: true` | disagreements | composed tree != landed tree  |
   | ---------------- | -------------------- | ------------------ | ------------- | ----------------------------- |
   | 499              | 1                    | 500                | **1**         | 128 (all with equal verdicts) |
   - **Pipelined side:** `composeAndReview({ base: M^1, members: [M^2] })`, which composes with merge-tree and runs the
     unchanged `defaultKernelReview` (widened manifest).
   - **Reference side:** `check-kernel-review.ts --root <worktree at M> --base M^1 --json`.
   - There were zero review-verdict disagreements. On every merge where both sides produced an R3-05 verdict, they
     matched.

2. **The disagreement is a composition gap, not an R3-05 gap. It is fail-closed, and it is today's behavior.**
   - `295faa6e` is one of 6 non-train merges in the window, and the only one that conflicts.
   - Today's serial preflight (`git merge` in a temp worktree plus `resolveManifestConflict`) rejects the same pair with
     the same reason, so the train would settle it `CONFLICT_DEFERRED` before and after the change.
   - The pipelined side is stricter, never more permissive. The exit check as written still counts it as a
     disagreement, so the build is stopped.

3. **128 composed trees differ from the landed trees, and every one of them has an equal verdict.**
   - These are train merges whose landed tree came from generated-JSON regen or normalization
     (`regenStaleMergeDetached`, `normalizeGeneratedTip`), or from a resolved registry conflict.
   - Today's preflight never reviewed those trees either (plain merge). The land-time R3-05 review still binds the
     exact gated tip.
   - A pipelined preflight binding on the composed tree sha is therefore binding on a tree that often never lands.
     That is fine for reuse, because the land-time review still runs, but it is worth stating.

4. **A concurrent `git worktree add` race in the shared repo.** With 5 falsifier processes running, one
   `composeAndReview` threw:

   ```
   git worktree add ... failed (128): fatal: failed to read <repo>/.git/worktrees/kovo-merge-batch-pre-<id>/commondir
   ```

   - **Today:** the serial preflight already throws on the same race. Within one train process its worktree adds are
     serial, but other processes on the host also add worktrees to the shared repo.
   - **With the change:** a prepare child would add one more concurrent worktree add beside the head's landing-tip
     review worktrees. In the child the failure is fail-safe (`prepare_failed`, then recompute). In the serial path a
     throw ends the consume cycle, which is the same as today.

## 3. What would unblock it (smallest first)

1. **Operator decision: does a stricter `conflict` count as a disagreement?** Options:
   - restrict the falsifier to merges where both sides produce an R3-05 verdict;
   - count "pipelined fail-closed while the reference passes" as agreement for the conflict class only.

   The 500-row replay already in hand (worker host, `~/runs/mt-pipelined/falsifier/`) can be re-scored without
   re-running.

2. **Re-dispatch with the stopped implementation** if the rule is relaxed. It is preserved as
   `~/runs/mt-pipelined/impl-patches/000{1..4}-*.patch` on the worker host (commits `2214f2f604`..`efbc5b1fdc`, no
   longer referenced by any branch). It contains:
   - `scripts/lib/merge-batch-pipelined.mts`: the single preflight `composeAndReview`; `takePrepared` with the binding
     misses `base_moved`, `head_moved`, `tree_moved`, `kernel_batch` (via `partitionKernelMembers`, no new
     classifier), `infra_fault` and `unverifiable`; a `prepare` CLI child.
   - A ~15-line wiring change in `scripts/merge-batch.mjs`: the preflight loop now calls `runPreflight`, and
     `runQueuedBatch` wraps the candidate gate and drains every prepare child.
   - `tests/merge-batch-pipelined-preflight.test.ts`, 6 cases: real-process CLI; stale after base, head or tree moves;
     kernel batch never prepared or reused; reused rejection identical to fresh; cycle store; rolling-train reuse with
     one review.

   That branch passed `worker-self-check.sh` (526 impacted tests, tsc, static ratchets), `sim-gate.sh` and
   `check-unwired`. It did not touch `merge-train-queue.mjs`, and the `merge-batch-kernel-lane-unmanifested-file`
   static guard stayed green.

3. **Before re-landing, decide the worktree-race exposure (finding 4).** Either accept it as fail-safe, or serialize
   worktree creation per repo in the prepare child. A per-repo lock is a structural invariant, not a cap.

Notes:

- `scratch/merge-ops/council/council-mt-throughput-report.md` is not in the repo, so the design was taken from the
  brief.
- Exit check 4 (full `scripts/worker-gate.sh`) was not run: the worker dispatch rules forbid it inside a session.
