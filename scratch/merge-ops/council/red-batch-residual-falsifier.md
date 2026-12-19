# Red-batch residual re-gate: falsifier not run, build stopped

Brief: MT-THROUGHPUT (a), council report change 1 ("re-run only failed ∪ unrun files, eject the reproducing
member, gate survivors once"). Exit check 1 says to replay 24 h of re-gates before building and to stop with a
findings note if any failure falls outside failed ∪ unrun ∪ ejected. This note covers that stop. No code changed.

## 1. What happened

The falsifier could not be run on the worker that took this brief, and the residual set it would test cannot be
built from what the gate records today. Building the helper anyway would skip the soundness check the brief
requires before any code.

## 2. Findings

1. **No replay inputs on the worker host.**
   - `~/.config/kovo/merge-logs/` holds 7 stale test logs dated 12-09. There is no
     `merge-queue-daemon-standing.log`, and no queue-file history covers the last 24 h.
   - `scratch/merge-ops/council/council-mt-throughput-report.md` is not in the repo.
   - Both live on the merge coordinator. Dispatched workers cannot reach it: there is no ssh alias and no state
     sync for `merge-logs`.
   - `~/.config/kovo/flake-ledger.jsonl` (2,417 rows) is not a substitute. It records only in-run
     `contention_fail_isolated_pass` retries, never what a re-gate found.

2. **The gate log does not name "unrun" files, so failed ∪ unrun cannot be computed today.**
   - `failingTestFilesFromGateLog` (`scripts/lib/merge-batch-main-red.mts`) recovers failed files only.
   - `run-fast-tests.sh` logs inventory counts (`Fast-test inventory PASS: N discovered …`), not each file that
     passed.
   - When `worker-gate.sh` fails fast, it kills sibling lanes and logs them by label: `ABORTED (fail-fast): <label>`
     (line ~1113). The files inside a killed fast-test lane are never listed.
   - So unrun = planned − (passed ∪ failed) needs two things the gate does not write today: the planned file list
     and a verdict for each file.

3. **Not every red gate is a test failure.** Typecheck and static-check failures (`failedGatePhases`) are failed
   _phases_. A residual run over files does not cover them, so the helper would need a "re-run failed phases" leg
   too. Today that leg is the whole-group re-gate or `ejectOrFanout`'s static-findings ownership.

## 3. What would unblock it (bedrock, smallest first)

1. Have run-fast-tests write a per-gate file manifest into the gate log: planned files, plus one
   `pass|fail|timeout|aborted` row per file. This is a new log contract with real producer and consumer tests,
   and no new cap.
2. Run the 24 h replay on the coordinator, which has the standing log and the queue file. Re-dispatch the build
   only if every re-gate failure falls inside failed ∪ unrun ∪ ejected, using the manifest from step 1.
3. Then build `scripts/lib/merge-batch-residual.mts`, as one path replacing the flaky re-gate
   (`settleFail` `flaky_regate`), `ejectOrFanout`'s survivor re-gate, and the solo fan-out. Two rules from the
   brief carry over: critical leads still split first (`splitPiggybacked`), and kernel-reachable red files keep
   today's path.
