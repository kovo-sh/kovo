/**
 * Commit-trailer step of the pre-enqueue check (`pre-enqueue-check.mts`): the merge gate's commit-message
 * static phases (`scripts/worker-gate.sh` `static_checks_declare`) run on the calling host BEFORE the branch
 * burns a merge-train slot. Same scripts, same `--base <main sha>` flag (`KOVO_CONTRACT_BASE` in the gate),
 * same order and labels, in a scratch worktree of the SAME merged commit the gate checks, so the verdict is
 * the gate's verdict: the guards' rules are never reimplemented here.
 *
 * A guard whose script the merged tree does not ship is not run here: this is the early check, and the merge
 * gate (which registers the guards unconditionally) still fails a deleted guard closed.
 *
 * Each guard runs base-pinned (scripts/lib/base-pinned-grader.mts): main's copy of the guard grades the merged
 * tree's commits through `--root`, so a branch that rewrites a guard to exit 0 never grades itself.
 */

import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { runBasePinnedGrader } from './base-pinned-grader.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { conclusive, inconclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import { CONTRACT_CHANGE_EXITS } from '../check-contract-change.ts'
import { VERDICT_FLIP_EXITS } from '../check-verdict-flip.ts'
import { formatWorktreeAddFailure, withScratchWorktree } from './with-scratch-worktree.mts'

/**
 * worker-gate.sh's commit-message guards, in gate order, with its phase labels (`static: <label>`) and the exit
 * vocabulary each guard declares next to its main() (0 pass, 1 violation; usage and a failed git read: no verdict).
 * `passReport` is the completion line the guard's main() prints on a pass: an exit 0 without it means main() never
 * ran (e.g. an isMain miss), which is no verdict, never a pass.
 */
export const COMMIT_TRAILER_GUARDS = [
  {
    reason: 'contract-change',
    label: 'contract-change trailer lint',
    script: 'scripts/check-contract-change.ts',
    exits: CONTRACT_CHANGE_EXITS,
    passReport: /^contract-change \[.*\]: PASS /m,
  },
  {
    reason: 'verdict-flip',
    label: 'verdict-flip & gate-repair guard',
    script: 'scripts/check-verdict-flip.ts',
    exits: VERDICT_FLIP_EXITS,
    passReport: /^check-verdict-flip \[.*\]: PASS /m,
  },
] as const
export type CommitTrailerReason = (typeof COMMIT_TRAILER_GUARDS)[number]['reason']
/**
 * Guard output lines naming a violation (`  FAIL  <v>`, verdict-flip `  - <v>`, `ERROR`,
 * contract-change `contract-change [<range>]: FAIL (<missing IDs>)`).
 */
const VIOLATION_RE = /^\s*(?:FAIL\s|-\s|ERROR:)|^contract-change \[.*\]: FAIL \(/
const GUARD_TIMEOUT_MS = 60_000

type Env = Record<string, string | undefined>
type Git = (cwd: string, args: string[], timeout?: number) => { code: number; stdout: string }
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>

export interface CommitTrailerFailure {
  /** The first failing guard (gate order). */
  reason: CommitTrailerReason
  /** Every failing guard's output (each headed by its phase label): the violation lines name sha + trailer. */
  detail: string
  /** The first violation line (else the first output line) of the first failing guard. */
  firstError: string
}

/** Phase label worker-gate.sh records for a static check (`phase_record FAIL "static: <label>"`). */
export const trailerGuardPhase = (reason: CommitTrailerReason): string =>
  `static: ${COMMIT_TRAILER_GUARDS.find(g => g.reason === reason)!.label}`

/**
 * Run the commit-trailer guards over `merge-base(main, merged)..merged` (= the branch's own commits) in a
 * scratch worktree of `merged`. A conclusive null means every shipped guard passed.
 */
export function runCommitTrailerGuards(
  { repoRoot, main, merged }: { repoRoot: string; main: string; merged: string },
  deps: { git: Git; env: Env; spawnSync?: SpawnText },
): InfraVerdict<CommitTrailerFailure | null> {
  const spawn = deps.spawnSync ?? (nodeSpawnSync as SpawnText)
  const result = withScratchWorktree(
    { repoRoot, sha: merged, env: deps.env, git: deps.git, prefix: 'kovo-pre-enqueue-trailers-' },
    (wt, runEnv): InfraVerdict<CommitTrailerFailure | null> => {
      // A parent `node --test` context would make a child report into it instead of exiting non-zero.
      const { NODE_TEST_CONTEXT: _parent, ...env } = ensureKovoTmpEnv(runEnv)
      const failed: { guard: CommitTrailerReason; lines: string[]; first: string }[] = []
      for (const g of COMMIT_TRAILER_GUARDS) {
        if (!existsSync(join(wt, g.script))) continue
        // main's guard (never the branch's) reads THIS tree's commits through `--root wt`.
        const grader = {
          base: main,
          entry: g.script,
          args: ['--base', main, '--root', wt],
          subject: [],
        }
        const r = runBasePinnedGrader(grader, {
          cwd: wt,
          env,
          timeoutMs: GUARD_TIMEOUT_MS,
          maxBufferBytes: 16 << 20,
          spawn,
        })
        const verdict = syncGateVerdict(r, g.label, g.exits)
        if (verdict.kind === 'inconclusive') return verdict
        if (verdict.value === 'pass') {
          if (g.passReport.test(r.stdout ?? '')) continue
          return inconclusive(
            'no_verdict',
            `${g.label}: exit 0 without its PASS report line (the guard's main() never ran; no verdict)`,
          )
        }
        const output = [r.stdout, r.stderr].filter(Boolean).join('\n')
        const lines = output.split('\n').filter(l => l.trim())
        const exit = 'exit 1'
        const first = lines.find(l => VIOLATION_RE.test(l)) ?? lines[0] ?? exit
        failed.push({ guard: g.reason, lines: lines.length ? lines : [exit], first: first.trim() })
      }
      const [head] = failed
      if (!head) return conclusive(null)
      return conclusive({
        reason: head.guard,
        detail: failed.flatMap(f => [`[${trailerGuardPhase(f.guard)}]`, ...f.lines]).join('\n'),
        firstError: head.first,
      })
    },
  )
  if ('failed' in result)
    return inconclusive(
      'setup',
      `pre-enqueue: cannot open a scratch worktree of ${merged} for the trailer guards: ${formatWorktreeAddFailure(result)}`,
    )
  return result
}
