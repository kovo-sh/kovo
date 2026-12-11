/**
 * Commit-trailer step of the pre-enqueue check (`pre-enqueue-check.mts`): the merge gate's commit-message
 * static phases (`scripts/worker-gate.sh` `static_checks_declare`) run on the calling host BEFORE the branch
 * burns a merge-train slot. Same scripts, same `--base <main sha>` flag (`KOVO_CONTRACT_BASE` in the gate),
 * same order and labels, in a scratch worktree of the SAME merged commit the gate checks, so the verdict is
 * the gate's verdict: the guards' rules are never reimplemented here.
 *
 * A guard whose script the merged tree does not ship is not run here: this is the early check, and the merge
 * gate (which registers the guards unconditionally) still fails a deleted guard closed.
 */

import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { withScratchWorktree } from './with-scratch-worktree.mts'

/** worker-gate.sh's commit-message guards, in gate order, with its phase labels (`static: <label>`). */
export const COMMIT_TRAILER_GUARDS = [
  {
    reason: 'contract-change',
    label: 'contract-change trailer lint',
    script: 'scripts/check-contract-change.ts',
  },
  {
    reason: 'verdict-flip',
    label: 'verdict-flip & gate-repair guard',
    script: 'scripts/check-verdict-flip.ts',
  },
  {
    reason: 'fix-provenance',
    label: 'fix provenance trailer guard',
    script: 'scripts/check-fix-provenance.ts',
  },
] as const
export type CommitTrailerReason = (typeof COMMIT_TRAILER_GUARDS)[number]['reason']
/**
 * Guard output lines naming a violation (fix-provenance `  FAIL  <v>`, verdict-flip `  - <v>`, `ERROR`,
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
 * scratch worktree of `merged`. Null when every shipped guard passes; throws when the
 * scratch worktree cannot be opened (callers fail closed).
 */
export function runCommitTrailerGuards(
  { repoRoot, main, merged }: { repoRoot: string; main: string; merged: string },
  deps: { git: Git; env: Env; spawnSync?: SpawnText },
): CommitTrailerFailure | null {
  const spawn = deps.spawnSync ?? (nodeSpawnSync as SpawnText)
  const result = withScratchWorktree(
    { repoRoot, sha: merged, env: deps.env, git: deps.git, prefix: 'kovo-pre-enqueue-trailers-' },
    (wt, runEnv): CommitTrailerFailure | null => {
      // A parent `node --test` context would make a child report into it instead of exiting non-zero.
      const { NODE_TEST_CONTEXT: _parent, ...env } = ensureKovoTmpEnv(runEnv)
      const failed = COMMIT_TRAILER_GUARDS.flatMap(g => {
        // `--root wt` = the guards' default root in a real checkout; explicit (and the script's realpath, which
        // its is-main check compares) so a symlinked `scripts/` still runs and reads THIS tree's commits.
        const script = join(wt, g.script)
        if (!existsSync(script)) return []
        const args = [realpathSync(script), '--base', main, '--root', wt]
        const r = spawn(process.execPath, args, {
          cwd: wt,
          env,
          encoding: 'utf8',
          timeout: GUARD_TIMEOUT_MS,
          killSignal: 'SIGKILL',
          maxBuffer: 16 << 20,
        })
        if (r.status === 0) return []
        const output = [r.stdout, r.stderr, r.error?.message].filter(Boolean).join('\n')
        const lines = output.split('\n').filter(l => l.trim())
        const exit = r.status ?? `signal ${r.signal ?? 'unknown'}`
        const first = lines.find(l => VIOLATION_RE.test(l)) ?? lines[0] ?? `exit ${exit}`
        return [{ guard: g, lines: lines.length ? lines : [`exit ${exit}`], first: first.trim() }]
      })
      const [head] = failed
      if (!head) return null
      return {
        reason: head.guard.reason,
        detail: failed
          .flatMap(f => [`[${trailerGuardPhase(f.guard.reason)}]`, ...f.lines])
          .join('\n'),
        firstError: head.first,
      }
    },
  )
  if (result !== null && 'failed' in result)
    throw new Error(
      `pre-enqueue: cannot open a scratch worktree of ${merged} for the trailer guards`,
    )
  return result
}
