/**
 * host-deliverable-gate.mts — kovo-dispatch job-done runs the dispatched brief's `## Deliverable Check` (static rules +
 * argv-only `exit_commands`) fail closed on the committed branch tip, BEFORE the sniper check, R3-05, the pre-enqueue
 * check, and the merge train (kovo-dispatch-results.mjs `runJobDone`).
 *
 * One evaluation path: `scripts/check-cutover-manifest.mts --manifest-b64 <b64> --repo . --stream <stream>` taken
 * from the BASE, the merge-base of `main` and the branch tip (base-pinned-grader.mts: a main commit, always in the
 * tip's history, so a pool node's checkout holds it too), run with cwd = a scratch worktree of `refs/heads/<branch>`
 * (with-scratch-worktree.mts links the installed dependencies). The branch never supplies its own checker; only the
 * manifest's exit_commands (the deliverable under test) run the branch's code. A manifest with `exit_commands` on a
 * host whose registry parks `local` runs through the job-done heavy placement (job-done-offload.mts
 * `deliverableExitCmd`; a saturated pool is waited out within the deliverable budget, unplaced = status null = fail
 * closed); everything else runs locally. Every run is bounded by
 * `deliverableTimeoutMs` (the registered pre-enqueue remote budget): a stuck checker / exit command fails the check.
 * The worker-side `--allow-override` receipt is never honoured here: the override settles earlier (gate-override.mts).
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { basePinnedGraderArgv } from './base-pinned-grader.mts'
import {
  deliverableCheckRequirement,
  deliverableTimeoutMs,
  manifestToWire,
  parseDeliverableCheck,
} from './cutover-manifest-check.mts'
import type { JobDoneHeavyRunner } from './job-done-offload.mts'
import { isLocalNodeDisabled, type RunResult } from './post-job-remote-offload.mts'
import { formatWorktreeAddFailure, withScratchWorktree } from './with-scratch-worktree.mts'

type Env = Record<string, string | undefined>
type Git = (cwd: string, args: string[]) => { code: number; stdout: string; stderr?: string }

export const DELIVERABLE_CHECK_FAILED_DETAIL = 'deliverable-check-failed'
/** The checker, always read from the base commit (local and placed runs alike), never the branch's copy. */
const CHECK_SCRIPT = 'scripts/check-cutover-manifest.mts'
const MAIN_REF = 'refs/heads/main'
/** spawnSync capture ceiling of the local checker child (overflow = spawn error = fail closed). */
const CHECKER_MAX_BUFFER_BYTES = 64 << 20

export interface HostDeliverableJob {
  readonly stream: string
  readonly branch: string
  readonly promptFile?: string | null
}

export interface HostDeliverableDeps {
  readonly repoRoot: string
  readonly env: Env
  readonly git: Git
  readonly say: (line: string) => void
  /** The heavy placement port (production: `jobDoneHeavyRunner()`). */
  readonly runHeavy: JobDoneHeavyRunner
}

export type HostDeliverableVerdict =
  | { readonly ok: true; readonly why: string }
  | {
      readonly ok: false
      readonly detail: typeof DELIVERABLE_CHECK_FAILED_DETAIL
      readonly why: string
    }

function localRun(argv: readonly string[], cwd: string, env: Env): RunResult {
  const timeoutMs = deliverableTimeoutMs(env)
  const r = spawnSync(argv[0]!, argv.slice(1), {
    cwd,
    env,
    encoding: 'utf8',
    maxBuffer: CHECKER_MAX_BUFFER_BYTES,
    timeout: timeoutMs,
  })
  const timedOut = (r.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT'
  const killed = timedOut ? `timed out after ${timeoutMs}ms (killed)` : null
  const why = [r.stderr, killed ?? r.error?.message ?? (r.signal ? `killed by ${r.signal}` : '')]
    .filter(Boolean)
    .join('\n')
  return { status: killed ? null : (r.status ?? null), stdout: String(r.stdout ?? ''), stderr: why }
}

function lastLines(text: string): string {
  return text.trim().split('\n').filter(Boolean).slice(-6).join(' | ')
}

/** The brief's deliverable verdict on the branch tip (logs `DELIVERABLE_CHECK_FAILED` on any failure). */
export function runHostDeliverableGate(
  job: HostDeliverableJob,
  deps: HostDeliverableDeps,
): HostDeliverableVerdict {
  const fail = (why: string): HostDeliverableVerdict => {
    deps.say(
      `[kovo-dispatch] DELIVERABLE_CHECK_FAILED job=${job.stream} branch=${job.branch} ${why}`,
    )
    return { ok: false, detail: DELIVERABLE_CHECK_FAILED_DETAIL, why }
  }
  if (!job.promptFile) return { ok: true, why: 'no brief' }
  let brief: string
  try {
    brief = readFileSync(job.promptFile, 'utf8')
  } catch (err) {
    return fail(`brief unreadable: ${(err as NodeJS.ErrnoException)?.code ?? err}`)
  }
  const parsed = parseDeliverableCheck(brief)
  if (parsed.kind === 'invalid') return fail(`manifest invalid: ${parsed.errors.join('; ')}`)
  if (parsed.kind === 'absent') {
    const need = deliverableCheckRequirement({ stream: job.stream, brief })
    return need.kind === 'required'
      ? fail(`${need.why} requires a ## Deliverable Check block`)
      : { ok: true, why: 'no ## Deliverable Check block' }
  }
  const manifest = parsed.manifest
  const b64 = Buffer.from(JSON.stringify(manifestToWire(manifest)), 'utf8').toString('base64')
  const tip = deps.git(deps.repoRoot, [
    'rev-parse',
    '--verify',
    '--quiet',
    `refs/heads/${job.branch}^{commit}`,
  ])
  const sha = tip.code === 0 ? tip.stdout.trim() : ''
  if (!sha) return fail(`branch refs/heads/${job.branch} unresolvable`)
  const fork = deps.git(deps.repoRoot, ['merge-base', MAIN_REF, sha])
  const base = fork.code === 0 ? fork.stdout.trim() : ''
  if (!base) return fail(`no merge-base of ${MAIN_REF} and ${job.branch}: no base checker to pin`)
  const argv = basePinnedGraderArgv({
    base,
    entry: CHECK_SCRIPT,
    args: ['--manifest-b64', b64, '--repo', '.', '--stream', job.stream],
    subject: [],
  })
  const offload = manifest.exit_commands.length > 0 && isLocalNodeDisabled(undefined, deps.env)
  const scratch = {
    repoRoot: deps.repoRoot,
    sha,
    env: deps.env,
    git: deps.git,
    prefix: 'kovo-deliverable-',
  }
  const run = withScratchWorktree(scratch, (wt, runEnv): RunResult => {
    // A parent `node --test` context would make a node child report into it instead of exiting on its own verdict.
    const { NODE_TEST_CONTEXT: _parent, ...childEnv } = runEnv
    if (!offload) return localRun(argv, wt, childEnv)
    return deps.runHeavy({
      kind: 'deliverableExitCmd',
      cwd: wt,
      argv,
      timeoutMs: deliverableTimeoutMs(childEnv),
      env: childEnv,
      runLocal: (a, cwd) => localRun(a, cwd, childEnv),
      say: deps.say,
    })
  })
  if ('failed' in run) return fail(`scratch checkout failed: ${formatWorktreeAddFailure(run)}`)
  if (run.status !== 0)
    return fail(`exit=${run.status ?? 'none'} ${lastLines(`${run.stderr}\n${run.stdout}`)}`)
  return { ok: true, why: lastLines(run.stdout) }
}
