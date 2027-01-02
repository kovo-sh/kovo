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
 * `deliverableExitCmd`; a saturated pool is waited out until a machine takes the check, unplaced = status null = an
 * infra fault, never a pass); everything else runs locally. Every run, once placed, is bounded by `deliverableTimeoutMs` (the
 * registered pre-enqueue remote budget): the checker bounds each exit command itself (a stuck one is its exit-1
 * verdict); a checker the outer bound kills named no verdict (an infra fault, never a pass).
 * The worker-side `--allow-override` receipt is never honoured here: the override settles earlier (gate-override.mts).
 * The checker's exit is graded through its declared vocabulary (CUTOVER_MANIFEST_EXITS): only exit 1 (a deliverable
 * rule failed) fails the branch. Everything else (status null: timed out / unplaced, 75 host fault, 2 usage / checker
 * throw, a signal, a scratch-checkout failure) is the typed `deliverable-check-infra-fault`: no verdict, never a pass,
 * retried on the next dispatch instead of blaming the branch.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { basePinnedGraderArgv } from './base-pinned-grader.mts'
import { CUTOVER_MANIFEST_EXITS } from './check-cutover-manifest-exits.mts'
import {
  type DeliverableManifest,
  deliverableCheckRequirement,
  deliverableTimeoutMs,
  manifestToWire,
  parseDeliverableCheck,
} from './cutover-manifest-check.mts'
import { registryParked } from './host-parked.mts'
import type { JobDoneHeavyRunner } from './job-done-offload.mts'
import { gateVerdict } from './merge-infra-verdict.mts'
import type { RunResult } from './post-job-remote-offload.mts'
import {
  formatWorktreeAddFailure,
  withScratchWorktree,
  type WorktreeAddFailure,
} from './with-scratch-worktree.mts'

type Env = Record<string, string | undefined>
type Git = (cwd: string, args: string[]) => { code: number; stdout: string; stderr?: string }

export const DELIVERABLE_CHECK_FAILED_DETAIL = 'deliverable-check-failed'
/** The checker run named no verdict (host fault, timeout, usage, unplaced): retried, never a branch FAIL or a pass. */
export const DELIVERABLE_CHECK_INFRA_FAULT_DETAIL = 'deliverable-check-infra-fault'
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
  | {
      readonly ok: false
      readonly detail: typeof DELIVERABLE_CHECK_INFRA_FAULT_DETAIL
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

/** The base commit the checker of `sha` is pinned to: its merge-base with main (in the history of `sha`); '' = none. */
export function pinnedCheckerBase(repoRoot: string, sha: string, git: Git): string {
  const fork = git(repoRoot, ['merge-base', MAIN_REF, sha])
  return fork.code === 0 ? fork.stdout.trim() : ''
}

/**
 * The checker must leave this host: it parses the tree, and exit_commands may run a test. The registry alone decides, no
 * switch: not even `KOVO_ALLOW_LOCAL_HEAVY` gives a parked host the packages the checker needs.
 */
export function deliverableLeavesHost(env: Env): boolean {
  return registryParked(env).kind !== 'open'
}

/**
 * Run the checker of `base` on a scratch checkout of `sha`: placed on the pool when `deliverableLeavesHost`, else here.
 * The raw result (status null: timed out, killed, or never placed), graded by the caller.
 */
export function runPinnedDeliverableCheck(
  check: {
    readonly sha: string
    readonly base: string
    readonly stream: string
    readonly manifest: DeliverableManifest
  },
  deps: HostDeliverableDeps,
): RunResult | WorktreeAddFailure {
  const { sha, base, stream, manifest } = check
  const b64 = Buffer.from(JSON.stringify(manifestToWire(manifest)), 'utf8').toString('base64')
  const argv = basePinnedGraderArgv({
    base,
    entry: CHECK_SCRIPT,
    args: ['--manifest-b64', b64, '--repo', '.', '--stream', stream],
    subject: [],
  })
  const offload = deliverableLeavesHost(deps.env)
  const { repoRoot, env, git } = deps
  const scratch = { repoRoot, sha, env, git, prefix: 'kovo-deliverable-' }
  return withScratchWorktree(scratch, (wt, runEnv): RunResult => {
    // A parent `node --test` context would make a node child report into it instead of exiting on its own verdict.
    const { NODE_TEST_CONTEXT: _parent, ...childEnv } = runEnv
    if (!offload) return localRun(argv, wt, childEnv)
    return deps.runHeavy({
      kind: 'deliverableExitCmd',
      cwd: wt,
      argv,
      timeoutMs: deliverableTimeoutMs(childEnv),
      env: { ...childEnv, KOVO_POOL_OFF: undefined }, // it would bring the checker back to this parked host
      runLocal: (a, cwd) => localRun(a, cwd, childEnv),
      say: deps.say,
    })
  })
}

/**
 * The brief's deliverable verdict on the branch tip (logs `DELIVERABLE_CHECK_FAILED` on a branch verdict,
 * `DELIVERABLE_CHECK_INFRA_FAULT` when the checker run named none).
 */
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
  const fault = (why: string): HostDeliverableVerdict => {
    deps.say(
      `[kovo-dispatch] DELIVERABLE_CHECK_INFRA_FAULT job=${job.stream} branch=${job.branch} ${why} ` +
        '(no verdict: retried, never a pass)',
    )
    return { ok: false, detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL, why }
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
  const tip = deps.git(deps.repoRoot, [
    'rev-parse',
    '--verify',
    '--quiet',
    `refs/heads/${job.branch}^{commit}`,
  ])
  const sha = tip.code === 0 ? tip.stdout.trim() : ''
  if (!sha) return fail(`branch refs/heads/${job.branch} unresolvable`)
  const base = pinnedCheckerBase(deps.repoRoot, sha, deps.git)
  if (!base) return fail(`no merge-base of ${MAIN_REF} and ${job.branch}: no base checker to pin`)
  const run = runPinnedDeliverableCheck({ sha, base, stream: job.stream, manifest }, deps)
  if ('failed' in run) return fault(`scratch checkout failed: ${formatWorktreeAddFailure(run)}`)
  const out = lastLines(`${run.stderr}\n${run.stdout}`)
  // status null: the checker timed out, died on a signal, or was never placed: no exit, so no verdict.
  if (run.status === null) return fault(`exit=none ${out}`)
  const verdict = gateVerdict(run.status, CHECK_SCRIPT, CUTOVER_MANIFEST_EXITS)
  if (verdict.kind === 'inconclusive') return fault(`exit=${run.status} ${verdict.detail} ${out}`)
  if (verdict.value === 'fail') return fail(`exit=${run.status} ${out}`)
  return { ok: true, why: lastLines(run.stdout) }
}
