/**
 * Default R3-05 kernel lane for `main` merges (`DECISION: R305-POST-MERGE-POLICY: a`, human-approved permanent
 * default): async post-merge Opus review instead of a synchronous 20–25 minute reviewer turn before enqueue.
 *
 * A kovo-dispatch kernel job (`--kernel-review` / `"kernelReview": true`) runs this lane from the job-done pre-merge
 * seam unless the job opts back into the synchronous review (`--sync-kernel-review` / `"syncKernelReview": true`,
 * ctx `kernelReviewMode: 'sync'`, which keeps `runKernelReviewChain`). In the branch worktree, at the branch tip:
 *   1. the trusted range gate `node scripts/check-kernel-review.ts --base main --json` decides whether the branch
 *      needs anything at all: a pass (no kernel-lane file, format-/type-only-equivalent, AST-verified
 *      `Kernel-cosmetic:` / `Kernel-move:`, a valid `Reviewed-by:`, or an existing `Post-review: pending <id>`)
 *      returns ok on the unchanged head, nothing stamped;
 *   2. otherwise the deterministic fuzz pre-check (`kernel-clean-twin-precheck.mts`: the clean-twin fuzzer, then the
 *      TP-invariance fuzzer; the same one the synchronous chain runs before any reviewer) must pass: a confirming
 *      mutant or a dropped baseline TP cell fails the job closed;
 *   3. the host adds ONE empty trailer-only commit `Post-review: pending <id>` (`postReviewIdFor`) and re-runs the
 *      range gate, which must now pass (an attempted-but-invalid `Reviewed-by:` or any other violation still fails
 *      closed: the checker admits a pending ID only when nothing else is wrong).
 * The result names the stamped head (`head`), so job-done binds its attestation and the pre-enqueue check to it.
 *
 * Nothing deterministic moves out of the pre-merge path: the pre-enqueue check (kernel guard suites incl.
 * `tests/kernel-parity-pin.test.ts`, the gate's static registry: kernel purity, evidence / lossless-binding
 * firewalls, layer boundaries, commit-trailer guards incl. `check-contract-change.ts`) and the full sharded merge gate
 * still block admission. The landed `Post-review: pending` ID is closed asynchronously by
 * `kernel-post-merge-review.mts` (dispatched by `post-land-orchestrator.mts`). Open reviews never hold a landing
 * (`DECISION: REVIEW-LIMIT-2`): however many pending IDs are open, the lane stamps and enqueues. Until an ID closes,
 * `check-kernel-review.ts --fail-on-pending` (and an open P0 / pending row in `post-merge-reviews.jsonl`,
 * `check-post-merge-review.mts --fail-on-open`) block release cuts only (`release-kovo`).
 * Every checker child (the range gate, the clean-twin fuzzer) is one worktree kernel check
 * (kernel-check-offload.mts `runKernelCheck`): on a host whose registry parks `local` it runs on a pool node, never
 * here, and an unplaced run is an infra fault that fails the lane closed.
 *
 * Typed outcome (`PostMergeLaneFailure`): only a `verdict` failure (the checker's JSON verdict agrees with its exit
 * code and says no, a JSON verdict that disagrees with its exit code (untrusted, never retried), or a clean-twin
 * counterexample) is `kernel-review-failed`. A step that reached no verdict at all (killed / null status, timeout,
 * spawn error, no JSON, unplaced, a worktree not on the job branch, a git step that failed) is an `infra_fault`: the
 * step re-runs ONCE (a fresh pool placement, or after re-checking out the job branch) when the shared fault-kind table
 * (merge-infra-verdict `faultClass`) calls its fault a retriable `head` fault. One still without a verdict ends the lane
 * as the retryable `kernel-review-infra-fault` (`faultOutcome`: never a violation unless the table says so) and logs the
 * `KERNEL_LANE_INFRA_FAULT_TOKEN` line the P0 retry schedule reads (post-merge-p0-retry-schedule.mts: an infra stall
 * never spends a P0 attempt). R3-05 stays fail-closed: an infra fault never passes, nothing is stamped.
 */
import { type SpawnSyncOptions, spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { runKernelCheck, settleKernelCheckUnplaced } from './kernel-check-offload.mts'
import { cleanTwinFuzzPrecheck } from './kernel-clean-twin-precheck.mts'
import { KERNEL_LANE_INFRA_FAULT_TOKEN } from './post-merge-p0-retry-schedule.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { wallClock } from './post-job-placement.mts'
import { spawnPoolScheduler } from './post-job-remote-offload.mts'
import { REVIEW_ID_RE } from './kernel-post-review.ts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { CHECK_KERNEL_REVIEW_EXITS } from '../check-kernel-review.ts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import {
  conclusive,
  faultClass,
  faultOutcome,
  foldInfraVerdict,
  type InfraFault,
  type InfraVerdict,
  inconclusive,
  verdictExits,
} from './merge-infra-verdict.mts'

/** `sync`: the pre-merge Opus reviewer turn (`runKernelReviewChain`); `post-merge`: this module (the default). */
export type KernelReviewMode = 'sync' | 'post-merge'
const KERNEL_REVIEW_MODES: readonly KernelReviewMode[] = ['sync', 'post-merge']
const REVIEW_BASE = 'main'
const CHECKER_REL = 'scripts/check-kernel-review.ts'
/** Same detail the synchronous chain reports, so auto-repair / settle classify both lanes alike. */
const LANE_FAILED = 'kernel-review-failed'
/** A lane that reached no verdict after its one retry: retryable, never a review verdict, never a pass. */
export const KERNEL_REVIEW_INFRA_FAULT = 'kernel-review-infra-fault'
const SHORT = 12

/** The job-done ctx mode: absent = the post-merge default; anything but the two modes is an illegal ctx. */
export function kernelReviewModeOf(job: { readonly kernelReviewMode?: unknown }): KernelReviewMode {
  const mode = job.kernelReviewMode ?? 'post-merge'
  if (mode === 'sync' || mode === 'post-merge') return mode
  throw new Error(`job-done ctx: kernelReviewMode must be one of ${KERNEL_REVIEW_MODES.join('|')}`)
}

/** The ctx field for a plan job: `sync` only on the explicit `--sync-kernel-review` opt-in. */
export const kernelReviewModeFor = (syncKernelReview: boolean): KernelReviewMode =>
  syncKernelReview ? 'sync' : 'post-merge'

/**
 * Concrete review ID `r305-<stream slug>-<head12>` (`REVIEW_ID_RE`: lowercase, <= 64 chars): one per reviewed head,
 * so a re-dispatched stream never reuses an ID a closed review already consumed.
 */
function postReviewIdFor(stream: string, head: string): string {
  const slug = stream
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, '')
  const tail = `-${head.slice(0, SHORT).toLowerCase()}`
  const id =
    `r305-${slug.slice(0, 64 - 'r305-'.length - tail.length)}`.replace(/[^a-z0-9]+$/, '') + tail
  if (!REVIEW_ID_RE.test(id)) throw new Error(`postReviewIdFor: ${id} is not a concrete review id`)
  return id
}

/** The stamp commit: one trailer paragraph (a blank line inside it would hide trailers from `%(trailers)`). */
function buildPostReviewStampMessage(id: string, kernelFiles: readonly string[]): string {
  return [
    `chore(r305): async post-merge kernel review ${id}`,
    '',
    `Kernel-lane files (${kernelFiles.length}) pass every deterministic pre-merge gate; the independent`,
    'R3-05 Opus review runs after landing (post-land-orchestrator) and closes this ID.',
    '',
    `Post-review: pending ${id}`,
    '',
  ].join('\n')
}

export interface PostMergeLaneJob {
  readonly stream: string
  readonly branch: string
  readonly localWorktree: string
  readonly baseSha?: string | null
}
type SpawnResult = {
  status: number | null
  signal?: NodeJS.Signals | null
  stdout?: string | Buffer | null
  stderr?: string | Buffer | null
  error?: Error
}
export interface PostMergeLaneDeps {
  readonly repoRoot: string
  readonly env?: NodeJS.ProcessEnv
  readonly say?: (line: string) => void
  readonly spawnSync?: typeof nodeSpawnSync
  readonly exists?: (path: string) => boolean
}
export type PostMergeLaneResult =
  | {
      readonly ok: true
      readonly head: string
      readonly kernelFiles: readonly string[]
      /** The ID stamped by THIS run (null: the range gate already passed, nothing stamped). */
      readonly postReviewId: string | null
      readonly skipped?: true
    }
  | PostMergeLaneFailure
/** `verdict`: a fail-closed review verdict; `infra_fault`: no verdict after one retry (module doc). */
export type PostMergeLaneFailure =
  | {
      readonly ok: false
      readonly kind: 'verdict'
      readonly detail: typeof LANE_FAILED
      readonly reason: string
    }
  | {
      readonly ok: false
      readonly kind: 'infra_fault'
      readonly detail: typeof KERNEL_REVIEW_INFRA_FAULT
      readonly reason: string
    }

/** The lane's retryable no-verdict failure (also a throwing lane's, kovo-dispatch-recovered-attest.mts). */
export const laneInfraFault = (reason: string): PostMergeLaneFailure => ({
  ok: false,
  kind: 'infra_fault',
  detail: KERNEL_REVIEW_INFRA_FAULT,
  reason,
})

/** One lane step (the shared InfraVerdict ADT): `conclusive` = a verdict, `inconclusive` = no verdict (its fault kind). */
type Step<T> = InfraVerdict<T>

/** A range-gate verdict: `untrusted` = a JSON verdict that disagrees with the exit code (fails closed, no retry). */
type GateVerdict =
  | { readonly kind: 'gate'; readonly gate: RangeGate }
  | { readonly kind: 'untrusted'; readonly reason: string }

interface RangeGate {
  readonly ok: boolean
  readonly required: boolean
  readonly kernelFiles: readonly string[]
  readonly why: string
}

const text = (v: string | Buffer | null | undefined) => (v == null ? '' : String(v))
/** A setup step's success exit: any other end (a non-zero exit, spawn error, signal, timeout) is its fault detail. */
const STEP_OK_EXITS = verdictExits({ 0: 0 })
/**
 * scripts/check-kernel-review.ts's declared exits (CHECK_KERNEL_REVIEW_EXITS) read as the exit code: 0 ok, 1
 * violation / pending. 2 (usage) and 3 (a git read failed) name no verdict, so the R3-05 range gate is inconclusive
 * (fails closed, never a pass).
 */
const CHECKER_EXITS = CHECK_KERNEL_REVIEW_EXITS.reading(code => code)
/** 0 for a step that succeeded, else the detail of how it ended (a non-zero exit or an infra fault). */
const exitOf = (r: SpawnResult, label: string): number | string =>
  foldInfraVerdict<number, number | string>(syncGateVerdict(r, label, STEP_OK_EXITS), {
    conclusive: code => code,
    inconclusive: (_fault, detail) => detail,
  })
const tail = (r: SpawnResult) =>
  `${text(r.stdout)}\n${text(r.stderr)}`.trim().split('\n').slice(-6).join(' | ')

/**
 * The R3-05 lane a job-done ctx runs: `sync` (the caller's `runKernelReviewChain`, injected so this typed module never
 * imports the untyped chain) or the default post-merge lane below.
 */
export function kernelLaneChain<S>(
  job: { readonly kernelReviewMode?: unknown },
  sync: S,
): S | typeof runPostMergeKernelLane {
  const mode = kernelReviewModeOf(job)
  switch (mode) {
    case 'sync':
      return sync
    case 'post-merge':
      return runPostMergeKernelLane
    default:
      return assertNever(mode)
  }
}
function assertNever(x: never): never {
  throw new Error(`unknown kernelReviewMode ${String(x)}`)
}

/**
 * `run()`, re-run ONCE when it reached no verdict and the fault-kind table calls that fault retriable on this head
 * (`faultClass` = `head`); `step` names it in the retry line. The second outcome is final.
 */
function retryOnce<T>(
  step: string,
  run: () => Step<T>,
  ctx: {
    readonly stream: string
    readonly say: (line: string) => void
    readonly before?: () => void
  },
): Step<T> {
  const first = run()
  if (first.kind === 'conclusive' || faultClass(first.fault) !== 'head') return first
  ctx.say(
    `[kovo-dispatch] KERNEL_POST_REVIEW_INFRA_RETRY job=${ctx.stream} step=${step} fault=${first.fault} ` +
      `reason=${JSON.stringify(first.detail)} (no verdict; re-running once)`,
  )
  ctx.before?.()
  const again = run()
  if (again.kind === 'conclusive') return again
  return inconclusive(again.fault, `${again.detail} (retried once; first: ${first.detail})`)
}

/** The post-merge kernel lane for one finished job (see the module doc). */
export function runPostMergeKernelLane(
  job: PostMergeLaneJob,
  deps: PostMergeLaneDeps,
): PostMergeLaneResult {
  const say = deps.say ?? (() => {})
  const spawn = deps.spawnSync ?? nodeSpawnSync
  const env = ensureKovoTmpEnv(deps.env ?? process.env) as NodeJS.ProcessEnv
  const fail = (reason: string): PostMergeLaneFailure => {
    say(`[kovo-dispatch] KERNEL_POST_REVIEW_FAILED job=${job.stream} ${reason}`)
    return { ok: false, kind: 'verdict', detail: LANE_FAILED, reason }
  }
  /** No verdict after the one retry: retryable, fail-closed (never a pass, never `kernel-review-failed`). */
  const infra = (v: {
    readonly fault: InfraFault
    readonly detail: string
  }): PostMergeLaneFailure => {
    const outcome = faultOutcome(v.fault, v.detail)
    if (outcome.kind === 'violation') return fail(outcome.note)
    say(
      `[kovo-dispatch] ${KERNEL_LANE_INFRA_FAULT_TOKEN} job=${job.stream} detail=${KERNEL_REVIEW_INFRA_FAULT} ` +
        `fault=${outcome.fault} retryable=1 ${outcome.detail}`,
    )
    return laneInfraFault(outcome.detail)
  }
  const run = (
    cmd: string,
    args: readonly string[],
    cwd: string,
    bounds: SpawnSyncOptions = {},
  ): SpawnResult =>
    spawn(cmd, [...args], { cwd, env, encoding: 'utf8', maxBuffer: 64 << 20, ...bounds })
  const wt = job.localWorktree
  const retry = <T,>(step: string, fn: () => Step<T>, before?: () => void) =>
    retryOnce(step, fn, { stream: job.stream, say, before })
  /** One worktree checker child (repo-relative node `args`), local or pool-placed (see the module doc). */
  const check = (args: readonly string[]): SpawnResult => {
    const local: { error: Error | undefined; signal: NodeJS.Signals | null } = {
      error: undefined,
      signal: null,
    }
    const out = runKernelCheck({
      label: 'kernel-check',
      cwd: wt,
      local: [process.execPath, ...args],
      remote: args,
      checker: 'worktree',
      pinLocal: null,
      timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
      clock: wallClock,
      env,
      runLocal: (argv, cwd, bounds) => {
        const r = run(argv[0]!, argv.slice(1), cwd, bounds)
        local.error = r.error
        local.signal = r.signal ?? null
        return { status: r.status, stdout: text(r.stdout), stderr: text(r.stderr) }
      },
      scheduler: spawnPoolScheduler,
      say,
    })
    if (out.where === 'unplaced')
      return { status: null, error: new Error(`not placed (${out.cause}): ${out.reason}`) }
    // The local child's own signal (a remote run reports none): `killed by SIGKILL`, never `killed by unknown`.
    const signal = out.where === 'local' ? local.signal : null
    return { ...out.result, signal, ...(local.error ? { error: local.error } : {}) }
  }
  if (!(deps.exists ?? existsSync)(wt)) {
    const args = ['scripts/wt-new.sh', '--reuse', job.branch, wt, job.baseSha ?? REVIEW_BASE]
    const attached = retry('worktree-reattach', () => {
      const code = exitOf(run('bash', args, deps.repoRoot), 'wt-new.sh --reuse')
      return code === 0
        ? conclusive(code)
        : inconclusive('setup', `worktree re-attach failed: ${wt} (${code})`)
    })
    if (attached.kind === 'inconclusive') return infra(attached)
  }
  /** The worktree's HEAD is the job branch tip, else why not (no verdict: re-checked out once). */
  const onBranch = (): Step<string> => {
    const tip = run(
      'git',
      ['-C', deps.repoRoot, 'rev-parse', '--verify', `refs/heads/${job.branch}^{commit}`],
      wt,
    )
    const head = run('git', ['rev-parse', 'HEAD'], wt)
    const [tipSha, headSha] = [text(tip.stdout).trim(), text(head.stdout).trim()]
    const read = [exitOf(tip, 'git rev-parse <branch>'), exitOf(head, 'git rev-parse HEAD')]
    if (read.some(c => c !== 0) || !tipSha || tipSha !== headSha)
      return inconclusive(
        'setup',
        `worktree ${wt} is not checked out at ${job.branch} (${tipSha.slice(0, SHORT)})`,
      )
    return conclusive(headSha)
  }
  const recheckout = () => {
    const r = run('git', ['checkout', '--quiet', job.branch, '--'], wt)
    say(
      `[kovo-dispatch] KERNEL_POST_REVIEW_RECHECKOUT job=${job.stream} branch=${job.branch} ` +
        `exit=${exitOf(r, 'git checkout <branch>')}`,
    )
  }
  const placed = retry('worktree-branch', onBranch, recheckout)
  if (placed.kind === 'inconclusive') return infra(placed)
  const headSha = placed.value
  const gateOnce = (): Step<GateVerdict> => {
    const r = check([CHECKER_REL, '--base', REVIEW_BASE, '--json'])
    const exited = syncGateVerdict(r, CHECKER_REL, CHECKER_EXITS)
    if (exited.kind === 'inconclusive') return exited
    const checked = exited.value
    let doc: {
      ok?: unknown
      required?: unknown
      kernelFilesTouched?: unknown
      violations?: unknown
    }
    try {
      doc = JSON.parse(text(r.stdout))
    } catch {
      return inconclusive(
        'no_verdict',
        `${CHECKER_REL} exit=${checked} without a JSON verdict: ${tail(r)}`,
      )
    }
    if (typeof doc?.ok !== 'boolean')
      return inconclusive(
        'no_verdict',
        `${CHECKER_REL} exit=${checked} without a JSON ok verdict: ${tail(r)}`,
      )
    const files = Array.isArray(doc.kernelFilesTouched) ? doc.kernelFilesTouched.map(String) : []
    const violations = Array.isArray(doc.violations) ? doc.violations.map(String) : []
    if (doc.ok !== (checked === 0))
      return conclusive({
        kind: 'untrusted',
        reason: `${CHECKER_REL} exit=${checked} disagrees with its JSON ok=${String(doc.ok)}`,
      })
    const gate = {
      ok: doc.ok,
      required: doc.required === true,
      kernelFiles: files,
      why: violations.join(' | '),
    }
    return conclusive({ kind: 'gate', gate })
  }
  /** The range gate's verdict, or the lane's failure (an untrusted verdict / a fault that survived its retry). */
  const gate = (step: string): RangeGate | PostMergeLaneFailure => {
    const out = retry(step, gateOnce)
    if (out.kind === 'inconclusive') return infra(out)
    return out.value.kind === 'untrusted' ? fail(out.value.reason) : out.value.gate
  }
  const first = gate('range-gate')
  if ('detail' in first) return first
  if (first.ok) {
    const why = first.required
      ? 'range gate already passes'
      : 'no confirmation-kernel review required'
    say(
      `[kovo-dispatch] KERNEL_POST_REVIEW_SKIP job=${job.stream} files=${first.kernelFiles.length} (${why})`,
    )
    return {
      ok: true,
      head: headSha,
      kernelFiles: first.kernelFiles,
      postReviewId: null,
      skipped: true,
    }
  }
  // A spent pool capacity wait is the infra fault `kernel-check-unplaced`, never `kernel-review-failed`; a fuzzer run
  // with no counterexample (`rejection: null`: killed, crashed, unplaced by routing) reached no verdict either.
  const fuzz = retry('clean-twin-fuzz', (): Step<string | null> => {
    const out = settleKernelCheckUnplaced(
      () =>
        cleanTwinFuzzPrecheck(
          { stream: job.stream, branch: job.branch, localWorktree: wt },
          {
            say,
            spawnSync: spawn,
            env,
            head: () => headSha,
            scheduler: spawnPoolScheduler,
            clock: wallClock,
            timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
          },
        ),
      job.stream,
      say,
    )
    if (out === null) return conclusive(null)
    // A spent capacity wait (`kernel-check-unplaced`) never ran the fuzzer at all.
    if ('ok' in out) return inconclusive('setup', `${out.detail}: ${out.reason}`)
    return out.rejection === null ? inconclusive('no_verdict', out.detail) : conclusive(out.detail)
  })
  if (fuzz.kind === 'inconclusive') return infra(fuzz)
  if (fuzz.value !== null) return fail(`deterministic pre-merge gate: ${fuzz.value}`)
  // The stamp commits the index: a checkout an ENQUEUE_AUTOFIX ref move left stale would revert the tip's bytes.
  const clean = exitOf(run('git', ['diff', '--quiet', 'HEAD'], wt), 'git diff --quiet HEAD')
  if (clean !== 0)
    return infra({
      fault: 'setup',
      detail: `worktree ${wt} differs from ${job.branch} (${clean}): refusing to stamp`,
    })
  const id = postReviewIdFor(job.stream, headSha)
  const commit = run(
    'git',
    ['commit', '-q', '--allow-empty', '-m', buildPostReviewStampMessage(id, first.kernelFiles)],
    wt,
  )
  const committed = exitOf(commit, 'git commit')
  if (committed !== 0)
    return infra({
      fault: 'setup',
      detail: `git commit (Post-review stamp) exit=${committed}: ${tail(commit)}`,
    })
  const stamped = text(run('git', ['rev-parse', 'HEAD'], wt).stdout).trim()
  const after = gate('range-gate-after-stamp')
  if ('detail' in after) return after
  if (!after.ok) return fail(`${CHECKER_REL} still fails after the Post-review stamp: ${after.why}`)
  say(
    `[kovo-dispatch] KERNEL_POST_REVIEW_PENDING job=${job.stream} id=${id} head=${stamped.slice(0, SHORT)} ` +
      `files=${after.kernelFiles.length} (async R3-05 Opus review dispatches on land; release cuts blocked until closed)`,
  )
  return { ok: true, head: stamped, kernelFiles: after.kernelFiles, postReviewId: id }
}
