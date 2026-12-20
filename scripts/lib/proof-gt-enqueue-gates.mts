/**
 * Proof-GT enqueue gates (PROOF-GT-10X-RESET b + c), run by job-done on an auto-merge implement branch BEFORE the
 * R3-05 lane and the pre-enqueue check, so a Proof-GT stream never ships blind:
 *  - the No-Cutover-Deferral guard (`cutover-deferral-guard.mts`, cheap git on this host), then
 *  - the Prove-a-Flip gate (`prove-flip-gate.mts replay`) on the branch merged with current main, on a REMOTE pool
 *    node only (`pool-scheduler.mjs remote-gate`; forbid-local-heavy: a local / unplaced placement fails closed).
 * Either failure is a typed `PRE_ENQUEUE_FAIL reason=cutover-deferral|prove-flip-not-met` merge-failed row. A gate
 * that named no verdict (an unresolvable ref, an inconclusive merge with main, an unplaced / local placement, a remote
 * gate lost to ssh, exit 75 or a `no-report`) is a typed `fault`: never `prove-flip-not-met`, never a merge-failed row
 * (job-done settles it PROVE_FLIP_INFRA_FAULT: not landed, not auto-repaired, re-run on the next dispatch).
 *
 * Also owns the dispatch job fields: DAG `"proveFlip": [<case-id>...]` / `--prove-flip <csv>`, and
 * `"allowPlanDoc": true` / `--allow-plan-doc`, carried through the job plan into the job-done ctx.
 */
import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { basePinnedGraderCmd } from './base-pinned-grader.mts'
import {
  checkCutoverDeferral,
  formatCutoverDeferral,
  isCutoverStream,
  PROOF_GT_DRUM,
} from './cutover-deferral-guard.mts'
import { PRE_ENQUEUE_REMOTE_TIMEOUT_MS } from './gate-batch-dispatch.mts'
import { KERNEL_DIRS } from './gate-unit-cache-tree.mts'
import {
  POST_JOB_KIND,
  postJobGateSpec,
  type PostJobDeps,
  withPostJobPlacement,
} from './post-job-placement.mts'
import { formatPreEnqueueLine, type PreEnqueueResult } from './pre-enqueue-check.mts'
import { foldInfraVerdict, verdictExitsReading } from './merge-infra-verdict.mts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { preEnqueueMergedCommit } from './pre-enqueue-merged-commit.mts'
import {
  formatProveFlipLine,
  parseProveFlipCases,
  ProveFlipUsageError,
  proveFlipVerdictOf,
  type ProveFlipVerdict,
} from './prove-flip-gate.mts'

type Env = Record<string, string | undefined>
type GitOut = { code: number; stdout: string; stderr?: string }
type Git = (cwd: string, args: string[], timeout?: number) => GitOut
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>
type Failure = Extract<PreEnqueueResult, { ok: false }>
type UsageErrorCtor = new (message: string) => Error

/** The job-done row detail of a Proof-GT gate that named no verdict (never MERGE_FAILED, never auto-repaired). */
export const PROVE_FLIP_INFRA_FAULT = 'prove-flip-infra-fault'
/** One job-done branch's Proof-GT gates: `pass` (or not applicable), the typed `fail` verdict, or a `fault`. */
export type ProofGtGateOutcome =
  | { readonly kind: 'pass' }
  | { readonly kind: 'fail'; readonly failure: Failure }
  | { readonly kind: 'fault'; readonly detail: string }
/** A remote prove-flip run: its verdict, or why it named none. */
type RemoteProveFlip =
  | { readonly kind: 'verdict'; readonly verdict: Exclude<ProveFlipVerdict, { kind: 'no-report' }> }
  | { readonly kind: 'fault'; readonly why: string }
/** prove-flip-gate.mts's exit contract (runProveFlipCli): 0 met, 1 not met / no report; 2 (usage) names none. */
const PROVE_FLIP_EXITS = [0, 1] as const

/** The grader entry, read from the BASE tree (never the stream's copy: see `proveFlipPinnedGateCmd`). */
const GATE_SCRIPT = 'scripts/lib/prove-flip-gate.mts'
const MAIN_REF = 'refs/heads/main'
const GIT_TIMEOUT_MS = 60_000

/** DAG job keys this module owns (kovo-dispatch JOB_KEYS). */
export const PROOF_GT_JOB_KEYS = Object.freeze(['proveFlip', 'allowPlanDoc'] as const)

export interface ProofGtJobFields {
  readonly proveFlip?: readonly string[]
  readonly allowPlanDoc?: boolean
}

/** Validate + normalize the job's `proveFlip` / `allowPlanDoc` (kovo-dispatch normalizeJob). */
export function normalizeProofGtJobFields(
  raw: Record<string, unknown>,
  where: string,
  UsageError: UsageErrorCtor,
): ProofGtJobFields {
  if (raw.allowPlanDoc !== undefined && typeof raw.allowPlanDoc !== 'boolean')
    throw new UsageError(`${where}: allowPlanDoc must be a boolean`)
  let proveFlip: string[] | undefined
  try {
    proveFlip = raw.proveFlip === undefined ? undefined : parseProveFlipCases(raw.proveFlip, where)
  } catch (err) {
    if (err instanceof ProveFlipUsageError) throw new UsageError(err.message)
    throw err
  }
  return {
    ...(proveFlip ? { proveFlip } : {}),
    ...(raw.allowPlanDoc !== undefined ? { allowPlanDoc: raw.allowPlanDoc } : {}),
  }
}

interface ProofGtJobLike {
  readonly drum?: unknown
  readonly proveFlip?: unknown
  readonly allowPlanDoc?: unknown
}

/** The job-done ctx fields the gates read (drum, proveFlip, allowPlanDoc), present only when set. */
export function proofGtJobCtx(j: ProofGtJobLike): Record<string, unknown> {
  return {
    ...(typeof j.drum === 'string' ? { drum: j.drum } : {}),
    ...(Array.isArray(j.proveFlip) && j.proveFlip.length ? { proveFlip: j.proveFlip } : {}),
    ...(j.allowPlanDoc === true ? { allowPlanDoc: true } : {}),
  }
}

/** A job whose worker / gate replays Proof-GT cassettes (pool-cassette-sync runs before its batch). */
export function needsProofGtCassettes(job: unknown): boolean {
  const j = (job ?? {}) as ProofGtJobLike
  return j.drum === PROOF_GT_DRUM || (Array.isArray(j.proveFlip) && j.proveFlip.length > 0)
}

export interface ProofGtGateJob {
  readonly stream: string
  readonly branch: string
  readonly localWorktree?: string | null
  readonly postJobPool?: string
  readonly drum?: string
  readonly proveFlip?: readonly string[]
  readonly allowPlanDoc?: boolean
}
export interface ProofGtGateDeps {
  readonly repoRoot: string
  readonly git: Git
  readonly say: (line: string) => void
  readonly env: Env
  readonly spawnSync?: SpawnText
  readonly now?: () => number
}

const failure = (
  reason: 'cutover-deferral' | 'prove-flip-not-met',
  detail: string,
  elapsedMs: number,
): Failure => ({
  ok: false,
  reason,
  detail,
  failedFiles: [],
  firstError: detail.split('\n', 1)[0] ?? detail,
  elapsedMs,
  selected: 0,
  deferredBuild: 0,
  selection: reason,
})

/**
 * Both gates for one job-done branch: `pass` = passed or not applicable (a non-Proof-GT stream without `proveFlip`
 * costs nothing), `fail` = the typed failure the caller turns into a merge-failed row, `fault` = no verdict.
 */
export function runProofGtEnqueueGates(
  job: ProofGtGateJob,
  deps: ProofGtGateDeps,
): ProofGtGateOutcome {
  const out = proofGtGateOutcome(job, deps)
  if (out.kind === 'fail')
    deps.say(`[kovo-dispatch] ${formatPreEnqueueLine(`job=${job.stream}`, out.failure)}`)
  if (out.kind === 'fault')
    deps.say(
      `[kovo-dispatch] PROVE_FLIP_INFRA_FAULT job=${job.stream} detail=${JSON.stringify(out.detail)}`,
    )
  return out
}

const PASS: ProofGtGateOutcome = { kind: 'pass' }
const fault = (detail: string): ProofGtGateOutcome => ({ kind: 'fault', detail })
const failed = (f: Failure): ProofGtGateOutcome => ({ kind: 'fail', failure: f })

function proofGtGateOutcome(job: ProofGtGateJob, deps: ProofGtGateDeps): ProofGtGateOutcome {
  const now = deps.now ?? Date.now
  const started = now()
  const cases = job.proveFlip ?? []
  const cutover = isCutoverStream(job.stream, job.drum ?? null)
  if (!cutover && cases.length === 0) return PASS
  const rev = (ref: string) =>
    deps.git(deps.repoRoot, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  const main = rev(MAIN_REF)
  const tip = rev(`refs/heads/${job.branch}`)
  const elapsed = () => now() - started
  if (main.code !== 0 || tip.code !== 0)
    return fault(`cannot resolve ${MAIN_REF} or ${job.branch} in ${deps.repoRoot}`)
  if (cutover) {
    const diff = deps.git(
      deps.repoRoot,
      ['diff', '--name-status', '-z', '--no-renames', `${main.stdout}...${tip.stdout}`],
      GIT_TIMEOUT_MS,
    )
    if (diff.code !== 0) return fault(`git diff exit ${diff.code}: ${diff.stderr ?? ''}`.trim())
    // NUL-separated `<status>\0<path>\0` pairs (--no-renames: one path each): git never quotes a -z path, so an
    // unusual file name cannot slip past the plans/ match.
    const fields = diff.stdout.split('\0')
    const addedFiles: string[] = []
    const changedFiles: string[] = []
    for (let i = 0; i + 1 < fields.length; i += 2) {
      const [status, path] = [fields[i] ?? '', fields[i + 1] ?? '']
      if (!path) continue
      changedFiles.push(path)
      if (status === 'A') addedFiles.push(path)
    }
    const input = {
      stream: job.stream,
      drum: job.drum ?? null,
      addedFiles,
      changedFiles,
      allowPlanDoc: job.allowPlanDoc === true,
    }
    const v = checkCutoverDeferral(input)
    if (v.kind === 'forbidden')
      return failed(
        failure('cutover-deferral', formatCutoverDeferral(job.stream, v.planDocs), elapsed()),
      )
    if (v.kind === 'allowed' && v.planDocs.length) {
      const why = input.allowPlanDoc ? '--allow-plan-doc' : 'ships production code'
      deps.say(
        `[kovo-dispatch] CUTOVER_DEFERRAL_ALLOWED job=${job.stream} added=${v.planDocs.join(',')} (${why})`,
      )
    }
  }
  if (cases.length === 0) return PASS
  const refs = { repoRoot: deps.repoRoot, branch: job.branch, main: main.stdout, tip: tip.stdout }
  const merged = preEnqueueMergedCommit(deps.git, refs, deps.env)
  if ('conflict' in merged) {
    const stats = {
      elapsedMs: elapsed(),
      selected: 0,
      deferredBuild: 0,
      selection: 'merge-conflict',
    }
    return failed({ ok: false, ...merged.conflict, ...stats })
  }
  if ('inconclusive' in merged)
    return fault(`prove-flip: merge with main named no verdict (${merged.inconclusive.detail})`)
  const run = remoteProveFlip(job, cases, { head: merged.sha, base: main.stdout }, deps)
  if (run.kind === 'fault') return fault(`prove-flip: no replay verdict (${run.why})`)
  const { verdict } = run
  deps.say(
    `[kovo-dispatch] ${formatProveFlipLine(verdict)} job=${job.stream} merged=${merged.sha.slice(0, 12)}`,
  )
  if (verdict.kind === 'met') return PASS
  const detail = `prove-flip not met: ${verdict.reasons.join('; ')}`
  return failed(
    failure('prove-flip-not-met', `${detail}\n${formatProveFlipLine(verdict)}`, elapsed()),
  )
}

/** `prove-flip-gate.mts replay` on the merged commit at a remote pool node; any non-remote placement fails closed. */
function remoteProveFlip(
  job: ProofGtGateJob,
  cases: readonly string[],
  range: { head: string; base: string },
  deps: ProofGtGateDeps,
): RemoteProveFlip {
  const spawn = deps.spawnSync ?? (nodeSpawnSync as SpawnText)
  const post: PostJobDeps = {
    repoRoot: deps.repoRoot,
    env: deps.env,
    say: deps.say,
    ...(deps.spawnSync
      ? { spawnSync: (cmd, args, opts) => spawn(cmd, [...args], { ...opts }) }
      : {}),
  }
  const ref = {
    stream: job.stream,
    branch: job.branch,
    localWorktree: job.localWorktree ?? deps.repoRoot,
    ...(job.postJobPool ? { postJobPool: job.postJobPool } : {}),
  }
  return withPostJobPlacement(ref, POST_JOB_KIND.preEnqueue, post, (p, step) => {
    if (p.where === 'unplaced') return { kind: 'fault', why: `no pool node placed: ${p.reason}` }
    if (p.where === 'local')
      return { kind: 'fault', why: `placed on the dispatcher host (forbid-local-heavy): ${p.why}` }
    const gateCmd = proveFlipPinnedGateCmd({ base: range.base, cases })
    const timeoutMs = PRE_ENQUEUE_REMOTE_TIMEOUT_MS
    const spec = postJobGateSpec(p, { ...range, baseRef: 'main', gateCmd, timeoutMs }, post)
    const r = step(timeoutMs, () => spawn(spec.cmd, spec.args, { ...spec.opts }))
    const output = `${r.stdout ?? ''}\n${r.stderr ?? ''}`
    const label = `remote prove-flip gate on ${p.host}`
    // A verdict only counts when the gate exit agrees with it (exit 0 <=> met); a `no-report`, an exit off the
    // contract (75: unreachable node / ungraded base, ssh loss, a kill) or a disagreeing exit names none.
    const read = verdictExitsReading(PROVE_FLIP_EXITS, code => {
      const v = proveFlipVerdictOf(output)
      return v && v.kind !== 'no-report' && (v.kind === 'met') === (code === 0) ? v : null
    })
    return foldInfraVerdict<Exclude<ProveFlipVerdict, { kind: 'no-report' }>, RemoteProveFlip>(
      syncGateVerdict(r, label, read),
      {
        conclusive: verdict => ({ kind: 'verdict', verdict }),
        inconclusive: (_fault, detail) => ({
          kind: 'fault',
          why: `${detail}: ${output.trim().slice(-400)}`,
        }),
      },
    )
  })
}

/**
 * The remote-gate command (bash, run in the node's checkout of the merged head) that grades it with the BASE's grader
 * (base-pinned-grader.mts): the stream must never grade itself, or a stream that rewrites the grader (or the replay /
 * pair accounting it loads) to print "met" passes. Only the stream's kernel dirs (KERNEL_DIRS: the system under
 * test) are copied over the base tree; every other `src` module the replay loads (snapshot reader, codec,
 * `evaluateSnapshot`) is grader plumbing and stays the base's, so a stream cannot rewrite it to confirm its cases.
 * A materialization fault exits INFRA_FAULT_EXIT with no `PROVE_FLIP_RESULT` line: no verdict.
 */
export function proveFlipPinnedGateCmd(at: {
  readonly base: string
  readonly cases: readonly string[]
}): string {
  const args = ['replay', '--cases', at.cases.join(',')]
  return basePinnedGraderCmd({ base: at.base, entry: GATE_SCRIPT, args, subject: KERNEL_DIRS })
}
