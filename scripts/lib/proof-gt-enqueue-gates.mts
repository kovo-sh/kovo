/**
 * Proof-GT enqueue gates (PROOF-GT-10X-RESET b + c), run by job-done on an auto-merge implement branch BEFORE the
 * R3-05 lane and the pre-enqueue check, so a Proof-GT stream never ships blind:
 *  - the No-Cutover-Deferral guard (`cutover-deferral-guard.mts`, cheap git on this host), then
 *  - the Prove-a-Flip gate (`prove-flip-gate.mts replay`) on the branch merged with current main, on a REMOTE pool
 *    node only (`pool-scheduler.mjs remote-gate`; forbid-local-heavy: a local / unplaced placement fails closed).
 * Either failure is a typed `PRE_ENQUEUE_FAIL reason=cutover-deferral|prove-flip-not-met` merge-failed row.
 *
 * Also owns the dispatch job fields: DAG `"proveFlip": [<case-id>...]` / `--prove-flip <csv>`, and
 * `"allowPlanDoc": true` / `--allow-plan-doc`, carried through the job plan into the job-done ctx.
 */
import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import {
  checkCutoverDeferral,
  formatCutoverDeferral,
  isCutoverStream,
  PROOF_GT_DRUM,
} from './cutover-deferral-guard.mts'
import { PRE_ENQUEUE_REMOTE_TIMEOUT_MS } from './gate-batch-dispatch.mts'
import { KERNEL_DIRS } from './gate-unit-cache-tree.mts'
import { shellQuote } from './heavy-script-offload.mts'
import {
  POST_JOB_KIND,
  postJobGateSpec,
  type PostJobDeps,
  withPostJobPlacement,
} from './post-job-placement.mts'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { formatPreEnqueueLine, type PreEnqueueResult } from './pre-enqueue-check.mts'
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

/** The grader entry, read from the BASE tree (never the stream's copy: see `proveFlipPinnedGateCmd`). */
const GATE_SCRIPT = 'scripts/lib/prove-flip-gate.mts'
/** Base-tree paths the pinned grader needs: the grader, replay and accounting code plus `src` and the module type. */
const GRADER_TREE_PATHS = Object.freeze(['scripts', 'src', 'package.json'])
const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/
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
 * Both gates for one job-done branch: null = passed or not applicable (a non-Proof-GT stream without
 * `proveFlip` costs nothing), else the typed failure the caller turns into a merge-failed row.
 */
export function runProofGtEnqueueGates(job: ProofGtGateJob, deps: ProofGtGateDeps): Failure | null {
  const fail = proofGtGateFailure(job, deps)
  if (fail) deps.say(`[kovo-dispatch] ${formatPreEnqueueLine(`job=${job.stream}`, fail)}`)
  return fail
}

function proofGtGateFailure(job: ProofGtGateJob, deps: ProofGtGateDeps): Failure | null {
  const now = deps.now ?? Date.now
  const started = now()
  const cases = job.proveFlip ?? []
  const cutover = isCutoverStream(job.stream, job.drum ?? null)
  if (!cutover && cases.length === 0) return null
  const rev = (ref: string) =>
    deps.git(deps.repoRoot, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  const main = rev(MAIN_REF)
  const tip = rev(`refs/heads/${job.branch}`)
  const elapsed = () => now() - started
  if (main.code !== 0 || tip.code !== 0) {
    const why = `cannot resolve ${MAIN_REF} or ${job.branch} in ${deps.repoRoot}`
    return failure(cases.length ? 'prove-flip-not-met' : 'cutover-deferral', why, elapsed())
  }
  if (cutover) {
    const diff = deps.git(
      deps.repoRoot,
      ['diff', '--name-status', '-z', '--no-renames', `${main.stdout}...${tip.stdout}`],
      GIT_TIMEOUT_MS,
    )
    if (diff.code !== 0)
      return failure('cutover-deferral', `git diff failed: ${diff.stderr ?? ''}`.trim(), elapsed())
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
      return failure('cutover-deferral', formatCutoverDeferral(job.stream, v.planDocs), elapsed())
    if (v.kind === 'allowed' && v.planDocs.length) {
      const why = input.allowPlanDoc ? '--allow-plan-doc' : 'ships production code'
      deps.say(
        `[kovo-dispatch] CUTOVER_DEFERRAL_ALLOWED job=${job.stream} added=${v.planDocs.join(',')} (${why})`,
      )
    }
  }
  if (cases.length === 0) return null
  const refs = { repoRoot: deps.repoRoot, branch: job.branch, main: main.stdout, tip: tip.stdout }
  const merged = preEnqueueMergedCommit(deps.git, refs, deps.env)
  if ('conflict' in merged) {
    const stats = {
      elapsedMs: elapsed(),
      selected: 0,
      deferredBuild: 0,
      selection: 'merge-conflict',
    }
    return { ok: false, ...merged.conflict, ...stats }
  }
  if ('inconclusive' in merged) {
    const why = `prove-flip: merge with main named no verdict (${merged.inconclusive.detail})`
    return failure('prove-flip-not-met', why, elapsed())
  }
  const verdict = remoteProveFlip(job, cases, { head: merged.sha, base: main.stdout }, deps)
  deps.say(
    `[kovo-dispatch] ${formatProveFlipLine(verdict)} job=${job.stream} merged=${merged.sha.slice(0, 12)}`,
  )
  if (verdict.kind === 'met') return null
  const detail =
    verdict.kind === 'no-report'
      ? `prove-flip: no replay verdict (${verdict.why})`
      : `prove-flip not met: ${verdict.reasons.join('; ')}`
  return failure('prove-flip-not-met', `${detail}\n${formatProveFlipLine(verdict)}`, elapsed())
}

/** `prove-flip-gate.mts replay` on the merged commit at a remote pool node; any non-remote placement fails closed. */
function remoteProveFlip(
  job: ProofGtGateJob,
  cases: readonly string[],
  range: { head: string; base: string },
  deps: ProofGtGateDeps,
): ProveFlipVerdict {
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
    if (p.where === 'unplaced')
      return { kind: 'no-report', why: `no pool node placed: ${p.reason}` }
    if (p.where === 'local')
      return {
        kind: 'no-report',
        why: `placed on the dispatcher host (forbid-local-heavy): ${p.why}`,
      }
    const gateCmd = proveFlipPinnedGateCmd({ base: range.base, head: range.head, cases })
    const timeoutMs = PRE_ENQUEUE_REMOTE_TIMEOUT_MS
    const spec = postJobGateSpec(p, { ...range, baseRef: 'main', gateCmd, timeoutMs }, post)
    const r = step(timeoutMs, () => spawn(spec.cmd, spec.args, { ...spec.opts }))
    const output = `${r.stdout ?? ''}\n${r.stderr ?? ''}`
    const v = proveFlipVerdictOf(output)
    // A verdict only counts when the gate exit agrees with it (exit 0 <=> met); else no verdict.
    if (v && (v.kind === 'met') === (r.status === 0)) return v
    const why = r.error?.message ?? `exit ${r.status ?? r.signal}: ${output.trim().slice(-400)}`
    return { kind: 'no-report', why: `remote gate on ${p.host} returned no verdict (${why})` }
  })
}

/**
 * The remote-gate command (bash, run in the node's checkout of `head`) that grades `head` with the BASE's grader: the
 * stream must never grade itself, or a stream that rewrites the grader (or the replay / pair accounting it loads) to
 * print "met" passes. `scripts` / `src` / `package.json` are materialized from `base` (`git archive`) into a fresh
 * temp dir outside the checkout, then only the kernel dirs (KERNEL_DIRS) are replaced by `head`'s copy, so the base
 * grader replays the stream's kernel. `node_modules` is the checkout's install (linked, never copied).
 * Any materialization fault exits INFRA_FAULT_EXIT with no `PROVE_FLIP_RESULT` line: no verdict, never a pass.
 */
export function proveFlipPinnedGateCmd(at: {
  readonly base: string
  readonly head: string
  readonly cases: readonly string[]
}): string {
  for (const sha of [at.base, at.head])
    if (!SHA_RE.test(sha))
      throw new TypeError(`prove-flip: not a full commit sha ${JSON.stringify(sha)}`)
  const kernel = KERNEL_DIRS.map(d => d.replace(/\/+$/, ''))
  const q = (xs: readonly string[]): string => xs.map(shellQuote).join(' ')
  return [
    'set -u',
    `fault() { echo "PROVE_FLIP_GRADER_PIN_FAULT $1" >&2; exit ${INFRA_FAULT_EXIT}; }`,
    `BASE=${at.base}; HEAD_SHA=${at.head}`,
    'G=$(mktemp -d "${KOVO_TMPDIR:-${TMPDIR:-/tmp}}/kovo-prove-flip-grader.XXXXXX") || fault mktemp',
    'trap \'rm -rf "$G"\' EXIT',
    "trap 'exit 143' TERM; trap 'exit 130' INT; trap 'exit 129' HUP",
    'git cat-file -e "$BASE^{commit}" || fault "base $BASE is not in this checkout"',
    'git cat-file -e "$HEAD_SHA^{commit}" || fault "head $HEAD_SHA is not in this checkout"',
    'mkdir "$G/tree" || fault mkdir',
    `git archive --format=tar -o "$G/base.tar" "$BASE" -- ${q(GRADER_TREE_PATHS)} || fault "git archive base $BASE"`,
    'tar -xf "$G/base.tar" -C "$G/tree" || fault "extract base"',
    `rm -rf ${kernel.map(d => `"$G/tree/"${shellQuote(d)}`).join(' ')} || fault "drop base kernel"`,
    `git archive --format=tar -o "$G/kernel.tar" "$HEAD_SHA" -- ${q(kernel)} || fault "git archive head kernel"`,
    'tar -xf "$G/kernel.tar" -C "$G/tree" || fault "extract head kernel"',
    'rm -f "$G/base.tar" "$G/kernel.tar"',
    `[ -f "$G/tree/${GATE_SCRIPT}" ] || fault "base $BASE has no ${GATE_SCRIPT}"`,
    'if [ -e node_modules ]; then ln -s "$PWD/node_modules" "$G/tree/node_modules" || fault "link node_modules"; fi',
    `node "$G/tree/${GATE_SCRIPT}" replay --cases ${shellQuote(at.cases.join(','))}`,
    'exit $?',
  ].join('\n')
}
