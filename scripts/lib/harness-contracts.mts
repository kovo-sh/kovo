/**
 * harness-contracts — typed, fail-closed wire contracts shared by the `scripts/**` harnesses.
 *
 *   - `JobDoneResultV1`: the per-job result file the kovo-dispatch `job-done` hook writes
 *     (`scripts/lib/kovo-dispatch-results.mjs`) and the dispatcher summary reads (`scripts/kovo-dispatch.mjs`).
 *     A missing, torn, or off-contract file parses to `{ ok: false }` == "the hook never finished".
 *   - `CellResultV1`: one scored arena/recall-canary cell. Missing or non-numeric `confirmedCount` /
 *     `cleanTwinFp` / `spendUsd` are REJECTED, never coerced to `0` (a corrupt twin cell must not read as
 *     "0 clean-twin false positives").
 *   - `PROVE_TOOL_NAMES` and the token-based `isKovoRunProve` (argv token `--prove` / `--prove=<oracle>` after a
 *     `kovo-run` builtin): the single prove-call matcher `recall-canary-collect.mjs` counts telemetry with. This module
 *     never imports the collector (no sqlite/store stack for `kovo-dispatch`, which only needs the job contracts).
 *
 * Real TypeScript (`.mts`), run natively by Node's type stripping: no enums, no parameter properties.
 */
import { isGateOverrideReason, type JobDoneGateOverride } from './gate-override.mts'
import { BATCH_STATUSES, isMergeStatus, MERGE_STATUS, type MergeStatus } from './merge-status.mts'

/** Kernel prove tools dispatched directly (not through bash `kovo-run --prove`). */
export const PROVE_TOOL_NAMES: readonly string[] = Object.freeze([
  'run_proof_script',
  'prove',
  'prove_kernel',
])

export const JOB_DONE_RESULT_SCHEMA = 'kovo.job-done/v1'

export type ContractResult<T> = { ok: true; value: T } | { ok: false; value: null; reason: string }

export interface JobDoneMergeV1 {
  exit: number
  line?: string
  [key: string]: unknown
}

export interface JobDoneResultV1 {
  schema: typeof JOB_DONE_RESULT_SCHEMA
  stream: string
  node: string
  exit: number
  detail: string | null
  out: string | null
  merge: JobDoneMergeV1 | null
  worktree: string | null
  handoffPath: string | null
  mergePending?: boolean
  salvaged?: string
  /** The 40-hex head every pre-merge lane (R3-05 / preflight / target gate) passed on; landings merge exactly it. */
  attestedHead?: string
  /** A valid worker `handoff_override` receipt (detail `handoff_override`): the branch is preserved, never merged. */
  gateOverride?: JobDoneGateOverride
}

export type CellRole = 'app' | 'twin'

export interface CellResultV1 {
  role: CellRole
  confirmedCount: number
  /** Clean-twin false positives this cell contributes: a twin's confirmations, always 0 for an app cell. */
  cleanTwinFp: number
  spendUsd: number
}

type Rec = Record<string, unknown>

const reject = <T,>(reason: string): ContractResult<T> => ({ ok: false, value: null, reason })
const isRecord = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v)
const isCount = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0
const SHA40 = /^[0-9a-f]{40}$/
const isNullableString = (v: unknown): v is string | null => v === null || typeof v === 'string'

/** Accepts the raw file text or an already-parsed value; JSON errors are a rejection, never a throw. */
function toValue(raw: unknown): ContractResult<unknown> {
  if (typeof raw !== 'string') return { ok: true, value: raw }
  if (raw.trim() === '') return reject('empty')
  try {
    return { ok: true, value: JSON.parse(raw) as unknown }
  } catch {
    return reject('invalid_json')
  }
}

/** Fail-closed parse of one `job-done` result file (text or object). */
export function parseJobDoneResultV1(raw: unknown): ContractResult<JobDoneResultV1> {
  const parsed = toValue(raw)
  if (!parsed.ok) return reject(parsed.reason)
  const r = parsed.value
  if (!isRecord(r)) return reject('not_object')
  if (r.schema !== JOB_DONE_RESULT_SCHEMA) return reject('schema')
  if (typeof r.stream !== 'string' || r.stream === '') return reject('stream')
  if (typeof r.node !== 'string' || r.node === '') return reject('node')
  if (typeof r.exit !== 'number' || !Number.isInteger(r.exit)) return reject('exit')
  for (const k of ['detail', 'out', 'worktree', 'handoffPath'] as const)
    if (!isNullableString(r[k])) return reject(k)
  const merge = r.merge
  if (
    merge !== null &&
    !(isRecord(merge) && typeof merge.exit === 'number' && Number.isInteger(merge.exit))
  )
    return reject('merge')
  if (r.mergePending !== undefined && typeof r.mergePending !== 'boolean')
    return reject('mergePending')
  if (r.salvaged !== undefined && typeof r.salvaged !== 'string') return reject('salvaged')
  if (
    r.attestedHead !== undefined &&
    !(typeof r.attestedHead === 'string' && SHA40.test(r.attestedHead))
  )
    return reject('attestedHead')
  const gate = r.gateOverride
  if (gate !== undefined && !isJobDoneGateOverride(gate)) return reject('gateOverride')
  const value: JobDoneResultV1 = {
    schema: JOB_DONE_RESULT_SCHEMA,
    stream: r.stream,
    node: r.node,
    exit: r.exit,
    detail: r.detail as string | null,
    out: r.out as string | null,
    merge: merge as JobDoneMergeV1 | null,
    worktree: r.worktree as string | null,
    handoffPath: r.handoffPath as string | null,
  }
  if (typeof r.mergePending === 'boolean') value.mergePending = r.mergePending
  if (typeof r.salvaged === 'string') value.salvaged = r.salvaged
  if (typeof r.attestedHead === 'string') value.attestedHead = r.attestedHead
  if (gate !== undefined) value.gateOverride = gate
  return { ok: true, value }
}

const GATE_OVERRIDE_KEYS = ['ruleId', 'reason', 'evidence', 'sha']

function isJobDoneGateOverride(v: unknown): v is JobDoneGateOverride {
  if (!isRecord(v)) return false
  const keys = Object.keys(v)
  return (
    keys.length === GATE_OVERRIDE_KEYS.length &&
    keys.every(k => GATE_OVERRIDE_KEYS.includes(k)) &&
    typeof v.ruleId === 'string' &&
    v.ruleId !== '' &&
    isGateOverrideReason(v.reason) &&
    typeof v.evidence === 'string' &&
    v.evidence.trim() !== '' &&
    (v.sha === null || (typeof v.sha === 'string' && SHA40.test(v.sha)))
  )
}

/**
 * Fail-closed parse of one race record `{ role, failed?, result }`. A failed cell, a missing result, or any
 * missing / non-integer / negative count rejects. An explicit `result.cleanTwinFp` must be a count AND agree
 * with the cell role (twin: equals `confirmedCount`; app: 0); when absent it is derived from the role.
 */
export function parseCellResultV1(raw: unknown): ContractResult<CellResultV1> {
  if (!isRecord(raw)) return reject('not_object')
  const role = raw.role
  if (role !== 'app' && role !== 'twin') return reject('role')
  if (raw.failed === true) return reject('cell_failed')
  if (raw.failed !== undefined && raw.failed !== false) return reject('failed')
  const res = raw.result
  if (!isRecord(res)) return reject('missing_result')
  if (!isCount(res.confirmedCount)) return reject('confirmedCount')
  const spend = res.spendUsd
  if (typeof spend !== 'number' || !Number.isFinite(spend) || spend < 0) return reject('spendUsd')
  const derived = role === 'twin' ? res.confirmedCount : 0
  if ('cleanTwinFp' in res && (!isCount(res.cleanTwinFp) || res.cleanTwinFp !== derived))
    return reject('cleanTwinFp')
  return {
    ok: true,
    value: { role, confirmedCount: res.confirmedCount, cleanTwinFp: derived, spendUsd: spend },
  }
}

interface MergeBatchRowV1 {
  branch: string
  status: MergeStatus
  sha: string
  elapsedMs?: number
  note?: string
  logPath?: string
}

interface MergeBatchResultV1 {
  base: string
  baseSha?: string
  dryRun?: boolean
  gateCalls?: number
  landings?: number
  elapsedMs?: number
  results: MergeBatchRowV1[]
  merged?: string[]
  failed?: string[]
  opusFindings?: unknown[]
  queue?: { dequeued: number; settled: Record<string, string[]> | null }
}

const isStringArray = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every(item => typeof item === 'string')

/** Parse merge-batch --json output. Require branch verdicts and validate optional summary metadata when present. */
export function parseMergeBatchResultV1(raw: unknown): ContractResult<MergeBatchResultV1> {
  let parsed = toValue(raw)
  if (!parsed.ok && typeof raw === 'string' && parsed.reason === 'invalid_json') {
    const trimmed = raw.trim()
    parsed = toValue(trimmed.slice(trimmed.lastIndexOf('\n') + 1))
  }
  if (!parsed.ok) return reject(parsed.reason)
  const r = parsed.value
  if (!isRecord(r)) return reject('not_object')
  if (typeof r.base !== 'string' || r.base === '') return reject('base')
  if ('dryRun' in r && typeof r.dryRun !== 'boolean') return reject('dryRun')
  for (const key of ['gateCalls', 'landings', 'elapsedMs']) {
    if (key in r && !isCount(r[key])) return reject(key)
  }
  if (!Array.isArray(r.results)) return reject('results')
  if ('opusFindings' in r && !Array.isArray(r.opusFindings)) return reject('opusFindings')
  if (
    typeof r.baseSha !== 'string' &&
    !(r.baseSha === undefined && isRecord(r.queue) && r.queue.dequeued === 0)
  )
    return reject('baseSha')
  const seen = new Set<string>()
  const results: MergeBatchRowV1[] = []
  for (const [index, row] of r.results.entries()) {
    if (
      !isRecord(row) ||
      typeof row.branch !== 'string' ||
      row.branch === '' ||
      seen.has(row.branch)
    )
      return reject(`results[${index}].branch`)
    if (!isMergeStatus(row.status) || !BATCH_STATUSES.includes(row.status))
      return reject(`results[${index}].status`)
    if (
      typeof row.sha !== 'string' ||
      ('elapsedMs' in row && !isCount(row.elapsedMs)) ||
      ('note' in row && typeof row.note !== 'string') ||
      ('logPath' in row && typeof row.logPath !== 'string')
    )
      return reject(`results[${index}].fields`)
    seen.add(row.branch)
    results.push({ ...row, branch: row.branch, status: row.status, sha: row.sha })
  }
  const merged = results.filter(
    row => row.status === MERGE_STATUS.MERGED || row.status === MERGE_STATUS.WOULD_MERGE,
  )
  const failed = results.filter(row => row.status === MERGE_STATUS.GATE_FAILED)
  const { merged: mergedBranches, failed: failedBranches } = r
  if (
    'merged' in r &&
    (!isStringArray(mergedBranches) ||
      mergedBranches.length !== merged.length ||
      merged.some((row, i) => row.branch !== mergedBranches[i]))
  )
    return reject('merged')
  if (
    'failed' in r &&
    (!isStringArray(failedBranches) ||
      failedBranches.length !== failed.length ||
      failed.some((row, i) => row.branch !== failedBranches[i]))
  )
    return reject('failed')
  const value: MergeBatchResultV1 = { ...r, results, base: r.base }
  if ('queue' in r) {
    const queue = r.queue
    if (!isRecord(queue) || queue.dequeued !== results.length || !isCount(queue.dequeued))
      return reject('queue.dequeued')
    const settled = queue.settled
    if (queue.dequeued === 0) {
      if (settled !== null) return reject('queue.settled')
      value.queue = { dequeued: 0, settled: null }
    } else {
      if (!isRecord(settled)) return reject('queue.settled')
      const { landed, requeued, failed, stale } = settled
      if (![landed, requeued, failed, stale].every(isStringArray)) return reject('queue.settled')
      value.queue = { dequeued: queue.dequeued, settled: settled as Record<string, string[]> }
    }
  }
  return { ok: true, value }
}

/** Whitespace tokenization of a shell command line (no quote handling: a quoted `--prove` stays one token). */
const tokens = (cmd: string): string[] =>
  cmd
    .trim()
    .split(/\s+/)
    .filter(t => t !== '')

/**
 * True when argv (or a command line) invokes the `kovo-run` builtin in prove mode: the first token is
 * `kovo-run` (or a path ending in `/kovo-run`) and a later token is exactly `--prove` or `--prove=<oracle>`.
 * Substrings (`--prover`, `kovo-runner`, `echo kovo-run --prove`) never match.
 */
export function isKovoRunProve(argvOrCmd: unknown): boolean {
  const argv = Array.isArray(argvOrCmd)
    ? argvOrCmd.filter((a): a is string => typeof a === 'string')
    : typeof argvOrCmd === 'string'
      ? tokens(argvOrCmd)
      : []
  const head = argv[0]
  if (head === undefined || !(head === 'kovo-run' || head.endsWith('/kovo-run'))) return false
  return argv.slice(1).some(a => a === '--prove' || a.startsWith('--prove='))
}
