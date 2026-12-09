/**
 * harness-contracts — typed, fail-closed wire contracts shared by the `scripts/**` harnesses.
 *
 *   - `JobDoneResultV1`: the per-job result file the kovo-dispatch `job-done` hook writes
 *     (`scripts/lib/kovo-dispatch-results.mjs`) and the dispatcher summary reads (`scripts/kovo-dispatch.mjs`).
 *     A missing, torn, or off-contract file parses to `{ ok: false }` == "the hook never finished".
 *   - `CellResultV1`: one scored arena/recall-canary cell. Missing or non-numeric `confirmedCount` /
 *     `cleanTwinFp` / `spendUsd` are REJECTED, never coerced to `0` (a corrupt twin cell must not read as
 *     "0 clean-twin false positives").
 *   - `PROVE_TOOL_NAMES` (re-exported from its single table in `recall-canary-collect.mjs`) and the
 *     token-based `isKovoRunProve` (argv token `--prove` / `--prove=<oracle>` after a `kovo-run` builtin).
 *
 * Real TypeScript (`.mts`), run natively by Node's type stripping: no enums, no parameter properties.
 */
// The `.mjs` collector ships no declaration file: load it by URL and validate the one table we share (fail closed).
const collect: unknown = await import(new URL('./recall-canary-collect.mjs', import.meta.url).href)
const proveToolNames: unknown = (collect as { PROVE_TOOL_NAMES?: unknown }).PROVE_TOOL_NAMES
if (
  !Array.isArray(proveToolNames) ||
  proveToolNames.length === 0 ||
  !proveToolNames.every(n => typeof n === 'string')
)
  throw new Error(
    'harness-contracts: recall-canary-collect.mjs PROVE_TOOL_NAMES is not a non-empty string[]',
  )

/** Kernel prove tools dispatched directly (single table: `recall-canary-collect.mjs`). */
export const PROVE_TOOL_NAMES: readonly string[] = proveToolNames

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
  return { ok: true, value }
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
