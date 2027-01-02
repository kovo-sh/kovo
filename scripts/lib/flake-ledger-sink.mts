/**
 * The ONE flake-ledger sink of a fast-test run (`flake-ledger.jsonl`: raw per-run observations, FLAKY_PASS rows of
 * run-fast-tests.mjs and `contention_flake` rows of contended-timeout-retry.mts). The consumer's merge-batch sweep
 * (flaky-flake-recurrence.mts) lifts recurring rows into `flaky-tests.jsonl` (classified tests + owner lifecycle), so
 * a row only counts when it lands in the CONSUMER's queue dir.
 *
 *   file       unsharded runs (worker gate, pre-enqueue, local): append to `$KOVO_FLAKE_LEDGER`, else
 *              `<merge-train queue dir>/flake-ledger.jsonl` (`resolveMergeTrainQueueDir`).
 *   shard_log  a sharded-gate shard child (`KOVO_GATE_SHARD_CHILD=1`, remote-sharded-gate.mts shardGateCmd): the node
 *              owns no ledger; each row is one `FLAKE_LEDGER_ROW <json>` line of its gate output, which the coordinator
 *              harvests from the gate log and appends to its own ledger (`recordShardFlakeRows`), keeping the
 *              shard's own `host` block.
 *
 * Every row carries one required `host` block (`FlakeRowHost`): the host and its pool node, its load when the failure was seen, and the
 * failing test child's host test-slot accounting, so contention can be proven per row. Rows written before the block
 * existed are skipped explicitly by `readFlakeRowHost` (null), never crashed on.
 *
 * A FLAKY_PASS row also carries `cause` (`FlakeCause`): why the file's failing runs failed, read from node:test's own
 * `failureType` of every failing case and the runner's wall-cap / process verdicts, never from an error text.
 */
import { appendFileSync, mkdirSync } from 'node:fs'
import { availableParallelism, hostname, loadavg } from 'node:os'
import { dirname, join } from 'node:path'

import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'

export const FLAKE_LEDGER_FILE = 'flake-ledger.jsonl'
const ROW_MARKER = 'FLAKE_LEDGER_ROW'
const ROW_RE = /^FLAKE_LEDGER_ROW (.*)$/gm

/** THE node:test text of a test cancelled because its parent (suite, test or hook) ended first. The parent may have
 *  timed out or thrown: each reader decides what else it needs to call the row a timeout. */
export const CANCELLED_BY_PARENT_RE = /\btest did not finish before its parent\b/

/**
 * Why a flaky file's failing runs failed: `timeout` = every one ended at a time limit, `failure` = at least one failed
 * an assertion or crashed, `unknown` = the evidence cannot tell (a row from before the field, an unreadable log).
 */
export type FlakeCause = 'timeout' | 'failure' | 'unknown'

/** A row's `cause` field at the parse boundary: absent or malformed is `unknown`. */
export const readFlakeCause = (v: unknown): FlakeCause =>
  v === 'timeout' || v === 'failure' ? v : 'unknown'

/** The cause of several failing runs together: any `failure` wins, all `timeout` (>= 1) is `timeout`, else `unknown`. */
export function foldFlakeCauses(causes: readonly FlakeCause[]): FlakeCause {
  if (causes.includes('failure')) return 'failure'
  return causes.length > 0 && causes.every(c => c === 'timeout') ? 'timeout' : 'unknown'
}

/** `failureType`s of a time limit: the runner's kill at a file limit (`<timeout>`) and node:test's `--test-timeout`. */
const TIME_LIMIT_TYPES: ReadonlySet<string> = new Set(['timeout', 'testTimeoutFailure'])

/**
 * One failing run's cause from its failing cases (run-fast-tests.sh `unlistedFailures`). A case cancelled because its
 * parent ended first is a cascade: it never decides. A case that failed on its own before a wall-cap kill is a `failure`.
 */
export function failingRunCause(
  failures: readonly { readonly failureType: string }[] | undefined,
): FlakeCause {
  const own = (failures ?? []).map(f => f.failureType).filter(t => t !== 'cancelledByParent')
  return foldFlakeCauses(own.map(t => (TIME_LIMIT_TYPES.has(t) ? 'timeout' : 'failure')))
}

const FAIL_CAUSE_RE = /^GATE_FILE_FAIL_CAUSE (.*)$/gm
/**
 * `GATE_FILE_FAIL_CAUSE {"file":...,"cause":...}`: why a file that stayed failed did, over all of its failing runs (warm,
 * first, isolated and contended re-runs; one that threw has no cases). One line per failing file of a fast-test run.
 */
export function formatFailCause(
  file: string,
  runs: readonly (readonly { readonly failureType: string }[] | undefined)[],
): string {
  return `GATE_FILE_FAIL_CAUSE ${JSON.stringify({ file, cause: foldFlakeCauses(runs.map(failingRunCause)) })}`
}

/** Whether a gate log says why its files failed: a runner from before `GATE_FILE_FAIL_CAUSE` printed no such line. */
export const namesFailCauses = (log: string): boolean => log.search(FAIL_CAUSE_RE) >= 0

/** The files of a gate log whose every `GATE_FILE_FAIL_CAUSE` line says `timeout`. A malformed line voids them all. */
export function timeoutCausedFiles(log: string): ReadonlySet<string> {
  const causes = new Map<string, FlakeCause[]>()
  for (const m of log.matchAll(FAIL_CAUSE_RE)) {
    let v: { readonly file?: unknown; readonly cause?: unknown } | null
    try {
      v = JSON.parse(m[1])
    } catch {
      return new Set()
    }
    if (typeof v?.file !== 'string') return new Set()
    causes.set(v.file, [...(causes.get(v.file) ?? []), readFlakeCause(v.cause)])
  }
  return new Set([...causes].filter(([, c]) => foldFlakeCauses(c) === 'timeout').map(([f]) => f))
}

type Env = Readonly<Record<string, string | undefined>>
/** One test child's host test-slot accounting at spawn (run-fast-tests.mjs createTestSlotPool lease). */
export interface ChildSlotSample {
  /** How long the child waited for its host test slot(s); 0 when the pool had room. */
  readonly slotWaitMs: number
  /** Host test slots in use (every runner on this host, this child's included) right after its claim. */
  readonly slotsHeld: number
  /** The host's total test slots. */
  readonly slotsTotal: number
}
/** The host a flake was seen on and how loaded it was then. */
export interface FlakeRowHost extends ChildSlotSample {
  /** `os.hostname()`: the same on every pool worker, so read `node` to tell them apart. */
  readonly name: string
  /** `poolNodeOf`: the pool node the run was placed on. */
  readonly node: string
  /** `os.availableParallelism()`. */
  readonly cores: number
  /** `os.loadavg()[0]` when the failing child finished. */
  readonly load1: number
}
/** A flake-ledger row: whatever the writer records, plus the required host block. */
export interface FlakeRow {
  readonly host: FlakeRowHost
}

/** A row's pool node when nothing named one (a run no pool placed, or a row from before the field). */
const UNKNOWN_NODE = 'unknown'
/** The pool node of a placed run: `KOVO_POOL_NODE`, exported by every remote prelude (kovo-paths.mts `remotePrelude`). */
export const poolNodeOf = (env: Env): string => env.KOVO_POOL_NODE?.trim() || UNKNOWN_NODE

/** This host's block for a test child that just finished, from its slot sample. */
export function sampleFlakeRowHost(slot: ChildSlotSample): FlakeRowHost {
  return {
    name: hostname(),
    node: poolNodeOf(process.env),
    cores: availableParallelism(),
    load1: loadavg()[0] ?? 0,
    slotWaitMs: slot.slotWaitMs,
    slotsHeld: slot.slotsHeld,
    slotsTotal: slot.slotsTotal,
  }
}

const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v) && v >= 0

/** The row's host block, or null when it is missing or malformed (a row from before the block, skipped by readers). */
export function readFlakeRowHost(row: unknown): FlakeRowHost | null {
  if (row === null || typeof row !== 'object' || Array.isArray(row)) return null
  const h = (row as { host?: unknown }).host
  if (h === null || typeof h !== 'object' || Array.isArray(h)) return null
  const { name, node, cores, load1, slotWaitMs, slotsHeld, slotsTotal } = h as Record<
    string,
    unknown
  >
  if (typeof name !== 'string' || name === '') return null
  if (
    !isCount(cores) ||
    !isCount(load1) ||
    !isCount(slotWaitMs) ||
    !isCount(slotsHeld) ||
    !isCount(slotsTotal)
  )
    return null
  const at = typeof node === 'string' && node !== '' ? node : UNKNOWN_NODE
  return { name, node: at, cores, load1, slotWaitMs, slotsHeld, slotsTotal }
}
export type FlakeLedgerSink =
  | { readonly kind: 'file'; readonly path: string }
  | { readonly kind: 'shard_log' }
/** One write: rows appended (`written`), or the file error (`written: 0`); `where` names the sink for the log. */
export interface FlakeWrite {
  readonly where: string
  readonly written: number
  readonly error: string | null
}

/** `KOVO_GATE_SHARD_CHILD`: '1' a sharded-gate shard child, unset / empty not; any other value throws (fail closed). */
export function isShardChild(env: Env): boolean {
  const raw = String(env.KOVO_GATE_SHARD_CHILD ?? '').trim()
  if (raw === '1') return true
  if (raw === '') return false
  throw new Error(`illegal KOVO_GATE_SHARD_CHILD '${raw}'`)
}

/** `$KOVO_FLAKE_LEDGER`, else `<merge-train queue dir>/flake-ledger.jsonl`. Pure given env. */
export function flakeLedgerPath(env: Env): string {
  const explicit = String(env.KOVO_FLAKE_LEDGER ?? '').trim()
  if (explicit) return explicit
  return join(resolveMergeTrainQueueDir({ ...env }), FLAKE_LEDGER_FILE)
}

/** This process's sink (see the header). Pure given env. */
export function flakeLedgerSink(env: Env): FlakeLedgerSink {
  return isShardChild(env) ? { kind: 'shard_log' } : { kind: 'file', path: flakeLedgerPath(env) }
}

/** Write `rows` to `sink`; `emit` prints one shard-log line. A file error is returned, never thrown (the caller
 *  prints a visible WARN: an unwritable ledger is never a pass/fail signal). */
export function writeFlakeRows(
  sink: FlakeLedgerSink,
  rows: readonly FlakeRow[],
  emit: (line: string) => void,
): FlakeWrite {
  switch (sink.kind) {
    case 'shard_log':
      for (const r of rows) emit(`${ROW_MARKER} ${JSON.stringify(r)}`)
      return { where: 'shard log (coordinator ledger)', written: rows.length, error: null }
    case 'file':
      if (rows.length === 0) return { where: sink.path, written: 0, error: null }
      try {
        mkdirSync(dirname(sink.path), { recursive: true })
        appendFileSync(sink.path, rows.map(r => `${JSON.stringify(r)}\n`).join(''))
        return { where: sink.path, written: rows.length, error: null }
      } catch (err) {
        const e = err as NodeJS.ErrnoException
        return { where: sink.path, written: 0, error: String(e?.code ?? e?.message ?? err) }
      }
    default:
      return assertNever(sink)
  }
}

function assertNever(x: never): never {
  throw new Error(`unexpected flake-ledger sink: ${JSON.stringify(x)}`)
}

/** Every `FLAKE_LEDGER_ROW <json>` row of a gate log, verbatim (the shard's own `host` block is kept); `malformed`
 *  counts lines whose body is not a JSON object, `noHost` rows skipped for a missing / malformed host block. */
export function harvestShardFlakeRows(log: string): {
  rows: FlakeRow[]
  malformed: number
  noHost: number
} {
  const rows: FlakeRow[] = []
  let malformed = 0
  let noHost = 0
  for (const m of log.matchAll(ROW_RE)) {
    let v: unknown
    try {
      v = JSON.parse(m[1])
    } catch {
      malformed += 1
      continue
    }
    if (v === null || typeof v !== 'object' || Array.isArray(v)) malformed += 1
    else if (readFlakeRowHost(v) === null) noHost += 1
    else rows.push(v as FlakeRow)
  }
  return { rows, malformed, noHost }
}

/** Coordinator side: append the shard rows of `log` (the gate-log bytes this gate wrote) to this process's sink,
 *  with one visible line per outcome. Never throws. */
export function recordShardFlakeRows(log: string, env: Env, say: (line: string) => void): void {
  const { rows, malformed, noHost } = harvestShardFlakeRows(log)
  if (malformed) say(`FLAKE_LEDGER_MALFORMED source=shard-log skipped=${malformed}`)
  if (noHost) say(`FLAKE_LEDGER_NO_HOST source=shard-log skipped=${noHost}`)
  if (rows.length === 0) return
  const w = writeFlakeRows(flakeLedgerSink(env), rows, line => process.stderr.write(`${line}\n`))
  say(
    w.error
      ? `WARN: shard flake rows not written (${w.error}): ${w.where}`
      : `SHARD_FLAKE_ROWS appended=${w.written} ledger=${w.where}`,
  )
}
