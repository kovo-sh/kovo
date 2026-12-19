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
 *              harvests from the gate log and appends to its own ledger (`recordShardFlakeRows`).
 */
import { appendFileSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'

import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'

export const FLAKE_LEDGER_FILE = 'flake-ledger.jsonl'
const ROW_MARKER = 'FLAKE_LEDGER_ROW'
const ROW_RE = /^FLAKE_LEDGER_ROW (.*)$/gm

type Env = Readonly<Record<string, string | undefined>>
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
  rows: readonly object[],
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

/** Every `FLAKE_LEDGER_ROW <json>` row of a gate log; `malformed` counts lines whose payload is not a JSON object. */
export function harvestShardFlakeRows(log: string): { rows: object[]; malformed: number } {
  const rows: object[] = []
  let malformed = 0
  for (const m of log.matchAll(ROW_RE)) {
    let v: unknown
    try {
      v = JSON.parse(m[1])
    } catch {
      malformed += 1
      continue
    }
    if (v !== null && typeof v === 'object' && !Array.isArray(v)) rows.push(v)
    else malformed += 1
  }
  return { rows, malformed }
}

/** Coordinator side: append the shard rows of `log` (the gate-log bytes this gate wrote) to this process's sink,
 *  with one visible line per outcome. Never throws. */
export function recordShardFlakeRows(log: string, env: Env, say: (line: string) => void): void {
  const { rows, malformed } = harvestShardFlakeRows(log)
  if (malformed) say(`FLAKE_LEDGER_MALFORMED source=shard-log skipped=${malformed}`)
  if (rows.length === 0) return
  const w = writeFlakeRows(flakeLedgerSink(env), rows, line => process.stderr.write(`${line}\n`))
  say(
    w.error
      ? `WARN: shard flake rows not written (${w.error}): ${w.where}`
      : `SHARD_FLAKE_ROWS appended=${w.written} ledger=${w.where}`,
  )
}
