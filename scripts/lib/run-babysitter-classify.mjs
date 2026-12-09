/**
 * Line classifier for `scripts/run-babysitter.mjs` (Layer 1, $0 LLM) over the arena producers' progress lines
 * (`[cell-done]`, `[arena-cluster] cell-done`, `[cell-tick]` heartbeats from `scripts/lib/arena-cell-tick.ts`,
 * structural codes): done rules (`fp>=1` -> twin_fp, `status=fail|premature` -> cell_failed) and live-tick rules
 * over numeric counters (twin FP, sandbox exit-127, zero-prove stall, reject cliff).
 */

export const STRUCTURAL_CODES = Object.freeze([
  'SMOKE_PREFLIGHT_FAIL',
  'FAIRNESS_VIOLATION',
  'PREMATURE_NON_BUDGET_STOP',
  'TARGET_LIVENESS_LOST',
  'TWIN_CELL_FAILED',
])
/** Cell completion marker: `[cell-done]` (arena-race) or bare `cell-done` (`[arena-cluster] cell-done ...`). */
const CELL_DONE_RE = /(?:\[cell-done\]|\bcell-done\b)/
/** Live `[cell-tick]` heartbeat marker (`scripts/lib/arena-cell-tick.ts` `formatCellTick`). */
const CELL_TICK_RE = /^\s*\[cell-tick\]\s+(\S+)\s/
/**
 * Live stall-detection thresholds (each overridable by its CLI flag): sandbox exit-127 count, the zero-prove stall
 * window (elapsed seconds AND LLM turns with no prove call), and the rejection count with zero confirmations.
 */
export const CELL_TICK_THRESHOLDS = Object.freeze({
  maxExit127: 3,
  stallSec: 180,
  stallTurns: 20,
  rejectCliff: 15,
})

/** `key=value` tokens of a progress line. */
function parseKv(line) {
  const kv = {}
  for (const m of line.matchAll(/(?:^|\s)([A-Za-z][\w.-]*)=(\S+)/g)) kv[m[1]] = m[2]
  return kv
}

/** Non-negative integer from a tick token (`200s`, `12`), else NaN (a malformed tick never trips a rule). */
const tickInt = v => (typeof v === 'string' && /^\d+s?$/.test(v) ? Number.parseInt(v, 10) : NaN)
/** `[cell-tick]` token -> counter name used by the live-tick rules. */
const TICK_TOKENS = Object.freeze({
  t: 'elapsedSec',
  turns: 'turns',
  prove: 'proveCalls',
  conf: 'confirmed',
  fp: 'fp',
  rej: 'rejected',
  exit127: 'exit127',
})

/** Live-tick rules over the numeric counters of one `[cell-tick]` heartbeat. */
function classifyTickCounters(c, line, cell, thresholds) {
  const hit = (kind, code) => ({ kind, code, line, cell })
  if (c.fp >= 1) return hit('twin_fp', `tick_fp=${c.fp}`)
  if (c.exit127 >= thresholds.maxExit127) return hit('cell_stall', 'sandbox_exit127')
  if (c.elapsedSec >= thresholds.stallSec && c.turns >= thresholds.stallTurns && c.proveCalls === 0)
    return hit('cell_stall', 'zero_prove_stall')
  if (c.rejected >= thresholds.rejectCliff && c.confirmed === 0)
    return hit('cell_stall', 'dominant_reject_cliff')
  return null
}

/**
 * Classify one live `[cell-tick]` heartbeat. Returns null for a healthy tick, else
 * `{ kind: 'twin_fp' | 'cell_stall', code, line, cell }`.
 */
export function classifyCellTick(line, thresholds = CELL_TICK_THRESHOLDS) {
  const m = CELL_TICK_RE.exec(line)
  if (!m) return null
  const kv = parseKv(line)
  const c = Object.fromEntries(Object.entries(TICK_TOKENS).map(([t, k]) => [k, tickInt(kv[t])]))
  return classifyTickCounters(c, line, m[1], thresholds)
}

/** Done rules for a `cell-done` progress line. */
function classifyDone(fp, status, line) {
  const hit = (kind, code) => ({ kind, code, line })
  if (Number.isInteger(fp) && fp >= 1) return hit('twin_fp', `fp=${fp}`)
  if (status === 'fail' || status === 'premature') return hit('cell_failed', `status=${status}`)
  return null
}

/**
 * Classify one output line. Returns null for ordinary output, else `{ kind, code, line }` with kind `twin_fp` |
 * `cell_failed` | `structural_code` | `cell_stall` (live ticks also carry `cell`).
 * @param {string} line
 * @param {typeof CELL_TICK_THRESHOLDS} [thresholds]
 */
export function classifyLine(line, thresholds = CELL_TICK_THRESHOLDS) {
  if (CELL_TICK_RE.test(line)) return classifyCellTick(line, thresholds)
  if (CELL_DONE_RE.test(line)) {
    const kv = parseKv(line)
    const ev = classifyDone(Number(kv.fp), kv.status, line)
    if (ev) return ev
  }
  const code = STRUCTURAL_CODES.find(c => line.includes(c))
  return code ? { kind: 'structural_code', code, line } : null
}
