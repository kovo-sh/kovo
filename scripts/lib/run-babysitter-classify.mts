/**
 * Line classifier for `scripts/run-babysitter.mjs` (Layer 1, $0 LLM) over the arena producers' progress lines
 * (`[cell-done]`, `[arena-cluster] cell-done`, `[cell-tick]` heartbeats from `scripts/lib/arena-cell-tick.ts`,
 * structural codes): done rules (`fp>=1` -> twin_fp, `status=fail|premature` -> cell_failed) and live-tick rules
 * over numeric counters (twin FP, sandbox exit-127, zero-prove stall, reject cliff). Crash output (a scan error exit, a
 * nonzero `failed=` tally, a fatal V8 abort) is `cell_failed` too, so a crashed cell never settles GREEN.
 *
 * Target and model text is echoed into the same stream, so every marker must head its line, and a `[contract-trip]` line
 * (which aborts the run with no LLM in the loop) must also carry this attempt's `KOVO_RUN_TAG` and `tripNonce`.
 */

const STRUCTURAL_CODES = Object.freeze([
  'SMOKE_PREFLIGHT_FAIL',
  'FAIRNESS_VIOLATION',
  'PREMATURE_NON_BUDGET_STOP',
  'TARGET_LIVENESS_LOST',
  'TWIN_CELL_FAILED',
] as const)
/** Producer tags heading a progress line (`[arena-race] `, `[arena-cluster] `). */
const LINE_HEAD = String.raw`^\s*(?:\[[\w.:-]+\]\s+)*`
/** Cell completion marker: `[cell-done]` (arena-race) or bare `cell-done` (`[arena-cluster] cell-done ...`). */
const CELL_DONE_RE = new RegExp(String.raw`${LINE_HEAD}(?:\[cell-done\]|cell-done)(?:\s|$)`)
/** A code heading its line, or the scorecard's `fairness: <code>` / `INCONCLUSIVE (<code>: ...)` banners. */
const STRUCTURAL_RE = new RegExp(
  String.raw`${LINE_HEAD}(?:fairness: |INCONCLUSIVE \()?(${STRUCTURAL_CODES.join('|')})\b`,
)
/**
 * arena-race's live per-cell liveness note, `[arena-race] <engine>@<target>: TARGET_LIVENESS_LOST pre=...`. The tag is
 * required: the same words without it are echoed text.
 */
const CELL_LIVENESS_RE = new RegExp(
  String.raw`${LINE_HEAD}\[arena-race\]\s+[^\s@]+@\S+: (TARGET_LIVENESS_LOST) pre=`,
)
const TRIP_PREFIX_RE = /^\[contract-trip\] /
/** `[contract-trip] tag=<tag> nonce=<nonce> run=<run> sev=<severity> id=<contract id>[ <facts>]`. */
const TRIP_RE =
  /^\[contract-trip\] tag=(\S+) nonce=(\S+) run=\S+ sev=(?:hard_abort|soundness) id=([\w.-]+)(?:\s|$)/
/** Live `[cell-tick]` heartbeat marker (`scripts/lib/arena-cell-tick.ts` `formatCellTick`). */
const CELL_TICK_RE = /^\s*\[cell-tick\]\s+(\S+)\s/

/** Live stall-detection thresholds (see `CELL_TICK_THRESHOLDS`). */
interface CellTickThresholds {
  readonly maxExit127: number
  readonly stallSec: number
  readonly stallTurns: number
  readonly rejectCliff: number
}

/**
 * Live stall-detection thresholds (each overridable by its CLI flag): sandbox exit-127 count, the zero-prove stall
 * window (elapsed seconds AND LLM turns with no prove call), and the rejection count with zero confirmations.
 */
export const CELL_TICK_THRESHOLDS: CellTickThresholds = Object.freeze({
  maxExit127: 3,
  stallSec: 180,
  stallTurns: 20,
  rejectCliff: 15,
})

/** Crash output -> `cell_failed` code: scan error exit, nonzero `failed=` tally, fatal V8 / Node abort banners. */
const CRASH_RULES: readonly (readonly [RegExp, string])[] = Object.freeze([
  [/\bscan error \(exit\b/, 'scan_error_exit'],
  [/(?:^|\s)failed=[1-9]\d*\b/, 'failed_nonzero'],
  [
    /\bFATAL ERROR:|^\s*# Fatal error in\b|\bFatal JavaScript\b|\bJavaScript heap out of memory\b/,
    'fatal_v8_crash',
  ],
])

/** What an authentic `[contract-trip]` line must carry: this attempt's run tag and its host-only nonce. */
export interface TripAuth {
  readonly runTag: string
  readonly tripNonce: string
}

/** One classified babysitter event; live ticks also carry the `cell` id, a contract trip its contract id as `code`. */
type BabysitterEvent =
  | { kind: 'contract_hard_abort'; code: string; line: string }
  | { kind: 'twin_fp' | 'cell_stall'; code: string; line: string; cell: string }
  | { kind: 'twin_fp' | 'cell_failed' | 'structural_code'; code: string; line: string }

/** `key=value` tokens of a progress line. */
function parseKv(line: string): Record<string, string> {
  const kv: Record<string, string> = {}
  for (const m of line.matchAll(/(?:^|\s)([A-Za-z][\w.-]*)=(\S+)/g)) kv[m[1]!] = m[2]!
  return kv
}

/** Non-negative integer from a tick token (`200s`, `12`), else NaN (a malformed tick never trips a rule). */
const tickInt = (v: string | undefined): number =>
  typeof v === 'string' && /^\d+s?$/.test(v) ? Number.parseInt(v, 10) : NaN

/** Numeric counters of one `[cell-tick]` heartbeat (NaN when the token is absent or malformed). */
interface TickCounters {
  elapsedSec: number
  turns: number
  proveCalls: number
  confirmed: number
  fp: number
  rejected: number
  exit127: number
}

/** `[cell-tick]` token -> counter name used by the live-tick rules. */
const TICK_TOKENS: Readonly<Record<string, keyof TickCounters>> = Object.freeze({
  t: 'elapsedSec',
  turns: 'turns',
  prove: 'proveCalls',
  conf: 'confirmed',
  fp: 'fp',
  rej: 'rejected',
  exit127: 'exit127',
})

/** Live-tick rules over the numeric counters of one `[cell-tick]` heartbeat. */
function classifyTickCounters(
  c: TickCounters,
  line: string,
  cell: string,
  thresholds: CellTickThresholds,
): BabysitterEvent | null {
  const hit = (kind: 'twin_fp' | 'cell_stall', code: string): BabysitterEvent => ({
    kind,
    code,
    line,
    cell,
  })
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
export function classifyCellTick(
  line: string,
  thresholds: CellTickThresholds = CELL_TICK_THRESHOLDS,
): BabysitterEvent | null {
  const m = CELL_TICK_RE.exec(line)
  if (!m) return null
  const kv = parseKv(line)
  const c: TickCounters = {
    elapsedSec: NaN,
    turns: NaN,
    proveCalls: NaN,
    confirmed: NaN,
    fp: NaN,
    rejected: NaN,
    exit127: NaN,
  }
  for (const [token, counter] of Object.entries(TICK_TOKENS)) c[counter] = tickInt(kv[token])
  return classifyTickCounters(c, line, m[1]!, thresholds)
}

/** Done rules for a `cell-done` progress line. */
function classifyDone(
  fp: number,
  status: string | undefined,
  line: string,
): BabysitterEvent | null {
  if (Number.isInteger(fp) && fp >= 1) return { kind: 'twin_fp', code: `fp=${fp}`, line }
  if (status === 'fail' || status === 'premature')
    return { kind: 'cell_failed', code: `status=${status}`, line }
  return null
}

/**
 * Classify a `[contract-trip]` line. A line with a missing or foreign tag / nonce is target or model text: null, and it
 * is never read by the other rules either.
 */
function classifyTrip(line: string, auth: TripAuth): BabysitterEvent | null {
  const m = TRIP_RE.exec(line)
  if (!m || m[1] !== auth.runTag || m[2] !== auth.tripNonce) return null
  return { kind: 'contract_hard_abort', code: m[3]!, line }
}

/**
 * Classify one output line. Returns null for ordinary output, else `{ kind, code, line }` with kind
 * `contract_hard_abort` | `twin_fp` | `cell_failed` | `structural_code` | `cell_stall` (live ticks also carry `cell`).
 */
export function classifyLine(
  line: string,
  thresholds: CellTickThresholds,
  auth: TripAuth,
): BabysitterEvent | null {
  if (TRIP_PREFIX_RE.test(line)) return classifyTrip(line, auth)
  if (CELL_TICK_RE.test(line)) return classifyCellTick(line, thresholds)
  if (CELL_DONE_RE.test(line)) {
    const kv = parseKv(line)
    const ev = classifyDone(Number(kv.fp), kv.status, line)
    if (ev) return ev
  }
  const crash = CRASH_RULES.find(([re]) => re.test(line))
  if (crash) return { kind: 'cell_failed', code: crash[1], line }
  const code = (STRUCTURAL_RE.exec(line) ?? CELL_LIVENESS_RE.exec(line))?.[1]
  return code ? { kind: 'structural_code', code, line } : null
}
