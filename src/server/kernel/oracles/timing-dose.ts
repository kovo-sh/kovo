/**
 * Pure kernel oracle `timing-dose` (C13 S4; sync, zero-I/O, fail-closed). Confirms a linear sleep construct only
 * when randomized interleaved trials (>= 3 doses incl. zero, >= 6 samples each, no periodic schedule) show no
 * baseline drift, strictly monotonic medians, one-sided Mann-Whitney p < 0.01 for every dose vs. zero, and an
 * OLS dose-response with a realistic slope and R² >= 0.85. FP-38: every adjacent dose pair must itself separate (the
 * slope floor on its medians, Mann-Whitney p < 0.01), and the positive doses must span more than timer jitter.
 * Only registered linear sleep mechanisms qualify.
 * Dose provenance: each trial carries exactly one dose-varying request arg whose only varying span is the
 * dose numeral, opened by injection syntax; a bare / JSON-scalar `?wait_ms=` parameter never confirms. Every
 * carrier extends the arg's host-recorded benign `baselineCarrier`, a non-empty data literal (never a query clause),
 * so a whole-statement intentional code slot (SQL console, query builder) never confirms.
 * C60: trial send order comes only from one sealed `EvidenceView` (`outcome_oracle_exchanges`, `legacy_host_window`);
 * only the seal reads a trial's `seq`.
 * ABN-H1: every trial is an uncensored host observation: `completed`, latency strictly under its host
 * `trialDeadlineMs`, and one final HTTP `status` shared by every trial (a dosed-arm 504 / 403 plateau never confirms).
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, OutcomeOracleSealExchange } from '../evidence-view/types.ts'
import {
  evaluateObligationTree,
  need,
  type CausesOf,
  type CodesOf,
  type ObligationUnsat,
} from '../primitives/index.ts'
import { booleanBaseClauseRejection } from '../support/boolean-base-scalar.ts'

const TIMING_DOSE_ORACLE_ID = 'timing_dose' as const

export type TimingDoseReasonCode =
  | 'timing_dose_confirmed'
  | 'timing_dose_malformed_input'
  | 'timing_dose_mechanism_unknown'
  | 'timing_dose_sample_cap_exceeded'
  | 'timing_dose_insufficient_doses'
  | 'timing_dose_missing_zero_baseline'
  | 'timing_dose_insufficient_samples'
  | 'timing_dose_non_interleaved_order'
  | 'timing_dose_baseline_drift'
  | 'timing_dose_non_monotonic_medians'
  | 'timing_dose_not_significant'
  | 'timing_dose_slope_out_of_bounds'
  | 'timing_dose_poor_linear_fit'
  | 'timing_dose_carrier_unbound'
  | 'timing_dose_carrier_frame_drift'
  | 'timing_dose_bare_scalar_carrier'
  | 'timing_dose_intentional_code_slot'
  | 'timing_dose_censored_trial'
  | 'timing_dose_status_plateau'

/** Type-only: the reject codes `leads/reject-codes/timing-dose.ts` must classify (it fails `tsc` on a gap). */
export type TimingDoseRejectCode = Exclude<TimingDoseReasonCode, 'timing_dose_confirmed'>

/** One host-timed trial: `seq` is the host send order, `doseSeconds` the requested delay. */
export interface TimingDoseTrial {
  readonly seq: number
  readonly doseSeconds: number
  readonly latencyMs: number
  /**
   * Dose wire provenance: every host-decoded request arg value that varied across the host's trial schedule (dose
   * literal in place). Exactly one per trial; an empty list (no decodable varying arg) fails closed.
   */
  readonly carrierArgs: readonly string[]
  /** The host read the trial's whole response (`false`: aborted / truncated, so `latencyMs` is censored). */
  readonly completed: boolean
  /** Final HTTP status of the trial's response (`0`: none received). */
  readonly status: number
  /** The host's per-trial deadline; a latency reaching it is censored (a lower bound, never a sample). */
  readonly trialDeadlineMs: number
}
export interface TimingDoseInput {
  readonly mechanism: string
  /** Host-decoded value of the dose-carrying arg in the host-recorded benign request (no dose handle). */
  readonly baselineCarrier: string
  readonly trials: readonly TimingDoseTrial[]
}
export interface TimingDoseVerdict {
  readonly oracle: typeof TIMING_DOSE_ORACLE_ID
  readonly confirmed: boolean
  readonly reasonCode: TimingDoseReasonCode
  readonly reason: string
  readonly needs: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
  /** C85-W1-K3C: the {@link TIMING_DOSE_BEFORE} UNSAT, only on a reject that unmet trial send order decided. */
  readonly unsat?: TimingDoseUnsat
}

const TIMING_DOSE_MIN_DOSES = 3
const TIMING_DOSE_MIN_SAMPLES_PER_DOSE = 6
const TIMING_DOSE_ALPHA = 0.01
/** Exported for the host's Mann-Whitney separability unit floor (`prove-timing-dose-budget.ts`). */
export const TIMING_DOSE_MIN_SLOPE = 0.65
const TIMING_DOSE_MAX_SLOPE = 2
const TIMING_DOSE_MIN_R2 = 0.85
/** Smallest top-to-bottom span of the positive doses: above one coarse OS timer tick (15.6 ms), so jitter never spans it. */
const TIMING_DOSE_MIN_SPAN_MS = 20
/** Physical bounds (trial volume, requested delay, observed latency) keep the evaluator O(n²)-cheap. */
const TRIAL_BOUND = 256
const DOSE_COUNT_BOUND = 8
const DOSE_SECONDS_BOUND = 30
const LATENCY_MS_BOUND = 300_000
const SAME_DOSE_RUN_BOUND = 2
const DRIFT_RHO_FLOOR = 0.6
const DRIFT_SPAN_FLOOR_MS = 250
const EXACT_MWU_GROUP_BOUND = 20

/** Linear wall-clock sleep primitives (delay scales 1:1 with the requested dose). */
const LINEAR_SLEEP_MECHANISMS: ReadonlySet<string> = new Set(
  'pg_sleep mysql_sleep mssql_waitfor_delay oracle_dbms_sleep shell_sleep server_js_sleep'.split(
    ' ',
  ),
)

const NEED_LINEAR = 'linear_sleep_mechanism'
const NEED_DOSES = 'three_or_more_distinct_doses_with_zero_baseline'
const NEED_SAMPLES = 'six_or_more_samples_per_dose'
const NEED_ORDER = 'randomized_interleaved_trial_order'
const NEED_STABLE = 'drift_free_zero_dose_baseline'
const NEED_MONO = 'strictly_monotonic_dose_medians'
const NEED_SIG = 'mann_whitney_p_below_alpha_every_dose'
const NEED_SLOPE = 'realistic_dose_response_slope'
const NEED_SPAN = 'positive_doses_spanning_more_than_timer_jitter'
const NEED_ADJACENT = 'every_adjacent_dose_pair_separated'
const NEED_FIT = 'linear_dose_response_r2'
const NEED_CARRIER = 'dose_numeral_embedded_in_injected_construct'
const NEED_DATA_BASELINE = 'dose_carrier_extends_data_literal_baseline'
const NEED_UNCENSORED = 'completed_trials_under_host_deadline'
const NEED_UNIFORM_STATUS = 'one_final_status_across_every_trial'
/** Unquoted numeric baseline (`1`, `-2.5`): the only baseline a space may continue (`1 AND ...`). */
const NUMERIC_BASELINE_RE = /^-?\d+(?:\.\d+)?$/
/** A continuation that glues onto a word: another word char or a call paren. */
const TOKEN_GLUE_RE = /^[\p{L}\p{N}_(]/u
/** Dose numeral span (`2`, `0.06`, `00:00:02.000`): the only carrier part allowed to vary with the dose. */
const DOSE_NUMERAL_RE = /^[0-9.:]+$/
const DIGIT_RE = /[0-9]/
/** `c` continues a numeral: a digit, or a `.` / `:` separator whose outward neighbour `n` is a digit. */
const inNumeral = (c?: string, n?: string) =>
  DIGIT_RE.test(c ?? '') || ((c === '.' || c === ':') && DIGIT_RE.test(n ?? ''))
/** Injection syntax: a char beyond letters, digits, spaces and number / key-value punctuation (\t \n count). */
const INJECTION_SYNTAX_RE = /[^\p{L}\p{N} ._:,+\-=/]/u
const WORD_END_RE = /[\p{L}\p{N}_]$/u

/** True when the innermost unclosed bracket of `s` is a call paren `word(`. */
function insideCall(s: string): boolean {
  const open: number[] = []
  for (let i = 0; i < s.length; i += 1) {
    if ('([{'.includes(s[i]!)) open.push(i)
    else if (')]}'.includes(s[i]!)) open.pop()
  }
  const at = open.at(-1)
  return at !== undefined && s[at] === '(' && WORD_END_RE.test(s.slice(0, at))
}

/**
 * `lead` ends in command position: `cmd [args ...]` after a statement separator (`;|&` newline backtick `$(`), a
 * quoted call-argument opener (`exec('`), a Ruby `#{` or a template `<%`.
 */
function commandPosition(lead: string): boolean {
  const seps = /[;|&\n\r`]|\$\(|[\p{L}\p{N}_]\( *\[? *['"]|#\{|<%=?/u
  const pieces = lead.replace(/\$\{IFS\}/gu, ' ').split(seps)
  const cmd = pieces.at(-1)!.trim()
  return pieces.length > 1 && /^[\p{L}_][\w.-]*(?: +(?:-{1,2}|\/)?[\w.-]+)*$/u.test(cmd)
}

/**
 * The dose numeral is an operand of code, never a data value: not unit-suffixed (`2s`, `2 ms`, `2e3`) nor glued
 * to a word char, and the prefix (trailing spaces dropped) ends in a call `word(`, a call argument `word(a,`,
 * arithmetic on a word or `)`, a command in statement position (`;sleep 2`, `$(ping -n 2`), or a quoted clock
 * literal after a keyword (`DELAY '00:00:02'`). Key-value, option, block, list, markup and delimiter slots never
 * qualify. Known residuals (text-indistinguishable from a sleep): call-shaped DSLs (`timeout(2)`); a script / line
 * config whose statement is `word N` after a separator or opener (`a; wait 2`, `a\nwait 2`, `fn('wait 2')`,
 * `#{wait 2}`, `<%= wait 2 %>`); a quoted clock after a keyword (`interval '00:00:02'`); arithmetic on a word
 * outside JSON (`(until:now+2)`).
 */
function codeOperandSlot(prefix: string, suffix: string, clock: boolean): boolean {
  if (/^[ \t_\u00a0]*\p{L}/u.test(suffix) || WORD_END_RE.test(prefix)) return false
  let lead = prefix.replace(/ +$/u, '')
  const quote = lead.at(-1)
  if (quote === "'" || quote === '"') {
    if (!suffix.startsWith(quote)) return false
    lead = lead.slice(0, -1).replace(/ +$/u, '')
    return clock ? WORD_END_RE.test(lead) : commandPosition(lead)
  }
  if (lead.endsWith(',')) return insideCall(lead)
  if (/[+-]$/u.test(lead)) {
    // A numeral left operand (`[0-2]`, `(1-2)` ranges / intervals) is data unless inside a call (`sleep(1+2)`).
    const left = lead.slice(0, -1).replace(/ +$/u, '')
    let k = left.length
    while (k > 0 && WORD_END_RE.test(left[k - 1]!)) k -= 1
    const word = left.slice(k)
    return left.endsWith(')') || (word !== '' && (/[\p{L}_]/u.test(word) || insideCall(lead)))
  }
  if (lead.endsWith('(')) return WORD_END_RE.test(lead.slice(0, -1))
  return commandPosition(lead)
}

/** The shared-frame split of `vals`: common prefix / suffix (never splitting a numeral) and each varying span. */
export function doseVaryingSpans(vals: readonly string[]) {
  const first = vals[0] ?? ''
  const minLen = vals.length > 0 ? Math.min(...vals.map(v => v.length)) : 0
  let p = 0
  while (p < minLen && vals.every(v => v[p] === first[p])) p += 1
  let s = 0
  const at = (v: string, k: number) => v[v.length - 1 - k]
  while (s < minLen - p && vals.every(v => at(v, s) === at(first, s))) s += 1
  while (p > 0 && inNumeral(first[p - 1], first[p - 2])) p -= 1
  while (s > 0 && inNumeral(at(first, s - 1), at(first, s - 2))) s -= 1
  const spans = vals.map(v => v.slice(p, v.length - s))
  return { prefix: first.slice(0, p), suffix: first.slice(first.length - s), spans }
}
/** A varying span is a dose numeral (`2`, `0.06`, `00:00:02.000`). */
export const isDoseNumeral = (span: string): boolean => DOSE_NUMERAL_RE.test(span)

function verdict(
  confirmed: boolean,
  reasonCode: TimingDoseReasonCode,
  reason: string,
  needs: readonly string[],
  evidence: Record<string, unknown> = {},
  unsat: TimingDoseUnsat | null = null,
): TimingDoseVerdict {
  return Object.freeze({
    oracle: TIMING_DOSE_ORACLE_ID,
    confirmed,
    reasonCode,
    reason,
    needs: Object.freeze([...needs]),
    evidence: Object.freeze({ ...evidence }),
    ...(unsat === null ? {} : { unsat }),
  })
}
const reject = (
  code: TimingDoseReasonCode,
  need: string,
  reason: string,
  ev: Record<string, unknown> = {},
  unsat: TimingDoseUnsat | null = null,
) => verdict(false, code, reason, [need], ev, unsat)

const isFiniteNonNeg = (v: unknown): v is number =>
  typeof v === 'number' && Number.isFinite(v) && v >= 0

function median(sorted: readonly number[]): number {
  const n = sorted.length
  const mid = n >> 1
  return n % 2 === 1 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2
}

/** 1-based average ranks (ties share the mean of their positions). */
function averageRanks(values: readonly number[]): number[] {
  const idx = values.map((v, i) => ({ v, i })).sort((a, b) => a.v - b.v)
  const ranks = new Array<number>(values.length).fill(0)
  for (let i = 0; i < idx.length;) {
    let j = i
    while (j + 1 < idx.length && idx[j + 1]!.v === idx[i]!.v) j += 1
    const avg = (i + j) / 2 + 1
    for (let k = i; k <= j; k += 1) ranks[idx[k]!.i] = avg
    i = j + 1
  }
  return ranks
}

/** Ordinary least squares y = a + b·x with coefficient of determination. */
function olsFit(xs: readonly number[], ys: readonly number[]) {
  const n = xs.length
  const mx = xs.reduce((a, b) => a + b, 0) / n
  const my = ys.reduce((a, b) => a + b, 0) / n
  let sxy = 0
  let sxx = 0
  let syy = 0
  for (let i = 0; i < n; i += 1) {
    sxy += (xs[i]! - mx) * (ys[i]! - my)
    sxx += (xs[i]! - mx) ** 2
    syy += (ys[i]! - my) ** 2
  }
  const slope = sxx === 0 ? 0 : sxy / sxx
  const intercept = my - slope * mx
  let ssRes = 0
  for (let i = 0; i < n; i += 1) ssRes += (ys[i]! - (intercept + slope * xs[i]!)) ** 2
  return { slope, intercept, r2: syy === 0 ? 0 : 1 - ssRes / syy }
}

/** Numerical Recipes `erfcc` coefficients (fractional error < 1.2e-7), highest order first. */
const ERFC_COEFFS: readonly number[] = Object.freeze([
  0.17087277, -0.82215223, 1.48851587, -1.13520398, 0.27886807, -0.18628806, 0.09678418, 0.37409196,
  1.00002368, -1.26551223,
])
function erfc(x: number): number {
  const z = Math.abs(x)
  const t = 1 / (1 + 0.5 * z)
  const r = t * Math.exp(-z * z + ERFC_COEFFS.reduce((acc, c) => acc * t + c, 0))
  return x >= 0 ? r : 2 - r
}

/** Exact null distribution of U (count of x > y pairs) for tie-free samples of sizes m, n. */
function exactUpperTail(m: number, n: number, u: number): number {
  // f[i][j][k] = #arrangements of i x's and j y's with U = k; rolled over i with full j rows.
  let prev: number[][] = []
  for (let j = 0; j <= n; j += 1) prev.push([1])
  for (let i = 1; i <= m; i += 1) {
    const cur: number[][] = [[1]]
    for (let j = 1; j <= n; j += 1) {
      const size = i * j + 1
      const row = new Array<number>(size).fill(0)
      const up = prev[j]!
      const left = cur[j - 1]!
      for (let k = 0; k < size; k += 1)
        row[k] = (k - j >= 0 ? (up[k - j] ?? 0) : 0) + (left[k] ?? 0)
      cur.push(row)
    }
    prev = cur
  }
  const dist = prev[n]!
  const total = dist.reduce((a, b) => a + b, 0)
  let tail = 0
  for (let k = Math.ceil(u - 1e-9); k < dist.length; k += 1) tail += dist[k]!
  return tail / total
}

/**
 * One-sided Mann-Whitney U (H1: `treated` stochastically greater than `control`). Exact null for
 * tie-free groups up to 20 each; otherwise normal approximation with tie + continuity correction.
 */
function mannWhitneyGreater(treated: readonly number[], control: readonly number[]) {
  const m = treated.length
  const n = control.length
  const ranks = averageRanks([...treated, ...control])
  const rSum = ranks.slice(0, m).reduce((a, b) => a + b, 0)
  const u = rSum - (m * (m + 1)) / 2
  const counts = new Map<number, number>()
  for (const r of ranks) counts.set(r, (counts.get(r) ?? 0) + 1)
  const hasTies = [...counts.values()].some(c => c > 1)
  if (!hasTies && m <= EXACT_MWU_GROUP_BOUND && n <= EXACT_MWU_GROUP_BOUND) {
    return { u, p: exactUpperTail(m, n, u), method: 'exact' as const }
  }
  const total = m + n
  let tieTerm = 0
  for (const c of counts.values()) tieTerm += c ** 3 - c
  const variance = ((m * n) / 12) * (total + 1 - tieTerm / (total * (total - 1)))
  if (!(variance > 0)) return { u, p: 1, method: 'normal' as const }
  const z = (u - (m * n) / 2 - 0.5) / Math.sqrt(variance)
  return { u, p: Math.min(1, 0.5 * erfc(z / Math.SQRT2)), method: 'normal' as const }
}

function maxSameDoseRun(doses: readonly number[]): number {
  let best = 0
  let run = 0
  for (let i = 0; i < doses.length; i += 1) {
    run = i > 0 && doses[i] === doses[i - 1] ? run + 1 : 1
    if (run > best) best = run
  }
  return best
}

/** Parsed trial (no `seq`: send order lives in the sealed view). `carrier`: the single string dose carrier, else null. */
interface TimedTrial {
  readonly doseSeconds: number
  readonly latencyMs: number
  readonly carrier: string | null
  /** Raw observation fields, judged only by {@link trialObservationRejection}. */
  readonly completed: unknown
  readonly status: unknown
  readonly trialDeadlineMs: unknown
}

const TRIAL_EPOCH = Object.freeze({ id: 'c60-timing-dose' })
/** Ledger origin arm (seq `-1`): every trial must be provably sent after it, i.e. carry a non-negative seq. */
const ORIGIN_ARM = 'timing-dose:origin'
const trialArmId = (i: number) => `timing-dose:trial:${i}`
/** C78-W3C `Before`: host order places arm `a` strictly before arm `b` (unsealed / concurrent / unordered: never). */
export const TIMING_DOSE_BEFORE = need(
  Object.freeze({ kind: 'before', a: 'a', b: 'b' }),
  'timing_dose_trial_not_before',
)
type BeforeSpec = typeof TIMING_DOSE_BEFORE
/** Citations name the ledger arms (`timing-dose:origin`, `timing-dose:trial:<input index>`), never wire ids. */
export type TimingDoseUnsat = ObligationUnsat<CodesOf<BeforeSpec>, CausesOf<BeforeSpec>>
/** The {@link TIMING_DOSE_BEFORE} UNSAT of `a` -> `b` (`null`: host order places `a` strictly first). */
const unmetBefore = (v: EvidenceView, a: string, b: string): TimingDoseUnsat | null => {
  const r = evaluateObligationTree(TIMING_DOSE_BEFORE, v, { arms: { a, b }, groups: {} })
  return r.ok ? null : r
}

/**
 * Trials in host send order. Each trial's `seq` goes to the seal untouched; an unsealable (non-safe-integer) seq, a
 * seq not after the origin arm (negative) or two trials the view cannot strictly order (duplicate seq) fail closed
 * (`null` when the origin arm itself is unsealed, else the first unmet {@link TIMING_DOSE_BEFORE} UNSAT).
 */
function inSendOrder(
  parsed: readonly TimedTrial[],
  seqs: readonly number[],
): TimedTrial[] | TimingDoseUnsat | null {
  const view = sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: TRIAL_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [...seqs, -1].map((seq, i): OutcomeOracleSealExchange => ({
      exchangeId: i < seqs.length ? trialArmId(i) : ORIGIN_ARM,
      seq,
      method: '',
      pathAndQuery: '',
      status: 0,
    })),
  })
  if ('kind' in view.ref(ORIGIN_ARM)) return null
  const idx = parsed.map((_, i) => i)
  for (const i of idx) {
    const unsat = unmetBefore(view, ORIGIN_ARM, trialArmId(i))
    if (unsat) return unsat
  }
  const unmet = (a: number, b: number) => unmetBefore(view, trialArmId(a), trialArmId(b))
  idx.sort((a, b) => (unmet(a, b) === null ? -1 : unmet(b, a) === null ? 1 : 0))
  for (let k = 1; k < idx.length; k += 1) {
    const unsat = unmet(idx[k - 1]!, idx[k]!)
    if (unsat) return unsat
  }
  return idx.map(i => parsed[i]!)
}

function parseTrials(raw: unknown): TimedTrial[] | TimingDoseUnsat | null {
  if (!Array.isArray(raw)) return null
  const out: TimedTrial[] = []
  const seqs: number[] = []
  for (const t of raw as unknown[]) {
    if (!t || typeof t !== 'object') return null
    const rec = t as Record<string, unknown>
    const { seq, doseSeconds, latencyMs, carrierArgs } = rec
    if (!isFiniteNonNeg(doseSeconds) || doseSeconds > DOSE_SECONDS_BOUND) return null
    if (!isFiniteNonNeg(latencyMs) || latencyMs > LATENCY_MS_BOUND) return null
    seqs.push(typeof seq === 'number' ? seq : Number.NaN)
    const sole = Array.isArray(carrierArgs) && carrierArgs.length === 1 ? carrierArgs[0] : null
    const { completed, status, trialDeadlineMs } = rec
    const carrier = typeof sole === 'string' ? sole : null
    out.push({ doseSeconds, latencyMs, carrier, completed, status, trialDeadlineMs })
  }
  return inSendOrder(out, seqs)
}

/**
 * Observation integrity (ABN-H1). A trial the host aborted or truncated (`completed !== true`), or whose latency
 * reached its host deadline (no finite positive bounded `trialDeadlineMs`, or `latencyMs >= trialDeadlineMs`), is
 * censored: its latency is a lower bound, never a sample. Every trial must share one final HTTP status (200-599): a
 * dose that changes the response (a dosed-arm 504 gateway timeout or 403 block plateau) times that path, not the sink.
 */
function trialObservationRejection(trials: readonly TimedTrial[]): TimingDoseVerdict | null {
  const censoredTrial = trials.findIndex(
    ({ completed, latencyMs, trialDeadlineMs: dl }) =>
      completed !== true || !isFiniteNonNeg(dl) || dl > LATENCY_MS_BOUND || !(latencyMs < dl),
  )
  if (censoredTrial >= 0) {
    const reason = 'A trial was aborted or reached its host deadline (censored latency).'
    return reject('timing_dose_censored_trial', NEED_UNCENSORED, reason, { censoredTrial })
  }
  if (trials.length === 0) return null
  const first = trials[0]!.status
  const final = typeof first === 'number' && Number.isInteger(first) && first >= 200 && first <= 599
  if (!final || trials.some(t => t.status !== first)) {
    const statuses = [...new Set(trials.map(t => String(t.status)))]
    const reason = 'Trial statuses differ or are not final (error / block plateau).'
    return reject('timing_dose_status_plateau', NEED_UNIFORM_STATUS, reason, { statuses })
  }
  return null
}

/**
 * True when `carrier` is a JSON document holding `literal` as a whole scalar leaf, or inside a string leaf with no
 * injection syntax of its own: JSON framing never supplies the injection syntax (nested config, not code).
 */
function jsonScalarCarrier(carrier: string, literal: string): boolean {
  let leaf = false
  const visit = (_k: string, v: unknown) => {
    if (v === literal || (typeof v === 'number' && v === Number(literal))) leaf = true
    if (typeof v === 'string' && v.includes(literal) && !INJECTION_SYNTAX_RE.test(v)) leaf = true
    return v
  }
  try {
    JSON.parse(carrier, visit)
  } catch (e) {
    return !(e instanceof SyntaxError) // not JSON: the opener decides; any other parse failure fails closed
  }
  return leaf
}

/**
 * Intentional code slot: the carriers do not extend a data-literal `baseline`. The baseline must be non-empty,
 * edge-whitespace-free, clause-free (`booleanBaseClauseRejection`) and a strict prefix of the carriers' invariant
 * frame `pre`, whose continuation must break out of its last token, never extend it into a statement: word / call
 * glue (`S` + `ELECT`, `SELECT` + `(`), or after a non-numeric word, blanks then a word / call (`WAITFOR DELAY`,
 * `SELECT pg_sleep(`). A numeric baseline may continue with blanks and a keyword (`1 AND ...`).
 * Known residuals: a lone keyword baseline continued by a quote or comment opener (`KW'..'`, `#c` + newline).
 */
function intentionalCodeSlot(baseline: string, pre: string): boolean {
  if (baseline === '' || baseline.trim() !== baseline) return true
  if (booleanBaseClauseRejection(baseline) !== null) return true
  if (pre.length <= baseline.length || !pre.startsWith(baseline)) return true
  if (!WORD_END_RE.test(baseline)) return false
  const ext = pre.slice(baseline.length)
  const afterBlanks = NUMERIC_BASELINE_RE.test(baseline) ? '' : ext.replace(/^[ \t]+/u, '')
  return TOKEN_GLUE_RE.test(ext) || TOKEN_GLUE_RE.test(afterBlanks)
}

/**
 * Dose provenance gate. Strips the carriers' common prefix / suffix (never splitting a numeral), requires the
 * varying span to be a dose numeral that is a bijective function of the dose, opened by injection syntax in the
 * invariant prefix (lenient numeric parsers ignore trailing junk) and in a code-operand slot. A bare,
 * unit-suffixed, key-value / markup-slot or JSON-scalar dose (`?wait_ms=2000`, `?timeout=2s`, `cursor=a&wait=2`,
 * `?opts={"wait":2000}`) is a documented delay parameter.
 */
function doseCarrierRejection(
  trials: readonly TimedTrial[],
  baseline: unknown,
): TimingDoseVerdict | string[] {
  const vals = trials.map(t => t.carrier)
  if (!vals.every((v): v is string => v !== null))
    return reject(
      'timing_dose_carrier_unbound',
      NEED_CARRIER,
      'No single dose-varying request arg.',
    )
  const { prefix: pre, suffix: post, spans: literals } = doseVaryingSpans(vals)
  const byDose = new Map<number, string>()
  const byLiteral = new Map<string, number>()
  const drift = trials.some((t, i) => {
    const lit = literals[i]!
    const prior = [byDose.get(t.doseSeconds), byLiteral.get(lit)]
    byDose.set(t.doseSeconds, lit)
    byLiteral.set(lit, t.doseSeconds)
    const conflict = (prior[0] ?? lit) !== lit || (prior[1] ?? t.doseSeconds) !== t.doseSeconds
    return !isDoseNumeral(lit) || conflict
  })
  if (drift) {
    const reason = 'Carrier varies beyond a dose-bijective numeral.'
    return reject('timing_dose_carrier_frame_drift', NEED_CARRIER, reason)
  }
  const top = trials.reduce((m, t, i) => (t.doseSeconds > trials[m]!.doseSeconds ? i : m), 0)
  const clock = literals[top]!.includes(':')
  const operand = INJECTION_SYNTAX_RE.test(pre) && codeOperandSlot(pre, post, clock)
  if (!operand || jsonScalarCarrier(vals[top]!, literals[top]!)) {
    const reason = 'Dose is a bare scalar delay parameter, not an injected construct.'
    return reject('timing_dose_bare_scalar_carrier', NEED_CARRIER, reason)
  }
  if (typeof baseline !== 'string')
    return reject('timing_dose_malformed_input', NEED_DATA_BASELINE, 'No baseline carrier.')
  if (intentionalCodeSlot(baseline, pre)) {
    const reason = 'Dose carriers do not extend a data-literal baseline (intentional code slot).'
    return reject('timing_dose_intentional_code_slot', NEED_DATA_BASELINE, reason)
  }
  return [...byDose.entries()].sort((a, b) => a[0] - b[0]).map(e => e[1])
}

/** Evaluates a multi-dose randomized interleaved timing experiment. Pure and fail-closed. */
export function evaluateTimingDose(input: TimingDoseInput): TimingDoseVerdict {
  if (!input || typeof input !== 'object')
    return reject('timing_dose_malformed_input', NEED_DOSES, 'Input is not an object.')
  const mechanism = typeof input.mechanism === 'string' ? input.mechanism.trim().toLowerCase() : ''
  if (!LINEAR_SLEEP_MECHANISMS.has(mechanism))
    return reject('timing_dose_mechanism_unknown', NEED_LINEAR, 'Unregistered delay mechanism.')
  const trialCount = Array.isArray(input.trials) ? input.trials.length : 0
  if (trialCount > TRIAL_BOUND)
    return reject('timing_dose_sample_cap_exceeded', NEED_SAMPLES, 'Too many trials.', {
      trialCount,
    })
  const trials = parseTrials(input.trials)
  if (!Array.isArray(trials))
    return reject('timing_dose_malformed_input', NEED_SAMPLES, 'Malformed trial entry.', {}, trials)
  // Observations first: a censored trial (which also ends the host's schedule early) never reads as a sample count.
  const observation = trialObservationRejection(trials)
  if (observation) return observation
  const groups = new Map<number, number[]>()
  for (const t of trials)
    groups.set(t.doseSeconds, [...(groups.get(t.doseSeconds) ?? []), t.latencyMs])
  const doses = [...groups.keys()].sort((a, b) => a - b)
  const doseCount = doses.length
  if (doseCount > DOSE_COUNT_BOUND)
    return reject('timing_dose_sample_cap_exceeded', NEED_DOSES, 'Too many doses.', { doseCount })
  if (doseCount < TIMING_DOSE_MIN_DOSES)
    return reject('timing_dose_insufficient_doses', NEED_DOSES, 'Fewer than 3 doses.', {
      doseCount,
    })
  if (doses[0] !== 0)
    return reject('timing_dose_missing_zero_baseline', NEED_DOSES, 'No zero-dose baseline arm.')
  const perDoseCounts = doses.map(d => groups.get(d)!.length)
  if (perDoseCounts.some(c => c < TIMING_DOSE_MIN_SAMPLES_PER_DOSE)) {
    const reason = 'Fewer than 6 samples per dose.'
    return reject('timing_dose_insufficient_samples', NEED_SAMPLES, reason, { perDoseCounts })
  }

  // Interleaving: no long same-dose runs, and every dose spread across both halves of the run.
  const orderDoses = trials.map(t => t.doseSeconds)
  const maxRun = maxSameDoseRun(orderDoses)
  const firstHalf = orderDoses.slice(0, Math.ceil(trials.length / 2))
  const balanced = doses.every((d, i) => {
    const early = firstHalf.filter(x => x === d).length
    const floor = Math.floor(perDoseCounts[i]! / 3)
    return early >= floor && perDoseCounts[i]! - early >= floor
  })
  // Periodic schedule: dose fixed by send position mod k aliases round-robin backends / periodic load.
  const ks = Array.from(
    { length: Math.min(DOSE_COUNT_BOUND, trials.length / 3) - 1 },
    (_, i) => i + 2,
  )
  const period = ks.find(k => orderDoses.every((d, p) => p < k || d === orderDoses[p - k]))
  if (maxRun > SAME_DOSE_RUN_BOUND || !balanced || period) {
    const ev = { maxSameDoseRun: maxRun, halfBalanced: balanced, period }
    return reject('timing_dose_non_interleaved_order', NEED_ORDER, 'Dose-blocked trial order.', ev)
  }

  // Tarpit / wall-clock drift: the zero-dose baseline must not trend upward over send order.
  const basePos = trials.flatMap((t, p) => (t.doseSeconds === 0 ? [p] : []))
  const baseLat = trials.flatMap(t => (t.doseSeconds === 0 ? [t.latencyMs] : []))
  const rankFit = olsFit(averageRanks(basePos), averageRanks(baseLat))
  const driftRho = Math.sign(rankFit.slope) * Math.sqrt(Math.max(0, rankFit.r2))
  const driftSpanMs = olsFit(basePos, baseLat).slope * (basePos[basePos.length - 1]! - basePos[0]!)
  if (driftRho >= DRIFT_RHO_FLOOR && driftSpanMs >= DRIFT_SPAN_FLOOR_MS) {
    const ev = { driftRho, driftSpanMs }
    return reject('timing_dose_baseline_drift', NEED_STABLE, 'Baseline drifts upward (tarpit).', ev)
  }

  const sortedGroups = doses.map(d => [...groups.get(d)!].sort((a, b) => a - b))
  const mediansMs = sortedGroups.map(median)
  if (mediansMs.some((m, i) => i > 0 && !(m > mediansMs[i - 1]!))) {
    const ev = { doses, mediansMs }
    return reject('timing_dose_non_monotonic_medians', NEED_MONO, 'Medians not increasing.', ev)
  }

  const tests = sortedGroups.slice(1).map(g => mannWhitneyGreater(g, sortedGroups[0]!))
  const pValues = tests.map(t => t.p)
  if (pValues.some(p => !(p < TIMING_DOSE_ALPHA)))
    return reject('timing_dose_not_significant', NEED_SIG, 'A dose has p >= 0.01.', {
      doses,
      pValues,
    })

  const fit = olsFit(doses, mediansMs)
  const slope = fit.slope / 1000
  const stats = {
    doses,
    perDoseCounts,
    mediansMs,
    pValues,
    slope,
    r2: fit.r2,
    driftRho,
    driftSpanMs,
  }
  if (!(slope >= TIMING_DOSE_MIN_SLOPE && slope <= TIMING_DOSE_MAX_SLOPE))
    return reject('timing_dose_slope_out_of_bounds', NEED_SLOPE, 'Slope outside [0.65, 2].', stats)
  if (!(fit.r2 >= TIMING_DOSE_MIN_R2))
    return reject('timing_dose_poor_linear_fit', NEED_FIT, 'Dose-response R² < 0.85.', stats)
  // FP-38: a step (error page, WAF penalty) fits a line over few doses, so each dose must add its own delay.
  const spanMs = (doses[doseCount - 1]! - doses[1]!) * 1000
  if (!(spanMs >= TIMING_DOSE_MIN_SPAN_MS)) {
    const why = 'Positive doses span less than timer jitter.'
    return reject('timing_dose_insufficient_doses', NEED_SPAN, why, { ...stats, spanMs })
  }
  const adjacentSlopes = doses
    .slice(1)
    .map((d, i) => (mediansMs[i + 1]! - mediansMs[i]!) / ((d - doses[i]!) * 1000))
  if (adjacentSlopes.some(x => !(x >= TIMING_DOSE_MIN_SLOPE))) {
    const why = 'An adjacent dose adds too little delay (step function).'
    const ev = { ...stats, adjacentSlopes }
    return reject('timing_dose_slope_out_of_bounds', NEED_ADJACENT, why, ev)
  }
  const adjacentPValues = sortedGroups
    .slice(1)
    .map((g, i) => mannWhitneyGreater(g, sortedGroups[i]!).p)
  if (adjacentPValues.some(p => !(p < TIMING_DOSE_ALPHA))) {
    const why = 'An adjacent dose pair has p >= 0.01.'
    const ev = { ...stats, adjacentPValues }
    return reject('timing_dose_not_significant', NEED_ADJACENT, why, ev)
  }
  const doseLiterals = doseCarrierRejection(trials, input.baselineCarrier)
  if (!Array.isArray(doseLiterals)) return doseLiterals
  const reason =
    'Interleaved multi-dose trials show a significant, linear, dose-proportional delay.'
  const ev = { ...stats, mechanism, doseLiterals, mwuMethods: tests.map(t => t.method) }
  return verdict(true, 'timing_dose_confirmed', reason, [], ev)
}
