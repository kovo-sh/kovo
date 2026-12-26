/**
 * Pure KPI reducers for `scripts/perf-telemetry-digest.mts` (SYSTEMATIC-PERF-CADENCE a). Every reducer takes already-read
 * text and returns counts / percentages only: no paths, branch names, streams or log bodies leave this module, except
 * `conflictHotspots` (conflict-hotspots.mts), which names the conflicting repo files and their branches.
 * A metric whose denominator is empty is `null` (never a silent `0`), and the breach evaluator skips `null` metrics.
 *
 * Every log-line matcher is built from the token its producer exports (never a copied literal), so a renamed producer
 * token moves the digest with it; tests/perf-telemetry-producer-contract.test.ts feeds real producer output through
 * every reducer, so a new producer format breaks that test instead of silently zeroing the digest:
 *   dispatch-worker.mjs formatDispatchSummary   `[dispatch-worker] DONE status=<s> exit=<n> ... mode=<m> ... dur=<d>` + worker-cost.mts tokens
 *   pre-enqueue-check.mts formatPreEnqueueLine  `PRE_ENQUEUE_CHECK|PRE_ENQUEUE_FAIL <who> ... selected=<n> elapsed_ms=<ms> ... sharded=<n>`
 *   pre-enqueue-phase-ms.mts                    PRE_ENQUEUE_PHASE_FIELDS (`<phase>_ms=<n>`: phases + setup sub-phases)
 *   gate-batch-dispatch.mts                     PRE_ENQUEUE_SHARD_THRESHOLD (a selection of at least it is eligible to shard)
 *   merge-train-batch-size.mts                  `BATCH_ADAPT outcome=<passed_first_try|split|none> ...`
 *   merge-batch-solo-fanout.mts                 `SOLO_FANOUT batch=...`
 *   merge-infra-verdict.mts                     `MERGE_INFRA_FAULT site=...`
 *   merge-train-generated-reset.mts             `GENERATED_RESET_FAILED path=...`, `chore(merge-train): regen ...` commits
 *   merge-batch-gate-log-lines.mts              `GATE_START label=...`
 *   merge-batch-landing-timing.mts              `LANDING_TIMING group=...`
 *   dispatch-lease-rules.mts (enqueue autofix)  `style(autofix): ...` bot commits
 * Dispatch-log lines may carry the dispatcher's `[kovo-dispatch] ` prefix; merge-log tokens match anywhere in a line.
 * Merge-log lines arrive already windowed by their producer time (merge-log-clock.mts); lines no producer clock dates
 * are passed apart and never counted: only their counted-token total is reported (`unclockedTokenLines`).
 *
 * Fail closed per metric: `measuredSingle` / `mergeTrainViolations` check every reduced layer against invariants (a
 * pct within 0..100, landings <= 2x the window's first-parent `main` commits); each violation
 * names its inputs, and every metric built on one of them (`MERGE_TRAIN_INPUTS`) is `invalid` with the reason and
 * evaluates no threshold. Metrics on other inputs (e.g. `trainTimeoutFlakePct` from the ledgers) still alert.
 */
import {
  type ConflictHotspotBreach,
  type ConflictHotspots,
  conflictHotspotBreaches,
} from './conflict-hotspots.mts'
import type { CostBreach } from './cost-regression.mts'
import { DISPATCH_DONE_MARKER } from './dispatch-summary-marker.mts'
import { ENQUEUE_AUTOFIX_SUBJECT } from './enqueue-autofix.mts'
import { PRE_ENQUEUE_SHARD_THRESHOLD } from './gate-batch-dispatch.mts'
import { GATE_START_TAG } from './merge-batch-gate-log-lines.mts'
import { LANDING_TIMING_TAG } from './merge-batch-landing-timing.mts'
import { SOLO_FANOUT_TAG } from './merge-batch-solo-fanout.mts'
import { MERGE_INFRA_FAULT_TAG } from './merge-infra-verdict.mts'
import { BATCH_ADAPT_TAG } from './merge-train-batch-size.mts'
import {
  GENERATED_RESET_FAILED_TAG,
  GENERATED_RESET_SUBJECT,
} from './merge-train-generated-reset.mts'
import { DISPATCH_LOG_PREFIX, PRE_ENQUEUE_LINE_TAG } from './pre-enqueue-check.mts'
import { PRE_ENQUEUE_PHASE_FIELDS } from './pre-enqueue-phase-ms.mts'
import { parseWorkerCost, type WorkerCost } from './worker-cost.mts'

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
/** `head` at line start, optionally after the dispatcher's `[kovo-dispatch] ` prefix; `tail` is raw regex source. */
const atLineStart = (head: string, tail: string) =>
  new RegExp(`^(?:${esc(DISPATCH_LOG_PREFIX)})?${head}${tail}`)
/** A merge-log token anywhere in a line, as a whole word (`tail` is raw regex source). */
const anywhere = (token: string, tail = '\\b') => new RegExp(`(?:^|\\W)${esc(token)}${tail}`)

export type Pct = number | null

export interface WorkerEfficiency {
  readonly runs: number
  readonly implementRuns: number
  readonly researchRuns: number
  readonly implementRun1PassPct: Pct
  readonly researchRun1PassPct: Pct
  readonly medianDurationSec: number | null
  readonly p90DurationSec: number | null
  readonly safetyStops: number
  readonly timeoutExit130: number
  readonly cliErrors: number
  /** Workers whose DONE line records their cost (worker-cost.mts); the rest ran under an older dispatcher. */
  readonly costedWorkers: number
  /** Workers with >= 1 self-check: the sample of the self-check quantiles (one worker's runs summed). */
  readonly selfCheckWorkers: number
  readonly selfCheckRuns: number
  /** Self-check runs that printed no cost line: in no CPU or test count. */
  readonly selfCheckNoCostLine: number
  readonly selfCheckP50Sec: number | null
  readonly selfCheckP90Sec: number | null
  readonly selfCheckCpuP50Sec: number | null
  readonly selfCheckTestsRun: number | null
  readonly selfCheckTestsDeferred: number | null
  readonly implementCpuP50Sec: number | null
}

export interface R305Health {
  readonly reviews: number
  readonly ttlExpired: number
  readonly r305TtlExpiryPct: Pct
}

export interface PreEnqueueHealth {
  readonly checks: number
  readonly failures: number
  readonly p50ElapsedMs: number | null
  readonly p90ElapsedMs: number | null
  /** p50 / p90 of each `<phase>_ms` field over the lines carrying it (`n`); a never-emitted sub-phase is `n: 0`. */
  readonly phaseMs: Readonly<Record<PreEnqueuePhaseField, PhaseQuantiles>>
  /** Checks whose selection was eligible to shard (>= PRE_ENQUEUE_SHARD_THRESHOLD) with a `sharded=` verdict. */
  readonly shardEligibleChecks: number
  /** Shard-eligible checks that ran on one node (`sharded=0`, or a fanout no peer joined: `sharded=1`), over all of them. */
  readonly preEnqueueSingleNodeFallbackPct: Pct
  readonly avgMatchedGuards: number | null
  readonly timedTests: number
  readonly opaqueTests: number
  readonly timedTestCpuSec: number
}

type PreEnqueuePhaseField = (typeof PRE_ENQUEUE_PHASE_FIELDS)[number]
export interface PhaseQuantiles {
  readonly n: number
  readonly p50: number | null
  readonly p90: number | null
}

export interface MergeTrainHealth {
  /** Distinct landed SHAs over `LANDING_TIMING` lines (a landing is echoed by its gate log and the standing log). */
  readonly landings: number
  readonly avgBranchesPerLanding: number | null
  readonly batchAdaptOutcomes: number
  readonly batchAdaptSplitPct: Pct
  readonly soloFanouts: number
  /** Landed batches with >= 1 timeout-class flake-ledger row on any of their landing SHAs. */
  readonly timeoutFlakeBatches: number
  /** `timeoutFlakeBatches` over the window's distinct landed batches. */
  readonly trainTimeoutFlakePct: Pct
  /** Landed tickets with a usable enqueue-to-land wait (queue file: `enqueuedAt` -> landed `updatedAt`). */
  readonly queueWaitTickets: number
  readonly trainQueueWaitP50Min: number | null
  readonly trainQueueWaitP90Min: number | null
  /** Started gates (every gate runs: verdict reuse is per unit inside it, gate-unit-cache.mts). */
  readonly gates: number
  readonly generatedResetFailures: number
  readonly regenCommits: number | null
  readonly regenCommitSharePct: Pct
  readonly mergeInfraFaults: number
  /** Counted-token lines in merge logs no producer clock dates (window membership unknown): dropped, reported only. */
  readonly unclockedTokenLines: number
  /** Files that keep causing merge conflicts, over the window and the last 7 days. */
  readonly conflictHotspots: ConflictHotspots
}

export interface WarmFarmHealth {
  readonly phaseSeconds: { readonly [phase in WarmFarmPhase]: number | null }
  readonly reseedsRun: number | null
  readonly reseedsSkipped: number | null
  readonly warmFarmReseedSharePct: Pct
  readonly dutyCyclePct: Pct
  readonly idlePct: Pct
}

export const WARM_FARM_PHASES = ['boot', 'reseed', 'replay', 'teardown'] as const
export type WarmFarmPhase = (typeof WARM_FARM_PHASES)[number]

/**
 * A layer is measured (`ok`) or `unavailable`. A measured layer lists its `invalid` metrics (metric -> reason): an
 * invariant broke on one of the inputs the metric is built from, so it is reported, never thresholded. Every reason is
 * short and path-free.
 */
export type Layer<T> =
  | { readonly status: 'ok'; readonly value: T; readonly invalid: InvalidMetrics<T> }
  | { readonly status: 'unavailable'; readonly reason: string }

export type InvalidMetrics<T> = Readonly<Partial<Record<keyof T & string, string>>>

/** Each metric of a layer declares the inputs it is built from (every field, so none is left unattributed). */
export type MetricInputs<T, I extends string> = { readonly [K in keyof T]-?: readonly I[] }

/** A broken invariant and the inputs it implicates: it invalidates only metrics built on one of them. */
export interface Violation<I extends string> {
  readonly inputs: readonly I[]
  readonly reason: string
}

/** Every `*Pct` field (nested objects included) must be `null` or a finite number within 0..100. */
function pctViolations(value: object): string[] {
  const out: string[] = []
  for (const [k, v] of Object.entries(value)) {
    if (typeof v === 'object' && v !== null) out.push(...pctViolations(v))
    else if (k.endsWith('Pct') && v !== null && !(typeof v === 'number' && v >= 0 && v <= 100))
      out.push(`${k}=${String(v)} outside 0..100`)
  }
  return out
}

export type MergeTrainInput =
  | 'mergeLogs'
  | 'mainLandings'
  | 'flakeLedger'
  | 'queueFile'
  | 'mainCommits'

const LOGS = ['mergeLogs'] as const
/** What each merge-train metric is read from (perf-telemetry-digest.mts sources). */
export const MERGE_TRAIN_INPUTS = {
  landings: LOGS,
  avgBranchesPerLanding: ['mainLandings'],
  batchAdaptOutcomes: LOGS,
  batchAdaptSplitPct: LOGS,
  soloFanouts: LOGS,
  timeoutFlakeBatches: ['mainLandings', 'flakeLedger'],
  trainTimeoutFlakePct: ['mainLandings', 'flakeLedger'],
  queueWaitTickets: ['queueFile'],
  trainQueueWaitP50Min: ['queueFile'],
  trainQueueWaitP90Min: ['queueFile'],
  gates: LOGS,
  generatedResetFailures: LOGS,
  regenCommits: ['mainCommits'],
  regenCommitSharePct: ['mainCommits'],
  mergeInfraFaults: LOGS,
  unclockedTokenLines: LOGS,
  conflictHotspots: ['mergeLogs', 'queueFile'],
} as const satisfies MetricInputs<MergeTrainHealth, MergeTrainInput>

/**
 * Merge-train invariants. Each landing fast-forwards `main` to a tip carrying >= 1 first-parent commit, so distinct
 * landings above 2x the window's first-parent commits (floor 1) mean merge-log lines from outside the window are
 * counted (git history is the reference, so only the merge logs are implicated). `firstParentCommits: null` (no git)
 * skips only that check. Unclocked lines are never counted, so their count (`unclockedTokenLines`) breaks nothing.
 */
export function mergeTrainViolations(
  h: MergeTrainHealth,
  firstParentCommits: number | null,
): Violation<MergeTrainInput>[] {
  const out: Violation<MergeTrainInput>[] = []
  for (const k of Object.keys(MERGE_TRAIN_INPUTS) as (keyof MergeTrainHealth)[])
    for (const reason of pctViolations({ [k]: h[k] }))
      out.push({ inputs: MERGE_TRAIN_INPUTS[k], reason })
  if (firstParentCommits !== null && h.landings > 2 * Math.max(firstParentCommits, 1))
    out.push({
      inputs: LOGS,
      reason: `landings=${h.landings} > 2x first-parent main commits=${firstParentCommits}`,
    })
  return out
}

/** The metrics built on an input some violation implicates, each with the joined reasons that hit it. */
function invalidMetrics<T, I extends string>(
  inputs: MetricInputs<T, I>,
  violations: readonly Violation<I>[],
): InvalidMetrics<T> {
  const out: Partial<Record<keyof T & string, string>> = {}
  for (const metric of Object.keys(inputs) as (keyof T & string)[]) {
    const on = inputs[metric]
    const why = violations.filter(v => v.inputs.some(i => on.includes(i))).map(v => v.reason)
    if (why.length) out[metric] = why.join('; ')
  }
  return out
}

/** A measured layer with the metrics its `violations` invalidate. */
export const measured = <T, I extends string>(
  value: T,
  inputs: MetricInputs<T, I>,
  violations: readonly Violation<I>[],
): Layer<T> => ({ status: 'ok', value, invalid: invalidMetrics(inputs, violations) })

/** A single-input layer (one source feeds every metric): any violation invalidates all of its metrics. */
export function measuredSingle<T extends object>(value: T): Layer<T> {
  const why = pctViolations(value).join('; ')
  const invalid: Partial<Record<keyof T & string, string>> = {}
  if (why) for (const k of Object.keys(value) as (keyof T & string)[]) invalid[k] = why
  return { status: 'ok', value, invalid }
}

/** A metric's value for the breach evaluator: `null` when its layer is unavailable or the metric is invalid. */
export function validMetric<T, K extends keyof T & string>(layer: Layer<T>, key: K): T[K] | null {
  if (layer.status === 'unavailable' || layer.invalid[key] !== undefined) return null
  return layer.value[key]
}

export const pct = (num: number, den: number): Pct =>
  den > 0 ? Math.round((num / den) * 1000) / 10 : null

/** Nearest-rank quantile of a sample (`null` on an empty sample). */
export function quantile(values: readonly number[], q: number): number | null {
  if (!values.length) return null
  const sorted = [...values].sort((a, b) => a - b)
  return sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil(q * sorted.length) - 1))] ?? null
}

const DONE_HEAD_RE = atLineStart(esc(DISPATCH_DONE_MARKER), ' ')
const DONE_RE = atLineStart(
  esc(DISPATCH_DONE_MARKER),
  ' status=(\\S+) exit=(\\d+)\\b.*? mode=(\\S+).*? dur=(?:(\\d+)m)?(\\d+)s\\b',
)

const lastDoneLine = (text: string): string | undefined =>
  text
    .split('\n')
    .filter(l => DONE_HEAD_RE.test(l))
    .at(-1)

/** The recorded cost and mode of each finished worker (one per dispatch log). */
function workerCosts(texts: readonly string[]): { mode: string | undefined; cost: WorkerCost }[] {
  return texts.flatMap(text => {
    const done = lastDoneLine(text)
    const cost = done === undefined ? null : parseWorkerCost(done)
    return done === undefined || cost === null ? [] : [{ mode: DONE_RE.exec(done)?.[3], cost }]
  })
}

const known = (values: readonly (number | null)[]): number[] => values.filter(v => v !== null)
const sumKnown = (values: readonly (number | null)[]): number | null =>
  known(values).reduce<number | null>((a, b) => (a ?? 0) + b, null)

/** The per-worker samples behind `selfCheckP50Sec` and `implementCpuP50Sec`. */
export function workerCostSamples(texts: readonly string[]): {
  readonly selfCheckSec: readonly number[]
  readonly implementCpuSec: readonly number[]
} {
  const costs = workerCosts(texts)
  return {
    selfCheckSec: known(costs.map(c => c.cost.selfCheckSec)),
    implementCpuSec: known(costs.map(c => (c.mode === 'implement' ? c.cost.cpuSec : null))),
  }
}

function reduceWorkerCosts(texts: readonly string[]) {
  const costs = workerCosts(texts).map(c => c.cost)
  const { selfCheckSec, implementCpuSec } = workerCostSamples(texts)
  const cpu = known(costs.map(c => c.selfCheckCpuSec))
  return {
    costedWorkers: costs.length,
    selfCheckWorkers: selfCheckSec.length,
    selfCheckRuns: costs.reduce((a, c) => a + c.selfChecks, 0),
    selfCheckNoCostLine: costs.reduce((a, c) => a + c.selfCheckNoCostLine, 0),
    selfCheckP50Sec: quantile(selfCheckSec, 0.5),
    selfCheckP90Sec: quantile(selfCheckSec, 0.9),
    selfCheckCpuP50Sec: quantile(cpu, 0.5),
    selfCheckTestsRun: sumKnown(costs.map(c => c.selfCheckTests)),
    selfCheckTestsDeferred: sumKnown(costs.map(c => c.selfCheckDeferred)),
    implementCpuP50Sec: quantile(implementCpuSec, 0.5),
  }
}

/** One dispatch log = one run-1 attempt; its last `[dispatch-worker] DONE` line is the outcome. */
export function reduceWorkerLogs(texts: readonly string[]): WorkerEfficiency {
  const durations: number[] = []
  const tally = { implement: [0, 0], research: [0, 0] } as Record<
    'implement' | 'research',
    [number, number]
  >
  let runs = 0
  let safetyStops = 0
  let timeoutExit130 = 0
  let cliErrors = 0
  for (const text of texts) {
    const done = lastDoneLine(text)
    if (/safety_stops[:=] ?[1-9]/.test(text)) safetyStops++
    if (/\bcli_error\b/.test(text)) cliErrors++
    const m = done ? DONE_RE.exec(done) : null
    if (!m) continue
    runs++
    const [, status, exit, mode, min, sec] = m
    if (exit === '130') timeoutExit130++
    durations.push(Number(min ?? 0) * 60 + Number(sec))
    if (mode === 'implement' || mode === 'research') {
      tally[mode][1]++
      if (status === 'clean' && exit === '0') tally[mode][0]++
    }
  }
  return {
    runs,
    implementRuns: tally.implement[1],
    researchRuns: tally.research[1],
    implementRun1PassPct: pct(...tally.implement),
    researchRun1PassPct: pct(...tally.research),
    medianDurationSec: quantile(durations, 0.5),
    p90DurationSec: quantile(durations, 0.9),
    safetyStops,
    timeoutExit130,
    cliErrors,
    ...reduceWorkerCosts(texts),
  }
}

/** `r305-*` merge logs: one log per review; a `TTL_EXPIRED` marker anywhere in it counts as an expiry. */
export function reduceR305Logs(texts: readonly string[]): R305Health {
  const ttlExpired = texts.filter(t => /\bTTL_EXPIRED\b/.test(t)).length
  return { reviews: texts.length, ttlExpired, r305TtlExpiryPct: pct(ttlExpired, texts.length) }
}

/** Every check / fail summary line counts (a skipped check carries no `elapsed_ms`). */
const PRE_RE = atLineStart(
  `(${esc(PRE_ENQUEUE_LINE_TAG.check)}|${esc(PRE_ENQUEUE_LINE_TAG.fail)})`,
  ' (.*)$',
)

/** `elapsed_ms` of every pre-enqueue summary line that carries it. */
export const preEnqueueElapsedMs = (texts: readonly string[]): number[] =>
  texts
    .flatMap(t => t.split('\n'))
    .flatMap(line => /\belapsed_ms=(\d+)/.exec(PRE_RE.exec(line)?.[2] ?? '')?.[1] ?? [])
    .map(Number)

/** One matcher per producer phase field (` setup_ms=` never matches inside ` setup_other_ms=`). */
const PHASE_RES = PRE_ENQUEUE_PHASE_FIELDS.map(
  f => [f, new RegExp(`(?:^| )${esc(f)}_ms=(\\d+)\\b`)] as const,
)

export function reducePreEnqueue(
  texts: readonly string[],
  timings: Readonly<Record<string, number>> | null,
  testFiles: readonly string[],
): PreEnqueueHealth {
  const elapsed = preEnqueueElapsedMs(texts)
  const phases = new Map<PreEnqueuePhaseField, number[]>(PRE_ENQUEUE_PHASE_FIELDS.map(f => [f, []]))
  const guards: number[] = []
  let failures = 0
  let eligible = 0
  let singleNode = 0
  let checks = 0
  for (const line of texts.flatMap(t => t.split('\n'))) {
    const m = PRE_RE.exec(line)
    if (!m) continue
    checks++
    if (m[1] === PRE_ENQUEUE_LINE_TAG.fail) failures++
    const rest = m[2] ?? ''
    for (const [f, re] of PHASE_RES) {
      const v = re.exec(rest)
      if (v) phases.get(f)?.push(Number(v[1]))
    }
    // Only a selection at the producer's shard threshold could shard: a smaller one is one node by design.
    const sharded = /\bsharded=(\d+)/.exec(rest)
    const selected = /\bselected=(\d+)/.exec(rest)
    if (sharded && selected && Number(selected[1]) >= PRE_ENQUEUE_SHARD_THRESHOLD) {
      eligible++
      if (Number(sharded[1]) <= 1) singleNode++
    }
    const g = /\bmatched_guards=(\d+)/.exec(rest)
    if (g) guards.push(Number(g[1]))
  }
  const timed = timings ?? {}
  const cpuMs = Object.values(timed).reduce((a, b) => a + b, 0)
  return {
    checks,
    failures,
    p50ElapsedMs: quantile(elapsed, 0.5),
    p90ElapsedMs: quantile(elapsed, 0.9),
    phaseMs: Object.fromEntries(
      [...phases].map(([f, v]) => [
        f,
        { n: v.length, p50: quantile(v, 0.5), p90: quantile(v, 0.9) },
      ]),
    ) as Record<PreEnqueuePhaseField, PhaseQuantiles>,
    shardEligibleChecks: eligible,
    preEnqueueSingleNodeFallbackPct: pct(singleNode, eligible),
    avgMatchedGuards: guards.length
      ? Math.round((guards.reduce((a, b) => a + b, 0) / guards.length) * 10) / 10
      : null,
    timedTests: Object.keys(timed).length,
    opaqueTests: testFiles.filter(f => !(f in timed)).length,
    timedTestCpuSec: Math.round(cpuMs / 100) / 10,
  }
}

export interface MergeInputs {
  /** In-window merge-log lines (texts), each dated by its producer clock. */
  readonly mergeLogTexts: readonly string[]
  /** Merge-log lines (texts) of files modified in the window that no producer clock dates. */
  readonly unclockedLogTexts: readonly string[]
  /** Each windowed main-landings event: its landing commit `sha` and `batchId ?? sha` (the landed tip). */
  readonly landings: readonly LandingRef[]
  /** SHAs with a timeout-class flake-ledger row (any time: a batch's gate runs before it lands). */
  readonly timeoutFlakeShas: ReadonlySet<string>
  /** Enqueue-to-land wait (ms) of each ticket landed in the window. */
  readonly queueWaitMs: readonly number[]
  /** Windowed `main` commit subjects (null: git unavailable). */
  readonly commitSubjects: readonly string[] | null
  readonly conflictHotspots: ConflictHotspots
}

export interface LandingRef {
  readonly sha: string
  readonly batchId: string
}

/** Distinct landed batches with a timeout flake on any of their SHAs (each event's `sha`, and the `batchId` tip). */
function timeoutFlakeBatchCount(landings: readonly LandingRef[], flakeShas: ReadonlySet<string>) {
  const hit = new Set<string>()
  for (const l of landings) if (flakeShas.has(l.sha) || flakeShas.has(l.batchId)) hit.add(l.batchId)
  return hit.size
}

const minutes = (ms: number | null) => (ms === null ? null : Math.round(ms / 6_000) / 10)

/** A train regen commit: the generated-reset branch-tip commit or an enqueue-autofix bot commit. */
const isRegenCommitSubject = (s: string): boolean =>
  s === GENERATED_RESET_SUBJECT || s.startsWith(`${ENQUEUE_AUTOFIX_SUBJECT}: `)

const BATCH_ADAPT_RE = anywhere(BATCH_ADAPT_TAG, ' outcome=(\\S+)')
const GATE_START_RE = anywhere(GATE_START_TAG, ' label=')
const LANDING_RE = anywhere(LANDING_TIMING_TAG, ' group=')
const SOLO_FANOUT_RE = anywhere(SOLO_FANOUT_TAG, ' batch=')
const GENERATED_RESET_FAILED_RE = anywhere(GENERATED_RESET_FAILED_TAG)
const MERGE_INFRA_FAULT_RE = anywhere(MERGE_INFRA_FAULT_TAG, ' site=')
const LANDING_SHA_RE = anywhere(LANDING_TIMING_TAG, ' group=\\S* sha=(\\S+)')
const COUNTED_RES = [
  BATCH_ADAPT_RE,
  GATE_START_RE,
  LANDING_RE,
  SOLO_FANOUT_RE,
  GENERATED_RESET_FAILED_RE,
  MERGE_INFRA_FAULT_RE,
]

export function reduceMergeTrain(i: MergeInputs): MergeTrainHealth {
  const lines = i.mergeLogTexts.flatMap(t => t.split('\n'))
  const count = (re: RegExp) => lines.filter(l => re.test(l)).length
  const adapt = lines.flatMap(l => BATCH_ADAPT_RE.exec(l)?.[1] ?? [])
  const batches = new Set(i.landings.map(l => l.batchId)).size
  const flakeBatches = timeoutFlakeBatchCount(i.landings, i.timeoutFlakeShas)
  const gates = count(GATE_START_RE)
  const regen = i.commitSubjects?.filter(isRegenCommitSubject).length ?? null
  const landedShas = new Set(
    lines.flatMap(l => (LANDING_RE.test(l) ? [LANDING_SHA_RE.exec(l)?.[1] ?? l] : [])),
  )
  const unclocked = i.unclockedLogTexts.flatMap(t => t.split('\n'))
  return {
    landings: landedShas.size,
    avgBranchesPerLanding: batches ? Math.round((i.landings.length / batches) * 100) / 100 : null,
    batchAdaptOutcomes: adapt.length,
    batchAdaptSplitPct: pct(adapt.filter(o => o === 'split').length, adapt.length),
    soloFanouts: count(SOLO_FANOUT_RE),
    timeoutFlakeBatches: flakeBatches,
    trainTimeoutFlakePct: pct(flakeBatches, batches),
    queueWaitTickets: i.queueWaitMs.length,
    trainQueueWaitP50Min: minutes(quantile(i.queueWaitMs, 0.5)),
    trainQueueWaitP90Min: minutes(quantile(i.queueWaitMs, 0.9)),
    gates,
    generatedResetFailures: count(GENERATED_RESET_FAILED_RE),
    regenCommits: regen,
    regenCommitSharePct:
      regen === null || !i.commitSubjects ? null : pct(regen, i.commitSubjects.length),
    mergeInfraFaults: count(MERGE_INFRA_FAULT_RE),
    unclockedTokenLines: unclocked.filter(l => COUNTED_RES.some(re => re.test(l))).length,
    conflictHotspots: i.conflictHotspots,
  }
}

const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const rec = (v: unknown): Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : {}

/** Reads `phaseSeconds`, `reseedsRun`, `reseedsSkipped`, `dutyCyclePct`, `idlePct` from the rep12 (else legacy) snapshot. */
export function reduceWarmFarm(snapshot: unknown): WarmFarmHealth | null {
  const s = rec(snapshot)
  const phases = rec(s.phaseSeconds)
  const reseedsRun = num(s.reseedsRun)
  const reseedsSkipped = num(s.reseedsSkipped)
  const phaseSeconds = Object.fromEntries(
    WARM_FARM_PHASES.map(p => [p, num(phases[p])]),
  ) as WarmFarmHealth['phaseSeconds']
  const out: WarmFarmHealth = {
    phaseSeconds,
    reseedsRun,
    reseedsSkipped,
    warmFarmReseedSharePct:
      reseedsRun === null || reseedsSkipped === null
        ? null
        : pct(reseedsRun, reseedsRun + reseedsSkipped),
    dutyCyclePct: num(s.dutyCyclePct),
    idlePct: num(s.idlePct),
  }
  const measured = [
    ...Object.values(phaseSeconds),
    reseedsRun,
    reseedsSkipped,
    out.dutyCyclePct,
    out.idlePct,
  ]
  return measured.some(v => v !== null) ? out : null
}

export type Breach = ThresholdBreach | ConflictHotspotBreach | CostBreach

export interface ThresholdBreach {
  readonly metric: (typeof PERF_THRESHOLDS)[number]['metric']
  readonly value: number
  readonly op: '>' | '<'
  readonly threshold: number
}

/** Alert thresholds (SYSTEMATIC-PERF-CADENCE a); a `null` metric never trips. */
export const PERF_THRESHOLDS = [
  { metric: 'preEnqueueSingleNodeFallbackPct', op: '>', threshold: 15 },
  { metric: 'trainTimeoutFlakePct', op: '>', threshold: 15 },
  { metric: 'implementRun1PassPct', op: '<', threshold: 75 },
  { metric: 'r305TtlExpiryPct', op: '>', threshold: 10 },
  { metric: 'warmFarmReseedSharePct', op: '>', threshold: 35 },
  { metric: 'regenCommitSharePct', op: '>', threshold: 5 },
] as const satisfies readonly { metric: string; op: '>' | '<'; threshold: number }[]

/** Every thresholded metric must be supplied (`null` when its layer is unavailable), so an alert is never hollow. */
export type PerfMetrics = Readonly<Record<(typeof PERF_THRESHOLDS)[number]['metric'], Pct>>

/** Threshold breaches, then one breach per conflict-hotspot file (CONFLICT_HOTSPOT_THRESHOLD; null: layer invalid). */
export function evaluateBreaches(
  metrics: PerfMetrics,
  hotspots: ConflictHotspots | null,
): (ThresholdBreach | ConflictHotspotBreach)[] {
  const out: ThresholdBreach[] = []
  for (const t of PERF_THRESHOLDS) {
    const value = metrics[t.metric]
    if (value === null) continue
    if (t.op === '>' ? value > t.threshold : value < t.threshold) out.push({ ...t, value })
  }
  return [...out, ...conflictHotspotBreaches(hotspots)]
}
