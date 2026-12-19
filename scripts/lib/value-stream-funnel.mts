/**
 * value-stream-funnel (TOC-SYSTEMS-V2: b): pure full-funnel Drum-Buffer-Rope accounting over Kovo's whole value
 * stream. No I/O; `scripts/value-stream-dbr.mts` loads the snapshot and renders the result.
 *
 * Model: `globalLiveRecall = ceiling × choreography × (discovery × conversion) × resilience × parity`, one factor per
 * non-override stage. A stage's marginal leverage is the global recall gained by closing its headroom, per unit of
 * effort: `(Π_{j≠i} r_j) × (1 − r_i) / effort_i` (the partial derivative `∂R/∂r_i` times the headroom `1 − r_i`).
 * The tightest bottleneck maximises it, so the Drum pivots automatically as rates move. `soundness_ci` is never
 * ranked: any attested FP or a red main overrides every other stage (G1). Unmeasured stages are reported, never
 * guessed, and never ranked.
 */
import type { BacklogItem } from './coord-backlog.mts'

const FUNNEL_STAGES = [
  'soundness_ci',
  'proof_gt_ceiling',
  'host_choreography',
  'agentic_discovery',
  'harness_resilience',
  'parity_regression',
] as const
export type FunnelStage = (typeof FUNNEL_STAGES)[number]
type RankedStage = Exclude<FunnelStage, 'soundness_ci'>

/** coord-backlog tracks feeding each stage; every stage also accepts its own id as a track. */
const STAGE_TRACK_ALIASES: Record<FunnelStage, readonly string[]> = {
  soundness_ci: ['qa', 'infra', 'slow-test'],
  proof_gt_ceiling: ['recall', 'kernel-refactor'],
  host_choreography: ['choreography', 'prove-host'],
  agentic_discovery: ['agentic', 'discovery'],
  harness_resilience: ['harness', 'ops'],
  parity_regression: ['parity', 'c103'],
}
export const stageTracks = (stage: FunnelStage): readonly string[] => [
  stage,
  ...STAGE_TRACK_ALIASES[stage],
]

/** The funnel stage a `value-stream-drum.json` `activeDrum` id names, or null for an id no stage owns. */
export const funnelStageOf = (drumId: string): FunnelStage | null =>
  FUNNEL_STAGES.find(stage => stage === drumId) ?? null
/** coord-backlog tracks that feed a funnel stage (the stage id itself plus its aliases). */
export const funnelStageTracks = stageTracks

const NEXT_PULL_ACTION: Record<FunnelStage, string> = {
  soundness_ci: 'stop the line: land the FP/red-main fix (qa/infra) before any other merge',
  proof_gt_ceiling:
    'cluster Proof-GT misses into recall rows: node scripts/proof-gt-cluster-to-backlog.mts',
  host_choreography:
    'broker the top recoverable arm-reject class as a fail-closed prove-host primitive',
  agentic_discovery: 'replay provable-but-undiscovered findings through agentic navigation prompts',
  harness_resilience:
    'fix the top harness failure class (stalls, provider errors) from wave forensics',
  parity_regression: 'restore failing C103 parity cases before new oracle work',
}

/** The buffer is healthy at this many ready, lease-disjoint drum items (TOC buffer sizing, not a cap). */
const BUFFER_HEALTHY_MIN_ITEMS = 2

export type Measure =
  | { readonly kind: 'measured'; readonly value: number; readonly source: string }
  | { readonly kind: 'unmeasured'; readonly source: string }

export type FunnelBacklogItem = Pick<BacklogItem, 'id' | 'track' | 'priority' | 'status' | 'files'>

export type EffortSource = 'snapshot' | 'uniform'

export interface FunnelSnapshot {
  readonly fpCount: Measure
  readonly mainRed: boolean
  /** Rates in [0,1]; `proofGtCeiling` is `provable / total`. */
  readonly proofGtCeiling: Measure
  readonly recoverableArmRejectShare: Measure
  readonly agenticDiscoveredOfProvable: Measure
  readonly agenticConfirmedOfDiscovered: Measure
  readonly harnessCleanRunRate: Measure
  readonly parityActivePassRate: Measure
  readonly stageEffort: Readonly<Record<FunnelStage, number>>
  readonly effortSource: EffortSource
  readonly backlogItems: readonly FunnelBacklogItem[]
}

export type StageLeverageScore =
  | { readonly kind: 'override' }
  | { readonly kind: 'scored'; readonly value: number }
  | { readonly kind: 'unmeasured' }

export interface StageLeverage {
  readonly stage: FunnelStage
  readonly rate: Measure
  readonly leverage: StageLeverageScore
  readonly nextPullAction: string
}

export type DrumReason =
  | { readonly kind: 'override'; readonly cause: 'fp_count' | 'main_red' }
  | { readonly kind: 'leverage'; readonly value: number }
  | { readonly kind: 'unmeasured_funnel' }

export interface ValueStreamDbr {
  readonly activeDrum: FunnelStage
  readonly drumReason: DrumReason
  /** Product of the measured stage factors; `null` when any factor is unmeasured. */
  readonly globalLiveRecall: number | null
  readonly buffer: {
    readonly readyItemIds: readonly string[]
    readonly count: number
    readonly status: 'healthy' | 'starving'
  }
  readonly rope: {
    readonly priorityTracks: readonly string[]
    readonly deferredTracks: readonly string[]
    readonly mergeLaneHint: 'drum_fast_track' | 'normal'
  }
  readonly stageLeverage: readonly StageLeverage[]
}

const measured = (value: number, source: string): Measure => ({ kind: 'measured', value, source })

function product(a: Measure, b: Measure): Measure {
  if (a.kind === 'unmeasured') return a
  if (b.kind === 'unmeasured') return b
  return measured(a.value * b.value, `${a.source}×${b.source}`)
}

/** Each ranked stage's factor in `globalLiveRecall`. */
function stageFactors(s: FunnelSnapshot): Record<RankedStage, Measure> {
  const choreography: Measure =
    s.recoverableArmRejectShare.kind === 'measured'
      ? measured(1 - s.recoverableArmRejectShare.value, s.recoverableArmRejectShare.source)
      : s.recoverableArmRejectShare
  return {
    proof_gt_ceiling: s.proofGtCeiling,
    host_choreography: choreography,
    agentic_discovery: product(s.agenticDiscoveredOfProvable, s.agenticConfirmedOfDiscovered),
    harness_resilience: s.harnessCleanRunRate,
    parity_regression: s.parityActivePassRate,
  }
}

const RANKED: readonly RankedStage[] = FUNNEL_STAGES.filter(
  (st): st is RankedStage => st !== 'soundness_ci',
)

const pathsMeet = (a: string, b: string): boolean =>
  a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`)
const PRIORITY_ORDER: Record<FunnelBacklogItem['priority'], number> = { p0: 0, p1: 1, p2: 2, p3: 3 }

/** Open drum items, priority-ordered, greedily kept when disjoint from in-flight leases and each other. */
/** The drum's ready buffer: open drum-track rows, priority-ordered, lease-disjoint from claims and each other. */
export function readyDrumBuffer(items: readonly FunnelBacklogItem[], drum: FunnelStage): string[] {
  const tracks = new Set(stageTracks(drum))
  const held: string[] = items.filter(i => i.status === 'claimed').flatMap(i => i.files)
  const ready: string[] = []
  const candidates = items
    .filter(i => i.status === 'open' && tracks.has(i.track))
    .sort(
      (a, b) => PRIORITY_ORDER[a.priority] - PRIORITY_ORDER[b.priority] || a.id.localeCompare(b.id),
    )
  for (const item of candidates) {
    if (item.files.some(f => held.some(h => pathsMeet(f, h)))) continue
    ready.push(item.id)
    held.push(...item.files)
  }
  return ready
}

function overrideCause(s: FunnelSnapshot): 'fp_count' | 'main_red' | null {
  if (s.fpCount.kind === 'measured' && s.fpCount.value > 0) return 'fp_count'
  return s.mainRed ? 'main_red' : null
}

/**
 * The `<gate state>/value-stream-drum.json` document the merge train's drum lane reads (merge-train-drum.mts
 * `readActiveDrum`): `{ version: 1, activeDrum, updatedAt }`. An unmeasured funnel publishes `activeDrum: null` (no
 * drum lane) instead of its `soundness_ci` fallback: the merge train only fast-tracks a measured or override drum.
 */
export function drumStateDoc(
  dbr: ValueStreamDbr,
  updatedAt: string,
): { readonly version: 1; readonly activeDrum: FunnelStage | null; readonly updatedAt: string } {
  const activeDrum = dbr.drumReason.kind === 'unmeasured_funnel' ? null : dbr.activeDrum
  return { version: 1, activeDrum, updatedAt }
}

export function computeValueStreamDbr(s: FunnelSnapshot): ValueStreamDbr {
  const factors = stageFactors(s)
  const cause = overrideCause(s)
  const scored = RANKED.map(stage => {
    const f = factors[stage]
    if (f.kind === 'unmeasured') return { stage, value: null }
    const others = RANKED.filter(o => o !== stage).map(o => factors[o])
    // An unmeasured co-factor is unknown, not 1: rank on the measured part (it scales every stage alike).
    const rest = others.reduce((acc, m) => (m.kind === 'measured' ? acc * m.value : acc), 1)
    return { stage, value: (rest * (1 - f.value)) / s.stageEffort[stage] }
  })
  const best = scored.reduce<{ stage: RankedStage; value: number } | null>(
    (acc, x) =>
      x.value !== null && (acc === null || x.value > acc.value)
        ? { stage: x.stage, value: x.value }
        : acc,
    null,
  )
  const activeDrum: FunnelStage = cause !== null || best === null ? 'soundness_ci' : best.stage
  const drumReason: DrumReason =
    cause !== null
      ? { kind: 'override', cause }
      : best === null
        ? { kind: 'unmeasured_funnel' }
        : { kind: 'leverage', value: best.value }

  const soundnessRate: Measure =
    s.fpCount.kind === 'unmeasured'
      ? s.fpCount
      : measured(cause === null ? 1 : 0, `${s.fpCount.source}+main-red.lock`)
  const rows: StageLeverage[] = [
    {
      stage: 'soundness_ci',
      rate: soundnessRate,
      leverage: cause !== null ? { kind: 'override' } : { kind: 'scored', value: 0 },
      nextPullAction: NEXT_PULL_ACTION.soundness_ci,
    },
    ...scored.map(({ stage, value }): StageLeverage => ({
      stage,
      rate: factors[stage],
      leverage: value === null ? { kind: 'unmeasured' } : { kind: 'scored', value },
      nextPullAction: NEXT_PULL_ACTION[stage],
    })),
  ]
  const rank = (l: StageLeverageScore): number =>
    l.kind === 'override' ? Infinity : l.kind === 'scored' ? l.value : -Infinity
  const stageLeverage = rows
    .map((r, i) => ({ r, i }))
    .sort((a, b) => rank(b.r.leverage) - rank(a.r.leverage) || a.i - b.i)
    .map(x => x.r)

  const allFactors = RANKED.map(st => factors[st])
  const globalLiveRecall = allFactors.every(f => f.kind === 'measured')
    ? allFactors.reduce((acc, f) => acc * (f.kind === 'measured' ? f.value : 1), 1)
    : null

  const readyItemIds = readyDrumBuffer(s.backlogItems, activeDrum)
  const drumTracks = new Set(stageTracks(activeDrum))
  const protectedTracks = new Set(stageTracks('soundness_ci'))
  const deferredTracks = [
    ...new Set(
      s.backlogItems
        .filter(
          i => i.status === 'open' && !drumTracks.has(i.track) && !protectedTracks.has(i.track),
        )
        .map(i => i.track),
    ),
  ].sort()
  const drumInFlight = s.backlogItems.some(i => i.status === 'claimed' && drumTracks.has(i.track))
  return {
    activeDrum,
    drumReason,
    globalLiveRecall,
    buffer: {
      readyItemIds,
      count: readyItemIds.length,
      status: readyItemIds.length < BUFFER_HEALTHY_MIN_ITEMS ? 'starving' : 'healthy',
    },
    rope: {
      priorityTracks: stageTracks(activeDrum),
      deferredTracks,
      mergeLaneHint: activeDrum === 'soundness_ci' || drumInFlight ? 'drum_fast_track' : 'normal',
    },
    stageLeverage,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Decoding: the flat `--input` / flywheel-scoreboard JSON (plain numbers) into the typed snapshot.

export class FunnelInputError extends Error {}

const UNIFORM_STAGE_EFFORT: Readonly<Record<FunnelStage, number>> = Object.fromEntries(
  FUNNEL_STAGES.map(st => [st, 1]),
) as Record<FunnelStage, number>

/** The flat rate fields shared by `--input` and `~/.cache/kovo/flywheel-scoreboard.json`. */
export const FLAT_RATE_FIELDS = [
  'recoverableArmRejectShare',
  'agenticDiscoveredOfProvable',
  'agenticConfirmedOfDiscovered',
  'harnessCleanRunRate',
  'parityActivePassRate',
] as const
export type FlatRateField = (typeof FLAT_RATE_FIELDS)[number]

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** A rate in [0,1]; absent/null is `unmeasured`; anything else fails closed. */
export function decodeRate(doc: Record<string, unknown>, key: string, source: string): Measure {
  const v = doc[key]
  if (v === undefined || v === null) return { kind: 'unmeasured', source }
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 1)
    throw new FunnelInputError(
      `${source}: ${key} must be a rate in [0,1], got ${JSON.stringify(v)}`,
    )
  return measured(v, source)
}

export function decodeCount(doc: Record<string, unknown>, key: string, source: string): Measure {
  const v = doc[key]
  if (v === undefined || v === null) return { kind: 'unmeasured', source }
  if (!Number.isSafeInteger(v) || (v as number) < 0)
    throw new FunnelInputError(
      `${source}: ${key} must be a non-negative integer, got ${JSON.stringify(v)}`,
    )
  return measured(v as number, source)
}

export function decodeStageEffort(
  doc: Record<string, unknown>,
  source: string,
): { stageEffort: Record<FunnelStage, number>; effortSource: EffortSource } {
  const raw = doc.stageEffort
  if (raw === undefined || raw === null)
    return { stageEffort: { ...UNIFORM_STAGE_EFFORT }, effortSource: 'uniform' }
  if (!isObject(raw)) throw new FunnelInputError(`${source}: stageEffort must be an object`)
  const out = { ...UNIFORM_STAGE_EFFORT }
  for (const st of FUNNEL_STAGES) {
    const v = raw[st]
    if (typeof v !== 'number' || !Number.isFinite(v) || v <= 0)
      throw new FunnelInputError(`${source}: stageEffort.${st} must be a positive number`)
    out[st] = v
  }
  return { stageEffort: out, effortSource: 'snapshot' }
}

function decodeBacklogItems(raw: unknown, source: string): FunnelBacklogItem[] {
  if (raw === undefined || raw === null) return []
  if (!Array.isArray(raw)) throw new FunnelInputError(`${source}: backlogItems must be an array`)
  return raw.map((it, i) => {
    const where = `${source}: backlogItems[${i}]`
    if (!isObject(it)) throw new FunnelInputError(`${where} must be an object`)
    const { id, track, priority, status, files } = it
    if (typeof id !== 'string' || typeof track !== 'string')
      throw new FunnelInputError(`${where}: id/track must be strings`)
    if (priority !== 'p0' && priority !== 'p1' && priority !== 'p2' && priority !== 'p3')
      throw new FunnelInputError(`${where}: priority must be p0..p3`)
    if (status !== 'open' && status !== 'claimed' && status !== 'done')
      throw new FunnelInputError(`${where}: status must be open|claimed|done`)
    if (!Array.isArray(files) || !files.every(f => typeof f === 'string'))
      throw new FunnelInputError(`${where}: files must be a string array`)
    return { id, track, priority, status, files: files as string[] }
  })
}

/** The deterministic `--input` snapshot: flat numbers + `backlogItems`, fully self-contained. */
export function decodeFunnelSnapshotInput(raw: unknown, source: string): FunnelSnapshot {
  if (!isObject(raw)) throw new FunnelInputError(`${source}: not a JSON object`)
  if (typeof raw.mainRed !== 'boolean')
    throw new FunnelInputError(`${source}: mainRed must be a boolean`)
  const provable = decodeCount(raw, 'proofGtProvable', source)
  const total = decodeCount(raw, 'proofGtTotal', source)
  let proofGtCeiling: Measure = { kind: 'unmeasured', source }
  if (provable.kind === 'measured' && total.kind === 'measured') {
    if (total.value === 0 || provable.value > total.value)
      throw new FunnelInputError(
        `${source}: need 0 <= proofGtProvable <= proofGtTotal, proofGtTotal > 0`,
      )
    proofGtCeiling = measured(provable.value / total.value, source)
  }
  const rates = Object.fromEntries(
    FLAT_RATE_FIELDS.map(k => [k, decodeRate(raw, k, source)]),
  ) as Record<FlatRateField, Measure>
  return {
    fpCount: decodeCount(raw, 'fpCount', source),
    mainRed: raw.mainRed,
    proofGtCeiling,
    ...rates,
    ...decodeStageEffort(raw, source),
    backlogItems: decodeBacklogItems(raw.backlogItems, source),
  }
}
