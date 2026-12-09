/**
 * C39-W0-D — plain, JSON-serializable earned-completion coverage summary and the versioned `--resume-run` ledger
 * snapshot, with a fail-closed snapshot validator.
 *
 * Coverage is reported as per-outcome / per-tier counts plus the open frontier, never a composite score. The snapshot
 * carries every obligation (terminal outcomes are the exact-signature `$0` witness cache), every seeded surface, the
 * source-module frontier, and the black-box saturation state. Worker claims, parks, and stall marks are process-local
 * and are deliberately NOT persisted: a resumed run starts with every non-terminal obligation claimable again.
 *
 * Pure, synchronous, zero I/O, zero module-level mutable state.
 */
import { createHash } from 'node:crypto'
import type {
  CoverageObligation,
  CoverageObligationSignature,
  ObligationOutcome,
  ObligationTier,
  OpenFrontierSnapshot,
  RuntimeCoverageSummary,
} from '../ports/kovo-scan-runtime.ts'
import type {
  BlackBoxSaturationSnapshot,
  BlackBoxSaturationStats,
  SaturationEdge,
} from './blackbox-saturation.ts'
import type { SourceModuleRank } from './source-map-frontier.ts'
import { byString, orderObligationsByDiversity, SAFE_METHODS } from './obligation-priority.ts'
import type { FamilyPriorityRanks } from './obligation-priority.ts'
import { coverageObligationKey } from './prove-outcome-classifier.ts'

/** Where an obligation came from (seed source, post-confirm expansion, or an ad-hoc worker attempt signature). */
export type ObligationKind =
  | 'route_ir'
  | 'sink_hypothesis'
  | 'blackbox_frontier'
  | 'variant_sweep'
  | 'impact_escalation'
  | 'attempt'

export interface LedgerObligation extends CoverageObligation {
  readonly kind: ObligationKind
  /** Repo-relative handler / entrypoint file (`null` for black-box surfaces); groups `VARIANT_SWEEP` siblings. */
  readonly handlerRef: string | null
  /** Confirmed obligation key that spawned this `variant_sweep` / `impact_escalation` obligation. */
  readonly parentKey: string | null
}

/** One reachable surface (method + path + param shape on an origin) that obligations are minted against. */
export interface CoverageSurface {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly paramOrBodyShapeHash: string
  readonly handlerRef: string | null
  /** Structural guard present (non-empty Route-IR guard chain). */
  readonly guarded: boolean
  /** Any caller-controlled path / query / body / input slot. */
  readonly callerControlledInput: boolean
}

/** One `$0` source-map module (white-box frontier); `inspected` flips on passive `recordSourceInspection`. */
export interface CoverageSourceModule {
  readonly rel: string
  readonly tier: ObligationTier
  readonly inspected: boolean
}

export interface CoverageLedgerSnapshot {
  readonly version: 1
  readonly whiteBox: boolean
  readonly dynamicDiscovery: boolean
  /** Route-IR records seeded (`0` on a white-box scan gates exit on uninspected handler modules). */
  readonly routeIrRecords: number
  readonly obligations: readonly LedgerObligation[]
  readonly surfaces: readonly CoverageSurface[]
  readonly sourceModules: readonly CoverageSourceModule[]
  readonly saturation: BlackBoxSaturationSnapshot
  /** Seeds dropped because their signature had no valid exact key (fail-closed seeding telemetry). */
  readonly seedsRejected: number
  /** Seeds skipped as static assets by the shared structural extension classifier (exclusion telemetry). */
  readonly staticAssetSeedsSkipped: number
}

export interface CoverageSummary extends RuntimeCoverageSummary {
  readonly sourceModules: {
    readonly total: number
    readonly inspected: number
    /** Uninspected modules, best tier first (the white-box framework-blind-spot frontier). */
    readonly uninspected: readonly CoverageSourceModule[]
    /** Uninspected modules block completion (white-box scan whose Route-IR found zero routes). */
    readonly gatesCompletion: boolean
  }
  readonly expansions: { readonly variantSweep: number; readonly impactEscalation: number }
  readonly blackBox: BlackBoxSaturationStats | null
  readonly seedsRejected: number
  readonly staticAssetSeedsSkipped: number
}

export const OBLIGATION_OUTCOMES: readonly ObligationOutcome[] = [
  'confirmed',
  'enforced_control',
  'not_applicable',
  'blocked_missing_prereq',
  'transient_error',
  'open',
]
const TIERS: readonly ObligationTier[] = [0, 1, 2]
const KINDS: readonly ObligationKind[] = [
  'route_ir',
  'sink_hypothesis',
  'blackbox_frontier',
  'variant_sweep',
  'impact_escalation',
  'attempt',
]

// ---- ledger seed shapes ------------------------------------------------------------------------------------------

/** One attested scan actor: its role label verbatim and whether its session carries a credential. */
export interface CoverageActor {
  readonly role: string
  readonly authenticated: boolean
}

/** Structural subset of `RouteGuardIRRecord` (discovery layer). */
export interface RouteSurfaceSeed {
  readonly method: string
  readonly pathTemplate: string
  readonly sourceFile: string
  readonly guardChain: readonly string[]
  readonly paramSlots: readonly { readonly name: string; readonly location: string }[]
  readonly handler?: { readonly file: string } | undefined
}

/** Structural subset of `CompiledSinkHypothesis` (discovery layer). */
export interface SinkSurfaceSeed {
  /** `[protocol:]METHOD /path[#opId]`. */
  readonly operationKey: string
  readonly entrypointFile: string
  readonly suggestedOracle: string
  readonly unboundParams: readonly string[]
}

/** Structural subset of `ResponseDiscoveryEdge` (black-box response frontier extractor). */
export interface DiscoveryEdgeSeed extends SaturationEdge {
  readonly origin: string | null
  readonly pathTemplate: string | null
  readonly method: string | null
}

// ---- shared ledger primitives (pure keying / tiering over structural facts) ------------------------------------

export { byString, SAFE_METHODS }

export interface ImpactFacts {
  readonly stateChanging: boolean
  readonly sinkBound: boolean
  readonly guarded: boolean
  readonly callerControlledInput: boolean
  readonly actorAuthenticated: boolean
}

export function impactTier(f: ImpactFacts): ObligationTier {
  if (f.stateChanging || f.sinkBound || (f.guarded && !f.actorAuthenticated)) return 0
  if (f.guarded || f.callerControlledInput) return 1
  return 2
}

/** Order-free hash of the parameter / body-field shape (`location:name` pairs, never values). */
export function paramShapeHash(
  slots: readonly { readonly name: string; readonly location: string }[],
): string {
  const shape = [...new Set(slots.map(s => `${s.location}:${s.name}`))].sort()
  return `shape1:${createHash('sha256').update(JSON.stringify(shape)).digest('hex')}`
}

export const canonicalOrigin = (origin: string): string | null => {
  if (!URL.canParse(origin)) return null
  const o = new URL(origin).origin
  return o === 'null' ? null : o
}
export const surfaceKey = (
  s: Pick<CoverageSurface, 'origin' | 'method' | 'pathTemplate' | 'paramOrBodyShapeHash'>,
) => JSON.stringify([s.origin, s.method, s.pathTemplate, s.paramOrBodyShapeHash])
/** The surface part of an obligation signature (actor role and oracle family are added per seed). */
export const surfaceSignature = (
  s: CoverageSurface,
): Omit<CoverageObligationSignature, 'actorRole' | 'oracleFamily'> => ({
  origin: s.origin,
  method: s.method,
  pathTemplate: s.pathTemplate,
  paramOrBodyShapeHash: s.paramOrBodyShapeHash,
})

/** One obligation a confirmation expands into (minted by the ledger in list order). */
export interface ConfirmedExpansionSeed {
  readonly signature: CoverageObligationSignature
  readonly kind: 'variant_sweep' | 'impact_escalation'
  readonly handlerRef: string | null
}

/**
 * Post-confirm expansion of `parent`: `variant_sweep` over its own surface plus every same-handler sibling (same
 * origin + path when the handler is unknown) for every actor, then `impact_escalation` over its own surface plus every
 * guarded same-origin surface for each host-declared follow-up family (`escalations`). Pure; the ledger mints the rows.
 */
export function planConfirmedExpansion(
  parent: LedgerObligation,
  surfaces: Iterable<CoverageSurface>,
  actors: readonly CoverageActor[],
  escalations: readonly string[],
): ConfirmedExpansionSeed[] {
  const own: CoverageSurface = {
    origin: parent.origin,
    method: parent.method,
    pathTemplate: parent.pathTemplate,
    paramOrBodyShapeHash: parent.paramOrBodyShapeHash,
    handlerRef: parent.handlerRef,
    guarded: false,
    callerControlledInput: false,
  }
  const all = [...surfaces]
  const siblings = new Map<string, CoverageSurface>([[surfaceKey(own), own]])
  for (const s of all) {
    const sameHandler =
      parent.handlerRef !== null
        ? s.handlerRef === parent.handlerRef
        : s.origin === parent.origin && s.pathTemplate === parent.pathTemplate
    if (sameHandler) siblings.set(surfaceKey(s), s)
  }
  const out: ConfirmedExpansionSeed[] = []
  for (const s of siblings.values()) {
    for (const actor of actors) {
      const signature = {
        ...surfaceSignature(s),
        actorRole: actor.role,
        oracleFamily: parent.oracleFamily,
      }
      out.push({ signature, kind: 'variant_sweep', handlerRef: s.handlerRef })
    }
  }
  if (escalations.length === 0) return out
  const targets = new Map<string, CoverageSurface>([[surfaceKey(own), own]])
  for (const s of all) if (s.guarded && s.origin === parent.origin) targets.set(surfaceKey(s), s)
  for (const oracleFamily of escalations) {
    for (const s of targets.values()) {
      const signature = { ...surfaceSignature(s), actorRole: parent.actorRole, oracleFamily }
      out.push({ signature, kind: 'impact_escalation', handlerRef: s.handlerRef })
    }
  }
  return out
}

export const routeKey = (origin: string, method: string, pathTemplate: string) =>
  JSON.stringify([origin, method, pathTemplate])
export const normalizeRel = (p: string): string => p.replaceAll('\\', '/').replace(/^(?:\.\/)+/, '')

export function moduleTier(m: SourceModuleRank): ObligationTier {
  if (m.routeRegistrations > 0) return 0
  return m.pathLiteralCalls > 0 || m.walkTier === 0 ? 1 : 2
}

export const isTerminalOutcome = (o: ObligationOutcome): boolean =>
  o === 'confirmed' || o === 'enforced_control' || o === 'not_applicable'

function outcomeCounts(): Record<ObligationOutcome, number> {
  return {
    confirmed: 0,
    enforced_control: 0,
    not_applicable: 0,
    blocked_missing_prereq: 0,
    transient_error: 0,
    open: 0,
  }
}

export interface LedgerFrontier extends OpenFrontierSnapshot {
  readonly pending: readonly LedgerObligation[]
  readonly blocked: readonly LedgerObligation[]
}

/**
 * `open` + `transient_error` are owed an attempt; `blocked_missing_prereq` waits for a prerequisite. Both lists are
 * best tier first and route-family interleaved within a tier (`orderObligationsByDiversity`, model family rank first
 * when `familyPriorityRanks` is non-empty).
 */
export function openFrontierOf(
  obligations: Iterable<LedgerObligation>,
  familyPriorityRanks?: FamilyPriorityRanks,
): LedgerFrontier {
  const all = [...obligations]
  const pending: LedgerObligation[] = []
  const blocked: LedgerObligation[] = []
  for (const o of all) {
    if (o.outcome === 'open' || o.outcome === 'transient_error') pending.push(o)
    else if (o.outcome === 'blocked_missing_prereq') blocked.push(o)
  }
  return {
    pending: orderObligationsByDiversity(pending, all, familyPriorityRanks),
    blocked: orderObligationsByDiversity(blocked, all, familyPriorityRanks),
  }
}

export function summarizeCoverage(
  snapshot: CoverageLedgerSnapshot,
  yieldDecision: RuntimeCoverageSummary['yieldDecision'],
  blackBox: BlackBoxSaturationStats | null,
): CoverageSummary {
  const byOutcome = outcomeCounts()
  const byTier = { 0: outcomeCounts(), 1: outcomeCounts(), 2: outcomeCounts() }
  let variantSweep = 0
  let impactEscalation = 0
  for (const o of snapshot.obligations) {
    byOutcome[o.outcome] += 1
    byTier[o.tier][o.outcome] += 1
    if (o.kind === 'variant_sweep') variantSweep += 1
    else if (o.kind === 'impact_escalation') impactEscalation += 1
  }
  const uninspected = snapshot.sourceModules
    .filter(m => !m.inspected)
    .sort((a, b) => a.tier - b.tier || (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0))
  return {
    obligations: snapshot.obligations.length,
    byOutcome,
    byTier,
    yieldDecision,
    frontier: openFrontierOf(snapshot.obligations),
    sourceModules: {
      total: snapshot.sourceModules.length,
      inspected: snapshot.sourceModules.length - uninspected.length,
      uninspected,
      gatesCompletion: sourceModulesGateCompletion(snapshot),
    },
    expansions: { variantSweep, impactEscalation },
    blackBox,
    seedsRejected: snapshot.seedsRejected,
    staticAssetSeedsSkipped: snapshot.staticAssetSeedsSkipped,
  }
}

/** Framework-blind-spot rule: a white-box scan whose Route-IR found zero routes must inspect its handler modules. */
export const sourceModulesGateCompletion = (
  s: Pick<CoverageLedgerSnapshot, 'whiteBox' | 'routeIrRecords'>,
): boolean => s.whiteBox && s.routeIrRecords === 0

// ---- fail-closed snapshot validation -------------------------------------------------------------------------

function fail(what: string): never {
  throw new Error(`malformed coverage ledger snapshot: ${what}`)
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const str = (v: unknown, what: string): string => (typeof v === 'string' ? v : fail(what))
const strOrNull = (v: unknown, what: string): string | null => (v === null ? null : str(v, what))
const bool = (v: unknown, what: string): boolean => (typeof v === 'boolean' ? v : fail(what))
const count = (v: unknown, what: string): number =>
  typeof v === 'number' && Number.isInteger(v) && v >= 0 ? v : fail(what)
const tierOf = (v: unknown): ObligationTier =>
  TIERS.find(t => t === v) ?? fail('tier must be 0, 1, or 2')
const rows = (v: unknown, what: string): readonly unknown[] => (Array.isArray(v) ? v : fail(what))

function parseObligation(v: unknown): LedgerObligation {
  if (!isRecord(v)) fail('obligation row is not an object')
  const outcome = OBLIGATION_OUTCOMES.find(o => o === v.outcome) ?? fail('unknown outcome')
  const kind = KINDS.find(k => k === v.kind) ?? fail('unknown obligation kind')
  const o: LedgerObligation = {
    key: str(v.key, 'key'),
    origin: str(v.origin, 'origin'),
    method: str(v.method, 'method'),
    pathTemplate: str(v.pathTemplate, 'pathTemplate'),
    actorRole: str(v.actorRole, 'actorRole'),
    oracleFamily: str(v.oracleFamily, 'oracleFamily'),
    paramOrBodyShapeHash: str(v.paramOrBodyShapeHash, 'paramOrBodyShapeHash'),
    tier: tierOf(v.tier),
    outcome,
    attempts: count(v.attempts, 'attempts'),
    lastReasonCode: strOrNull(v.lastReasonCode, 'lastReasonCode'),
    receiptId: strOrNull(v.receiptId, 'receiptId'),
    kind,
    handlerRef: strOrNull(v.handlerRef, 'handlerRef'),
    parentKey: strOrNull(v.parentKey, 'parentKey'),
  }
  // A forged / stale key would let a terminal outcome short-circuit a signature it was never settled on.
  if (coverageObligationKey(o) !== o.key) fail('obligation key does not match its exact signature')
  if ((o.outcome === 'confirmed') !== (o.receiptId !== null && o.receiptId.length > 0)) {
    fail('confirmed obligations (and only those) carry a host receipt id')
  }
  return o
}

function parseSurface(v: unknown): CoverageSurface {
  if (!isRecord(v)) fail('surface row is not an object')
  return {
    origin: str(v.origin, 'surface origin'),
    method: str(v.method, 'surface method'),
    pathTemplate: str(v.pathTemplate, 'surface pathTemplate'),
    paramOrBodyShapeHash: str(v.paramOrBodyShapeHash, 'surface shape hash'),
    handlerRef: strOrNull(v.handlerRef, 'surface handlerRef'),
    guarded: bool(v.guarded, 'surface guarded'),
    callerControlledInput: bool(v.callerControlledInput, 'surface callerControlledInput'),
  }
}

function parseSourceModule(v: unknown): CoverageSourceModule {
  if (!isRecord(v)) fail('source module row is not an object')
  return {
    rel: str(v.rel, 'module rel'),
    tier: tierOf(v.tier),
    inspected: bool(v.inspected, 'module inspected'),
  }
}

/** Row shape only; species / source semantics are re-validated by `BlackBoxSaturationEstimator.fromSnapshot`. */
function parseSaturation(v: unknown): BlackBoxSaturationSnapshot {
  if (!isRecord(v) || v.version !== 1) fail('saturation must be a version-1 snapshot')
  const species = rows(v.species, 'saturation species').map(row => {
    const [name, sources] = Array.isArray(row) ? row : fail('saturation species row')
    return [
      str(name, 'saturation species name'),
      rows(sources, 'saturation sources').map(src => str(src, 'saturation source')),
    ] as const
  })
  return {
    version: 1,
    species,
    replaysIgnored: count(v.replaysIgnored, 'saturation replaysIgnored'),
  }
}

/** Validate an untrusted (JSON-parsed) snapshot; throws on an unknown version or any malformed row. */
export function parseCoverageLedgerSnapshot(input: unknown): CoverageLedgerSnapshot {
  if (!isRecord(input)) fail('not an object')
  if (input.version !== 1) {
    throw new Error(`unsupported coverage ledger snapshot version: ${String(input.version)}`)
  }
  const obligations = rows(input.obligations, 'obligations').map(parseObligation)
  if (new Set(obligations.map(o => o.key)).size !== obligations.length)
    fail('duplicate obligation key')
  return {
    version: 1,
    whiteBox: bool(input.whiteBox, 'whiteBox'),
    dynamicDiscovery: bool(input.dynamicDiscovery, 'dynamicDiscovery'),
    routeIrRecords: count(input.routeIrRecords, 'routeIrRecords'),
    obligations,
    surfaces: rows(input.surfaces, 'surfaces').map(parseSurface),
    sourceModules: rows(input.sourceModules, 'sourceModules').map(parseSourceModule),
    saturation: parseSaturation(input.saturation),
    seedsRejected: count(input.seedsRejected, 'seedsRejected'),
    // Absent in snapshots written before the counter existed (a resumed run starts it at 0).
    staticAssetSeedsSkipped:
      input.staticAssetSeedsSkipped === undefined
        ? 0
        : count(input.staticAssetSeedsSkipped, 'staticAssetSeedsSkipped'),
  }
}
