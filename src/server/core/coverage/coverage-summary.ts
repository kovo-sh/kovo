/**
 * C39-W0-D — plain, JSON-serializable earned-completion coverage summary and the versioned `--resume-run` ledger
 * snapshot, with a fail-closed snapshot validator.
 *
 * Coverage is reported as per-outcome / per-tier counts plus the open frontier, never a composite score. The snapshot
 * carries every obligation (terminal outcomes are the exact-signature `$0` witness cache), every seeded surface, and
 * the source-module frontier.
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
  ResumedObligationState,
  RuntimeCoverageSummary,
} from '../ports/kovo-scan-runtime.ts'
import { byString } from './obligation-priority.ts'
import { coverageObligationKey } from './prove-outcome-classifier.ts'

/** Where an obligation came from (seed source, post-confirm expansion, or an ad-hoc worker attempt signature). */
export type ObligationKind = 'blackbox_frontier' | 'variant_sweep' | 'attempt'

export interface LedgerObligation extends CoverageObligation {
  readonly kind: ObligationKind
  /** Repo-relative handler / entrypoint file (`null` for black-box surfaces); groups `VARIANT_SWEEP` siblings. */
  readonly handlerRef: string | null
  /** Confirmed obligation key that spawned this `variant_sweep` obligation. */
  readonly parentKey: string | null
}

/** One reachable surface (method + path + param shape on an origin) that obligations are minted against. */
export interface CoverageSurface {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly paramOrBodyShapeHash: string
  readonly handlerRef: string | null
  /** Structural guard present (attested guard chain; carried by resumed snapshot surfaces). */
  readonly guarded: boolean
  /** Any caller-controlled path / query / body / input slot. */
  readonly callerControlledInput: boolean
}

/** One `$0` source-map module (white-box frontier); `inspected` flips on passive `recordSourceInspection`. */
export interface CoverageSourceModule {
  readonly rel: string
  readonly inspected: boolean
}

export interface CoverageLedgerSnapshot {
  readonly version: 1
  readonly whiteBox: boolean
  readonly obligations: readonly LedgerObligation[]
  readonly surfaces: readonly CoverageSurface[]
  readonly sourceModules: readonly CoverageSourceModule[]
  /** Seeds dropped because their signature had no valid exact key (fail-closed seeding telemetry). */
  readonly seedsRejected: number
  /** Seeds skipped as static assets by the shared structural extension classifier (exclusion telemetry). */
  readonly staticAssetSeedsSkipped: number
}

export interface CoverageSummary extends RuntimeCoverageSummary {
  readonly whiteBox: boolean
  readonly sourceModules: {
    readonly total: number
    readonly inspected: number
    /** Uninspected modules, sorted by repo-relative path (the white-box framework-blind-spot frontier). */
    readonly uninspected: readonly CoverageSourceModule[]
    /** Directories (each module's parent, `./` for the repo root) holding >= 1 inspected module. */
    readonly dirsTouched: number
    /** Distinct directories holding the tracked modules. */
    readonly dirsTotal: number
    /** Directories holding tracked modules none of which was inspected, sorted (complete, unclipped). */
    readonly untouchedDirs: readonly string[]
  }
  readonly expansions: { readonly variantSweep: number }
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
const KINDS: readonly ObligationKind[] = ['blackbox_frontier', 'variant_sweep', 'attempt']

// ---- ledger seed shapes ------------------------------------------------------------------------------------------

/** One attested scan actor: its role label verbatim and whether its session carries a credential. */
export interface CoverageActor {
  readonly role: string
  readonly authenticated: boolean
}

/** Structural subset of `ResponseDiscoveryEdge` (black-box response frontier extractor). */
export interface DiscoveryEdgeSeed {
  readonly origin: string | null
  readonly pathTemplate: string | null
  readonly method: string | null
}

// ---- shared ledger primitives (pure keying / tiering over structural facts) ------------------------------------

export { byString }

export interface ImpactFacts {
  readonly stateChanging: boolean
  readonly guarded: boolean
  readonly callerControlledInput: boolean
  readonly actorAuthenticated: boolean
}

export function impactTier(f: ImpactFacts): ObligationTier {
  if (f.stateChanging || (f.guarded && !f.actorAuthenticated)) return 0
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
  readonly kind: 'variant_sweep'
  readonly handlerRef: string | null
}

/**
 * Post-confirm expansion of `parent`: `variant_sweep` over its own surface plus every same-handler sibling (same
 * origin + path when the handler is unknown) for every actor. Pure; the ledger mints the rows.
 */
export function planConfirmedExpansion(
  parent: LedgerObligation,
  surfaces: Iterable<CoverageSurface>,
  actors: readonly CoverageActor[],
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
  const siblings = new Map<string, CoverageSurface>([[surfaceKey(own), own]])
  for (const s of surfaces) {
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
  return out
}

export const routeKey = (origin: string, method: string, pathTemplate: string) =>
  JSON.stringify([origin, method, pathTemplate])
export const normalizeRel = (p: string): string => p.replaceAll('\\', '/').replace(/^(?:\.\/)+/, '')

export const isTerminalOutcome = (o: ObligationOutcome): boolean =>
  o === 'confirmed' || o === 'enforced_control' || o === 'not_applicable'

/**
 * The one resume primitive every `--resume-run` / `budget_paused` path (durable frontier rows, run-cell ledger
 * snapshots) builds a prior obligation's carried state with: owed AND settled outcomes carry over, so a resumed ledger
 * never re-mints settled work as `open`. `null` (fail closed) on an unknown outcome, a malformed attempt count, or a
 * `confirmed` row without its host receipt id.
 */
export function resumedObligationState(
  outcome: string,
  attempts: unknown,
  receiptId: string | null,
): ResumedObligationState | null {
  if (!Number.isSafeInteger(attempts) || (attempts as number) < 0) return null
  const n = attempts as number
  const known = OBLIGATION_OUTCOMES.find(o => o === outcome)
  switch (known) {
    case undefined:
      return null
    case 'confirmed':
      return receiptId === null || receiptId.length === 0
        ? null
        : { outcome: known, attempts: n, receiptId }
    case 'enforced_control':
    case 'not_applicable':
      return { outcome: known, attempts: n }
    case 'open':
    case 'transient_error':
    case 'blocked_missing_prereq':
      return { outcome: known, attempts: n }
  }
}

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

const byTierThenKey = (a: LedgerObligation, b: LedgerObligation): number =>
  a.tier - b.tier || byString(a.key, b.key)

/**
 * `open` + `transient_error` are owed an attempt; `blocked_missing_prereq` waits for a prerequisite. Both lists are
 * sorted by `(tier, key)`.
 */
export function openFrontierOf(obligations: Iterable<LedgerObligation>): LedgerFrontier {
  const pending: LedgerObligation[] = []
  const blocked: LedgerObligation[] = []
  for (const o of obligations) {
    if (o.outcome === 'open' || o.outcome === 'transient_error') pending.push(o)
    else if (o.outcome === 'blocked_missing_prereq') blocked.push(o)
  }
  return { pending: pending.sort(byTierThenKey), blocked: blocked.sort(byTierThenKey) }
}

export function summarizeCoverage(snapshot: CoverageLedgerSnapshot): CoverageSummary {
  const byOutcome = outcomeCounts()
  const byTier = { 0: outcomeCounts(), 1: outcomeCounts(), 2: outcomeCounts() }
  let variantSweep = 0
  for (const o of snapshot.obligations) {
    byOutcome[o.outcome] += 1
    byTier[o.tier][o.outcome] += 1
    if (o.kind === 'variant_sweep') variantSweep += 1
  }
  const uninspected = snapshot.sourceModules
    .filter(m => !m.inspected)
    .sort((a, b) => byString(a.rel, b.rel))
  return {
    obligations: snapshot.obligations.length,
    byOutcome,
    byTier,
    whiteBox: snapshot.whiteBox,
    frontier: openFrontierOf(snapshot.obligations),
    sourceModules: {
      total: snapshot.sourceModules.length,
      inspected: snapshot.sourceModules.length - uninspected.length,
      uninspected,
      dirsTouched: new Set(
        snapshot.sourceModules.filter(m => m.inspected).map(m => sourceDirOf(m.rel)),
      ).size,
      dirsTotal: new Set(snapshot.sourceModules.map(m => sourceDirOf(m.rel))).size,
      untouchedDirs: untouchedDirsOf(
        snapshot.sourceModules.map(m => m.rel),
        snapshot.sourceModules.filter(m => m.inspected).map(m => sourceDirOf(m.rel)),
      ),
    },
    expansions: { variantSweep },
    seedsRejected: snapshot.seedsRejected,
    staticAssetSeedsSkipped: snapshot.staticAssetSeedsSkipped,
  }
}

/** The directory directly holding a repo-relative module (`./` for a repo-root file): the `dirs_touched` unit. */
export function sourceDirOf(rel: string): string {
  const slash = rel.lastIndexOf('/')
  return slash < 0 ? './' : rel.slice(0, slash + 1)
}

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
    inspected: bool(v.inspected, 'module inspected'),
  }
}

/**
 * Validate an untrusted (JSON-parsed) snapshot; throws on an unknown version or any malformed row. Fields older
 * snapshots carried for the removed rankers (module `tier`, `saturation`, `dynamicDiscovery`) are ignored.
 */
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
    obligations,
    surfaces: rows(input.surfaces, 'surfaces').map(parseSurface),
    sourceModules: rows(input.sourceModules, 'sourceModules').map(parseSourceModule),
    seedsRejected: count(input.seedsRejected, 'seedsRejected'),
    // Absent in snapshots written before the counter existed (a resumed run starts it at 0).
    staticAssetSeedsSkipped:
      input.staticAssetSeedsSkipped === undefined
        ? 0
        : count(input.staticAssetSeedsSkipped, 'staticAssetSeedsSkipped'),
  }
}

/** Sorted directories (`sourceDirOf`) of `files` absent from `touched`: the complete untouched-directory set diff. */
export function untouchedDirsOf(files: Iterable<string>, touched: Iterable<string>): string[] {
  const seen = new Set(touched)
  return [...new Set([...files].map(sourceDirOf))].filter(d => !seen.has(d)).sort()
}
