/**
 * C39-W0-D — host-owned earned-completion ledger (`HostCoverageLedger`).
 *
 * Obligations are EXACT attempt signatures `(origin, method, pathTemplate, actorRole, oracleFamily,
 * paramOrBodyShapeHash)` keyed by `coverageObligationKey`. A terminal outcome is a `$0` witness only for its own key:
 * an `enforced_control` on a naive `GET` never retires a `PUT` body-field or another actor role on the same route.
 *
 * Seeds: the `$0` source-module frontier (white-box), black-box response discovery edges, and the wire operations the
 * host captured or discovered (`seedWireOperation`, REST and multiplexed). Advisory declared-spec (OpenAPI) rows are
 * never seeded: no exchange shows the target serves them. A seed knows its operation but not its parameters, so it is
 * keyed on the empty shape (`paramShapeHash([])`): a parameterless attempt settles that exact key, and the first attempt
 * that carries parameters retires the still-unattempted seed (`retireShapelessSeed`), its own exact row then holding the
 * outcome.
 * Impact tiers are a fixed lattice over structural / attested facts only (HTTP method safety, guard-chain presence,
 * caller-controlled input slots, attested actor credentials) — never name or word matching:
 *   Tier 0  state-changing method, or an unauthenticated actor against a guarded surface;
 *   Tier 1  guarded surface (role / RBAC check) or any caller-controlled path / query / body slot;
 *   Tier 2  everything else (read-only, parameterless, unguarded).
 *
 * A `confirmed` settle spawns `variant_sweep` obligations (same handler / oracle family, every actor).
 * `yieldDecision()` reports the run's completion state as if every worker were quiescent:
 *   continue            claimable work remains (obligations, gating source modules, unsaturated discovery);
 *   coverage_converged  nothing open / blocked, handler modules inspected (white-box), black-box saturation holds
 *                       (dynamic discovery);
 *   blocked_fixed_point the remainder made zero progress (blocked prerequisites, or attempted rows parked at the
 *                       current epoch).
 * Zero-progress detection is structural (a ledger progress epoch), never a numeric attempt or turn cap. The epoch
 * advances only on new knowledge (host seeds, a new surface / route / discovery species, a module inspection, a
 * confirmation's expansion) — never on a worker-explored attempt shape, an open / transient retry, or a refuted
 * attempt. Every non-terminal settle parks its exact key at the current epoch (an exact-signature witness), so an
 * already-attempted row is re-dispatched only after the ledger learns something new.
 */
import { isStateChangingMethod } from '../http/method-semantics.ts'
import type {
  CoverageObligationSignature,
  ObligationOutcome,
  ObligationTier,
  ResumedObligationState,
  RuntimeCoveragePort,
  YieldDecision,
} from '../ports/kovo-scan-runtime.ts'
import { BlackBoxSaturationEstimator } from './blackbox-saturation.ts'
import type { BlackBoxSaturationStats } from './blackbox-saturation.ts'
import {
  byString,
  canonicalOrigin,
  impactTier,
  isTerminalOutcome,
  moduleTier,
  normalizeRel,
  openFrontierOf,
  paramShapeHash,
  parseCoverageLedgerSnapshot,
  planConfirmedExpansion,
  routeKey,
  sourceModulesGateCompletion,
  summarizeCoverage,
  surfaceKey,
  surfaceSignature,
} from './coverage-summary.ts'
import type {
  CoverageActor,
  CoverageLedgerSnapshot,
  CoverageSourceModule,
  CoverageSummary,
  CoverageSurface,
  DiscoveryEdgeSeed,
  LedgerFrontier,
  LedgerObligation,
  ObligationKind,
} from './coverage-summary.ts'
import { hasStaticAssetExtension } from '../discovery/harvest-route-class.ts'
import { orderObligationsByDiversity } from './obligation-priority.ts'
import { classifyProveSettlement, coverageObligationKey } from './prove-outcome-classifier.ts'
import type { ProveOutcomeEvidence } from './prove-outcome-classifier.ts'
import type { SourceModuleRank } from './source-map-frontier.ts'

export type { CoverageActor, DiscoveryEdgeSeed }

/** Host oracle-routing port: oracle families that apply to one surface. */
export type OracleFamilyPort = (surface: CoverageSurface) => readonly string[]

export interface HostCoverageLedgerPorts {
  readonly actors: readonly CoverageActor[]
  readonly oracleFamiliesFor: OracleFamilyPort
}

export interface HostCoverageLedgerOptions extends HostCoverageLedgerPorts {
  readonly whiteBox: boolean
  readonly dynamicDiscovery: boolean
}

export { paramShapeHash }

/** Shape of a seed whose parameters are unknown, and of an exchange that carried none. */
const EMPTY_SHAPE = paramShapeHash([])
/** Reason code of a seed retired because a parameterized attempt exercised its operation. */
const SHAPE_BOUND_REASON = 'operation_shape_bound_by_attempt'
/** A seed retired without any attempt of its own: bookkeeping, not a witness, so its first real outcome replaces it. */
const isRetiredSeed = (o: LedgerObligation): boolean =>
  o.outcome === 'not_applicable' && o.lastReasonCode === SHAPE_BOUND_REASON && o.attempts === 0
/** Exact key of the shapeless seed of a signature's operation (same origin, method, path, actor and family). */
const shapelessKey = (sig: CoverageObligationSignature): string | null =>
  coverageObligationKey({ ...sig, paramOrBodyShapeHash: EMPTY_SHAPE })

export type CoverageWorkItem =
  | { readonly kind: 'obligation'; readonly obligation: LedgerObligation }
  | { readonly kind: 'source_module'; readonly module: CoverageSourceModule }
  | { readonly kind: 'discovery_frontier'; readonly saturation: BlackBoxSaturationStats }

export class HostCoverageLedger implements RuntimeCoveragePort {
  private readonly obligations = new Map<string, LedgerObligation>()
  private readonly surfaces = new Map<string, CoverageSurface>()
  private readonly routes = new Set<string>()
  private readonly modules = new Map<string, CoverageSourceModule>()
  /** Epoch at which each non-terminal obligation was last attempted; claimable again once the ledger progresses. */
  private readonly parkedAt = new Map<string, number>()
  private saturation = new BlackBoxSaturationEstimator()
  private seedsRejected = 0
  private staticAssetSeedsSkipped = 0
  private progressEpoch = 0
  /** `shapelessKey` of every operation attempted under any parameter shape: such an operation is never re-seeded. */
  private readonly attemptedOperations = new Set<string>()
  private readonly ports: HostCoverageLedgerPorts
  readonly whiteBox: boolean
  readonly dynamicDiscovery: boolean

  constructor(options: HostCoverageLedgerOptions) {
    this.ports = options
    this.whiteBox = options.whiteBox
    this.dynamicDiscovery = options.dynamicDiscovery
  }

  /** Monotone discovery epoch: bumps on a host-seeded obligation / surface / species, an inspection, or a confirm. */
  get epoch(): number {
    return this.progressEpoch
  }

  private progress(): void {
    this.progressEpoch += 1
  }

  // ---- seeding ---------------------------------------------------------------------------------------------

  /** Shared structural static-asset extension classifier; every skip is counted (`staticAssetSeedsSkipped`). */
  private skipStaticAsset(pathTemplate: string): boolean {
    if (!hasStaticAssetExtension(pathTemplate)) return false
    this.staticAssetSeedsSkipped += 1
    return true
  }

  /** Seed the `$0` source-module frontier (white-box); uninspected handler-shaped modules gate exit. */
  seedSourceModules(modules: readonly SourceModuleRank[]): number {
    let added = 0
    for (const m of modules) {
      const rel = normalizeRel(m.rel)
      if (rel.length === 0 || this.modules.has(rel)) continue
      this.modules.set(rel, { rel, tier: moduleTier(m), inspected: false })
      added += 1
    }
    if (added > 0) this.progress()
    return added
  }

  /**
   * Feed black-box response discovery edges: every edge feeds replay-proof saturation, and every URL-bearing edge on
   * a not-yet-known route seeds `blackbox_frontier` obligations (waking parked workers). Edges are origin-scoped at
   * their one producer (`extractResponseDiscoveryEdges` emits only the responding origin's edges), so off-origin
   * links never mint obligations that no in-scope prove could settle.
   */
  observeDiscoveryEdges(edges: readonly DiscoveryEdgeSeed[]): number {
    let changed = false
    let added = 0
    for (const e of edges) {
      if (this.saturation.observe(e)) changed = true
      if (e.origin === null || !e.pathTemplate || this.skipStaticAsset(e.pathTemplate)) continue
      const o = canonicalOrigin(e.origin)
      const method = (e.method ?? 'GET').trim().toUpperCase()
      if (o === null || method.length === 0) {
        this.seedsRejected += 1
        continue
      }
      if (this.routes.has(routeKey(o, method, e.pathTemplate))) continue
      const surface: CoverageSurface = {
        origin: o,
        method,
        pathTemplate: e.pathTemplate,
        paramOrBodyShapeHash: EMPTY_SHAPE,
        handlerRef: null,
        guarded: false,
        callerControlledInput: false,
      }
      this.addSurface(surface)
      changed = true
      added += this.seedSurface(surface)
    }
    if (changed) this.progress()
    return added
  }

  /**
   * Seed one captured or discovered wire operation (REST or multiplexed) on the empty shape; idempotent, so every surface
   * refresh may replay it. Returns the obligations added (`0` when known, already attempted, or a static asset).
   */
  seedWireOperation(
    op: Pick<CoverageObligationSignature, 'origin' | 'method' | 'pathTemplate'>,
  ): number {
    if (this.skipStaticAsset(op.pathTemplate)) return 0
    const added = this.seedSurface({
      origin: op.origin,
      method: op.method.trim().toUpperCase(),
      pathTemplate: op.pathTemplate,
      paramOrBodyShapeHash: EMPTY_SHAPE,
      handlerRef: null,
      guarded: false,
      callerControlledInput: false,
    })
    if (added > 0) this.progress()
    return added
  }

  private addSurface(surface: CoverageSurface): void {
    const key = surfaceKey(surface)
    if (!this.surfaces.has(key)) this.surfaces.set(key, surface)
    this.routes.add(routeKey(surface.origin, surface.method, surface.pathTemplate))
  }

  private isGuardedRoute(origin: string, method: string, pathTemplate: string): boolean {
    const key = routeKey(origin, method, pathTemplate)
    return [...this.surfaces.values()].some(
      s => s.guarded && routeKey(s.origin, s.method, s.pathTemplate) === key,
    )
  }

  /** One obligation per (structural oracle family, actor) the surface's operation has not been attempted under yet. */
  private seedSurface(surface: CoverageSurface): number {
    let added = 0
    for (const oracleFamily of this.ports.oracleFamiliesFor(surface)) {
      for (const actor of this.ports.actors) {
        const tier = impactTier({
          stateChanging: isStateChangingMethod(surface.method),
          guarded: surface.guarded,
          callerControlledInput: surface.callerControlledInput,
          actorAuthenticated: actor.authenticated,
        })
        const sig = { ...surfaceSignature(surface), actorRole: actor.role, oracleFamily }
        const operation = shapelessKey(sig)
        if (operation !== null && this.attemptedOperations.has(operation)) continue
        if (this.mint(sig, tier, 'blackbox_frontier', surface.handlerRef, null) === 'added')
          added += 1
      }
    }
    return added
  }

  /** Insert-or-promote by exact key (a re-seed only ever raises impact). `rejected` when the signature has no key. */
  private mint(
    sig: CoverageObligationSignature,
    tier: ObligationTier,
    kind: ObligationKind,
    handlerRef: string | null,
    parentKey: string | null,
  ): 'added' | 'existing' | 'rejected' {
    const key = coverageObligationKey(sig)
    if (key === null) {
      this.seedsRejected += 1
      return 'rejected'
    }
    const existing = this.obligations.get(key)
    if (existing) {
      if (tier < existing.tier) this.obligations.set(key, { ...existing, tier })
      return 'existing'
    }
    const origin = canonicalOrigin(sig.origin) ?? sig.origin
    this.obligations.set(key, {
      key,
      origin,
      method: sig.method.trim().toUpperCase(),
      pathTemplate: sig.pathTemplate,
      actorRole: sig.actorRole,
      oracleFamily: sig.oracleFamily,
      paramOrBodyShapeHash: sig.paramOrBodyShapeHash,
      tier,
      outcome: 'open',
      attempts: 0,
      lastReasonCode: null,
      receiptId: null,
      kind,
      handlerRef,
      parentKey,
    })
    return 'added'
  }

  // ---- RuntimeCoveragePort -----------------------------------------------------------------------------------

  /** Idempotent by exact signature key; throws when the signature cannot be keyed (fail closed, never a wildcard). */
  register(
    signature: CoverageObligationSignature,
    tier: ObligationTier,
    resumed?: ResumedObligationState,
  ): LedgerObligation {
    const result = this.mint(signature, tier, 'attempt', null, null)
    const key = coverageObligationKey(signature)
    const minted = key === null ? undefined : this.obligations.get(key)
    if (result === 'rejected' || !minted || key === null)
      throw new Error('coverage obligation signature has no exact key')
    if (result !== 'added') return minted
    // Resumed state: settled rows stay settled witnesses (never re-owed); blocked rows get one retry in the resumed run
    // (same rule as `hydrateFromSnapshot`).
    const obligation = resumed
      ? {
          ...minted,
          outcome: resumed.outcome,
          attempts: resumed.attempts,
          receiptId: resumed.outcome === 'confirmed' ? resumed.receiptId : null,
        }
      : minted
    this.obligations.set(key, obligation)
    this.noteAttempted(obligation)
    if (obligation.outcome === 'blocked_missing_prereq') this.parkedAt.set(key, -1)
    this.progress()
    return obligation
  }

  /**
   * Settle one classified attempt against exactly one key. Terminal outcomes are sticky witnesses (only an upgrade to
   * `confirmed` replaces one; a retired, never-attempted seed is no witness); `confirmed` requires a host receipt id and
   * triggers post-confirm expansion (progress).
   * A non-terminal settle parks the key at the current epoch: it is not re-dispatched until the ledger progresses.
   */
  settle(
    key: string,
    outcome: ObligationOutcome,
    reasonCode: string | null,
    receiptId: string | null,
  ): LedgerObligation {
    const current = this.obligations.get(key)
    if (!current) throw new Error('settle on an unregistered coverage obligation key')
    if (outcome === 'confirmed' && (receiptId === null || receiptId.length === 0)) {
      throw new Error('confirmed coverage outcome requires a host-minted receipt id')
    }
    const keepCurrent =
      isTerminalOutcome(current.outcome) && !isRetiredSeed(current) && outcome !== 'confirmed'
    const nextOutcome = current.outcome === 'confirmed' || keepCurrent ? current.outcome : outcome
    const next: LedgerObligation = {
      ...current,
      outcome: nextOutcome,
      attempts: current.attempts + 1,
      lastReasonCode: reasonCode,
      receiptId: nextOutcome === 'confirmed' ? (current.receiptId ?? receiptId) : null,
    }
    this.obligations.set(key, next)
    this.noteAttempted(next)
    this.retireShapelessSeed(next)
    if (nextOutcome === 'confirmed' && current.outcome !== 'confirmed') {
      this.expandConfirmed(next)
      this.progress()
    }
    if (isTerminalOutcome(nextOutcome)) this.parkedAt.delete(key)
    else this.parkedAt.set(key, this.progressEpoch)
    return next
  }

  private noteAttempted(o: LedgerObligation): void {
    const operation = o.attempts > 0 ? shapelessKey(o) : null
    if (operation !== null) this.attemptedOperations.add(operation)
  }

  /**
   * An attempt with parameters shows the real shape of an operation seeded shapeless: the seed, if never attempted
   * itself, stops being owed (`not_applicable`, zero attempts) and the attempt's own row, open or settled, carries the
   * work. Same actor and oracle family only; an attempted parameterless row keeps its own outcome,
   * and a later parameterless attempt settles the retired seed with its real outcome.
   */
  private retireShapelessSeed(attempted: LedgerObligation): void {
    const key = shapelessKey(attempted)
    const seed = key === null || key === attempted.key ? undefined : this.obligations.get(key)
    if (!seed || seed.attempts > 0 || seed.outcome !== 'open') return
    this.obligations.set(seed.key, {
      ...seed,
      outcome: 'not_applicable',
      lastReasonCode: SHAPE_BOUND_REASON,
    })
  }

  frontier(): LedgerFrontier {
    return openFrontierOf(this.obligations.values())
  }

  /** Gate-agnostic view (as if every worker were quiescent and nothing were stalled). */
  yieldDecision(): YieldDecision {
    if (this.openWork().length > 0) return 'continue'
    return this.remainderBlocked() ? 'blocked_fixed_point' : 'coverage_converged'
  }

  /** Live replay-proof discovery saturation (fed by `observeDiscoveryEdges`), whether or not it gates completion. */
  discoveryStats(): BlackBoxSaturationStats {
    return this.saturation.getStats()
  }

  // ---- attempts, passive inspection -----------------------------------------------------------

  /**
   * Classify a host prove verdict (`classifyProveSettlement`) and settle it on the attempt's exact signature, minting an
   * `attempt` obligation when the worker exercised a signature nothing seeded. A worker-explored shape is not new
   * knowledge: minting it never advances the epoch (it is settled, hence parked, at once). `null` when unkeyable.
   */
  recordProveAttempt(
    signature: CoverageObligationSignature,
    evidence: ProveOutcomeEvidence,
  ): LedgerObligation | null {
    const key = coverageObligationKey(signature)
    if (key === null) {
      this.seedsRejected += 1
      return null
    }
    if (!this.obligations.has(key))
      this.mint(signature, this.attemptTier(signature), 'attempt', null, null)
    const s = classifyProveSettlement(evidence)
    return this.settle(key, s.outcome, s.reasonCode, s.receiptId)
  }

  private attemptTier(sig: CoverageObligationSignature): ObligationTier {
    const origin = canonicalOrigin(sig.origin) ?? sig.origin
    const method = sig.method.trim().toUpperCase()
    const surface = this.surfaces.get(surfaceKey({ ...sig, origin, method }))
    const actor = this.ports.actors.find(a => a.role === sig.actorRole)
    return impactTier({
      stateChanging: isStateChangingMethod(method),
      guarded: surface?.guarded ?? this.isGuardedRoute(origin, method, sig.pathTemplate),
      // An attempt that exercised a shape the host never seeded is caller-controlled input by construction.
      callerControlledInput: surface?.callerControlledInput ?? true,
      actorAuthenticated: actor?.authenticated ?? false,
    })
  }

  /** Passive source-inspection attribution: a worker reading a module marks it inspected (no tool ceremony). */
  recordSourceInspection(filePath: string): boolean {
    const path = normalizeRel(filePath)
    let marked = false
    for (const m of this.modules.values()) {
      if (m.inspected || !(path === m.rel || path.endsWith(`/${m.rel}`))) continue
      this.modules.set(m.rel, { ...m, inspected: true })
      marked = true
    }
    if (marked) this.progress()
    return marked
  }

  // ---- post-confirm expansion --------------------------------------------------------------------------------

  private expandConfirmed(parent: LedgerObligation): void {
    const seeds = planConfirmedExpansion(parent, this.surfaces.values(), this.ports.actors)
    for (const e of seeds) this.mint(e.signature, 0, e.kind, e.handlerRef, parent.key)
  }

  // ---- frontier views for the yield decision ----------------------------------------------------------------

  private gatingModules(): CoverageSourceModule[] {
    if (!sourceModulesGateCompletion({ whiteBox: this.whiteBox })) return []
    return [...this.modules.values()].filter(m => !m.inspected && m.tier < 2)
  }

  private saturationStats(): BlackBoxSaturationStats | null {
    return this.dynamicDiscovery ? this.saturation.getStats() : null
  }

  /**
   * Every claimable work item, best tier first (obligations, route-family interleaved, before modules within a tier),
   * discovery last. Pending / blocked rows already attempted at the current epoch are withheld (no re-dispatch).
   */
  openWork(): readonly CoverageWorkItem[] {
    const f = this.frontier()
    const owed = [...f.pending, ...f.blocked]
    const unparked = owed.filter(o => (this.parkedAt.get(o.key) ?? -1) < this.progressEpoch)
    const obligations = orderObligationsByDiversity(unparked, this.obligations.values())
    const modules = this.gatingModules().sort((a, b) => a.tier - b.tier || byString(a.rel, b.rel))
    const items: CoverageWorkItem[] = []
    let m = 0
    for (const obligation of obligations) {
      while (m < modules.length && modules[m]!.tier < obligation.tier) {
        items.push({ kind: 'source_module', module: modules[m++]! })
      }
      items.push({ kind: 'obligation', obligation })
    }
    for (; m < modules.length; m++) items.push({ kind: 'source_module', module: modules[m]! })
    const saturation = this.saturationStats()
    if (saturation !== null && !saturation.isSaturated)
      items.push({ kind: 'discovery_frontier', saturation })
    return items
  }

  /** Anything still owed (pending, blocked, gating module, unsaturated discovery) when no more work is claimable. */
  remainderBlocked(): boolean {
    const f = this.frontier()
    const saturation = this.saturationStats()
    return (
      f.pending.length > 0 ||
      f.blocked.length > 0 ||
      this.gatingModules().length > 0 ||
      (saturation !== null && !saturation.isSaturated)
    )
  }

  // ---- snapshot / summary / disposal -------------------------------------------------------------------------

  exportSnapshot(): CoverageLedgerSnapshot {
    return {
      version: 1,
      whiteBox: this.whiteBox,
      dynamicDiscovery: this.dynamicDiscovery,
      obligations: [...this.obligations.values()].sort((a, b) => byString(a.key, b.key)),
      surfaces: [...this.surfaces.entries()].sort((a, b) => byString(a[0], b[0])).map(([, s]) => s),
      sourceModules: [...this.modules.values()].sort((a, b) => byString(a.rel, b.rel)),
      saturation: this.saturation.toSnapshot(),
      seedsRejected: this.seedsRejected,
      staticAssetSeedsSkipped: this.staticAssetSeedsSkipped,
    }
  }

  exportSummary(yieldDecision: YieldDecision = this.yieldDecision()): CoverageSummary {
    return summarizeCoverage(this.exportSnapshot(), yieldDecision, this.saturationStats())
  }

  /**
   * Rebuild from an untrusted (`JSON.parse`d) snapshot for `--resume-run`; fails closed on any malformed row or
   * forged key. Worker claims are not persisted; blocked obligations get one retry in the resumed run.
   */
  static hydrateFromSnapshot(
    snapshot: unknown,
    ports: HostCoverageLedgerPorts,
  ): HostCoverageLedger {
    const s = parseCoverageLedgerSnapshot(snapshot)
    const ledger = new HostCoverageLedger({
      ...ports,
      whiteBox: s.whiteBox,
      dynamicDiscovery: s.dynamicDiscovery,
    })
    ledger.saturation = BlackBoxSaturationEstimator.fromSnapshot(s.saturation)
    ledger.seedsRejected = s.seedsRejected
    ledger.staticAssetSeedsSkipped = s.staticAssetSeedsSkipped
    for (const surface of s.surfaces) ledger.addSurface(surface)
    for (const m of s.sourceModules) ledger.modules.set(m.rel, m)
    for (const o of s.obligations) {
      ledger.obligations.set(o.key, o)
      ledger.noteAttempted(o)
      if (o.outcome === 'blocked_missing_prereq') ledger.parkedAt.set(o.key, -1)
    }
    return ledger
  }

  /** Run-scoped disposal of every per-run map, listener, and estimator. */
  dispose(): void {
    this.obligations.clear()
    this.surfaces.clear()
    this.routes.clear()
    this.modules.clear()
    this.parkedAt.clear()
    this.attemptedOperations.clear()
    this.saturation.dispose()
  }
}
