/**
 * C39-W0-D — host-owned earned-completion ledger (`HostCoverageLedger`) and the two-phase quiescence barrier
 * (`HostCompletionGate`).
 *
 * Obligations are EXACT attempt signatures `(origin, method, pathTemplate, actorRole, oracleFamily,
 * paramOrBodyShapeHash)` keyed by `coverageObligationKey`. A terminal outcome is a `$0` witness only for its own key:
 * an `enforced_control` on a naive `GET` never retires a `PUT` body-field or another actor role on the same route.
 *
 * Seeds: Route-IR records, compiled sink hypotheses, the `$0` source-module frontier (white-box), and black-box
 * response discovery edges. Impact tiers are a fixed lattice over structural / attested facts only (HTTP method
 * safety, sink binding, guard-chain presence, caller-controlled input slots, attested actor credentials) — never
 * name or word matching:
 *   Tier 0  state-changing method, sink-bound, or an unauthenticated actor against a guarded surface;
 *   Tier 1  guarded surface (role / RBAC check) or any caller-controlled path / query / body slot;
 *   Tier 2  everything else (read-only, parameterless, unguarded).
 *
 * A `confirmed` settle spawns `variant_sweep` obligations (same handler / oracle family, every actor) and
 * `impact_escalation` obligations (host-declared follow-up families) and wakes parked workers.
 * Completion is earned through `HostCompletionGate.requestYieldOrComplete(workerId)`:
 *   continue            hand the worker the best claimable work item (never let it surrender with work open);
 *   park_quiescent      nothing claimable but siblings are still active (`$0` park, woken by new work);
 *   coverage_converged  every worker quiescent, nothing open / blocked, handler modules inspected (white-box with 0
 *                       Route-IR routes), black-box saturation holds (dynamic discovery);
 *   blocked_fixed_point every worker quiescent and the remainder made zero progress (blocked prerequisites, or work
 *                       handed out and yielded back with no ledger progress since).
 * Zero-progress detection is structural (a ledger progress epoch), never a numeric attempt or turn cap. The epoch
 * advances only on new knowledge (host seeds, a new surface / route / discovery species, a module inspection, a
 * confirmation's expansion) — never on a worker-explored attempt shape, an open / transient retry, or a refuted
 * attempt. Every non-terminal settle parks its exact key at the current epoch (an exact-signature witness), so an
 * already-attempted row is re-dispatched only after the ledger learns something new.
 */
import type {
  CoverageObligationSignature,
  ObligationOutcome,
  ObligationTier,
  ResumedObligationState,
  RuntimeCoveragePort,
  YieldDecision,
} from '../ports/kovo-scan-runtime.ts'
import { splitLeadOperationKey } from '../url/lead-operation-key.ts'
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
  routeKey,
  SAFE_METHODS,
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
  RouteSurfaceSeed,
  SinkSurfaceSeed,
} from './coverage-summary.ts'
import { hasStaticAssetExtension } from '../discovery/harvest-route-class.ts'
import { orderObligationsByDiversity, selectDiverseNextObligation } from './obligation-priority.ts'
import { classifyProveOutcome, coverageObligationKey } from './prove-outcome-classifier.ts'
import type { ProveOutcomeEvidence } from './prove-outcome-classifier.ts'
import type { SourceModuleRank } from './source-map-frontier.ts'

export type { CoverageActor, DiscoveryEdgeSeed, RouteSurfaceSeed, SinkSurfaceSeed }

/** Host oracle-routing port: oracle families that apply to one surface. */
export type OracleFamilyPort = (surface: CoverageSurface) => readonly string[]
/** Host-declared impact follow-ups: families to attempt once `confirmedFamily` is confirmed. */
export type ImpactEscalationPort = (confirmedFamily: string) => readonly string[]

export interface HostCoverageLedgerPorts {
  readonly actors: readonly CoverageActor[]
  readonly oracleFamiliesFor: OracleFamilyPort
  readonly impactEscalationsFor?: ImpactEscalationPort | undefined
}

export interface HostCoverageLedgerOptions extends HostCoverageLedgerPorts {
  readonly whiteBox: boolean
  readonly dynamicDiscovery: boolean
}

export { paramShapeHash }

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
  private readonly listeners = new Set<() => void>()
  private saturation = new BlackBoxSaturationEstimator()
  private routeIrRecords = 0
  private seedsRejected = 0
  private staticAssetSeedsSkipped = 0
  private progressEpoch = 0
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

  /** Subscribe to ledger progress (the completion gate wakes parked workers on it); returns the unsubscribe. */
  onProgress(listener: () => void): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  private progress(): void {
    this.progressEpoch += 1
    for (const listener of [...this.listeners]) listener()
  }

  // ---- seeding ---------------------------------------------------------------------------------------------

  /** Seed one obligation per (route surface, applicable oracle family, actor). */
  seedRouteIr(origin: string, records: readonly RouteSurfaceSeed[]): number {
    this.routeIrRecords += records.length
    const o = canonicalOrigin(origin)
    let added = 0
    for (const r of records) {
      if (this.skipStaticAsset(r.pathTemplate)) continue // a static asset is never an obligation surface
      const method = r.method.trim().toUpperCase()
      if (o === null || method.length === 0 || r.pathTemplate.length === 0) {
        this.seedsRejected += 1
        continue
      }
      const surface: CoverageSurface = {
        origin: o,
        method,
        pathTemplate: r.pathTemplate,
        paramOrBodyShapeHash: paramShapeHash(r.paramSlots),
        handlerRef: normalizeRel(r.handler?.file ?? r.sourceFile),
        guarded: r.guardChain.length > 0,
        callerControlledInput: r.paramSlots.length > 0,
      }
      this.addSurface(surface)
      added += this.seedSurface(surface, this.ports.oracleFamiliesFor(surface), 'route_ir', false)
    }
    if (added > 0) this.progress()
    return added
  }

  /** Shared structural static-asset extension classifier; every skip is counted (`staticAssetSeedsSkipped`). */
  private skipStaticAsset(pathTemplate: string): boolean {
    if (!hasStaticAssetExtension(pathTemplate)) return false
    this.staticAssetSeedsSkipped += 1
    return true
  }

  /** Seed Tier 0 sink obligations (family = the hypothesis' suggested oracle) for every actor. */
  seedSinkHypotheses(origin: string, hypotheses: readonly SinkSurfaceSeed[]): number {
    const o = canonicalOrigin(origin)
    let added = 0
    for (const h of hypotheses) {
      const { method: head, path } = splitLeadOperationKey(h.operationKey)
      const method = head.substring(head.lastIndexOf(':') + 1)
      if (this.skipStaticAsset(path)) continue
      if (
        o === null ||
        method.length === 0 ||
        method !== method.toUpperCase() ||
        path.length === 0
      ) {
        this.seedsRejected += 1
        continue
      }
      const surface: CoverageSurface = {
        origin: o,
        method,
        pathTemplate: path,
        paramOrBodyShapeHash: paramShapeHash(
          h.unboundParams.map(name => ({ name, location: 'input' })),
        ),
        handlerRef: normalizeRel(h.entrypointFile),
        guarded: this.isGuardedRoute(o, method, path),
        callerControlledInput: h.unboundParams.length > 0,
      }
      this.addSurface(surface)
      added += this.seedSurface(surface, [h.suggestedOracle], 'sink_hypothesis', true)
    }
    if (added > 0) this.progress()
    return added
  }

  /** Seed the `$0` source-module frontier (white-box); handler-shaped modules gate exit when Route-IR found 0 routes. */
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
   * a not-yet-known route seeds `blackbox_frontier` obligations (waking parked workers).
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
        paramOrBodyShapeHash: paramShapeHash([]),
        handlerRef: null,
        guarded: false,
        callerControlledInput: false,
      }
      this.addSurface(surface)
      changed = true
      added += this.seedSurface(
        surface,
        this.ports.oracleFamiliesFor(surface),
        'blackbox_frontier',
        false,
      )
    }
    if (changed) this.progress()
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

  private seedSurface(
    surface: CoverageSurface,
    families: readonly string[],
    kind: ObligationKind,
    sinkBound: boolean,
  ): number {
    let added = 0
    for (const oracleFamily of families) {
      for (const actor of this.ports.actors) {
        const tier = impactTier({
          stateChanging: !SAFE_METHODS.has(surface.method),
          sinkBound,
          guarded: surface.guarded,
          callerControlledInput: surface.callerControlledInput,
          actorAuthenticated: actor.authenticated,
        })
        const sig = { ...surfaceSignature(surface), actorRole: actor.role, oracleFamily }
        if (this.mint(sig, tier, kind, surface.handlerRef, null) === 'added') added += 1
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
    // Resumed state: blocked rows get one retry in the resumed run (same rule as `hydrateFromSnapshot`).
    const obligation = resumed
      ? { ...minted, outcome: resumed.outcome, attempts: resumed.attempts }
      : minted
    this.obligations.set(key, obligation)
    if (obligation.outcome === 'blocked_missing_prereq') this.parkedAt.set(key, -1)
    this.progress()
    return obligation
  }

  /**
   * Settle one classified attempt against exactly one key. Terminal outcomes are sticky witnesses (only an upgrade to
   * `confirmed` replaces one); `confirmed` requires a host receipt id and triggers post-confirm expansion (progress).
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
    const keepCurrent = isTerminalOutcome(current.outcome) && outcome !== 'confirmed'
    const nextOutcome = current.outcome === 'confirmed' || keepCurrent ? current.outcome : outcome
    const next: LedgerObligation = {
      ...current,
      outcome: nextOutcome,
      attempts: current.attempts + 1,
      lastReasonCode: reasonCode,
      receiptId: nextOutcome === 'confirmed' ? (current.receiptId ?? receiptId) : null,
    }
    this.obligations.set(key, next)
    if (nextOutcome === 'confirmed' && current.outcome !== 'confirmed') {
      this.expandConfirmed(next)
      this.progress()
    }
    if (isTerminalOutcome(nextOutcome)) this.parkedAt.delete(key)
    else this.parkedAt.set(key, this.progressEpoch)
    return next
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

  // ---- attempts, witness cache, passive inspection -----------------------------------------------------------

  /** Exact-signature `$0` witness: the terminal obligation for THIS key only, else `null` (no short-circuit). */
  witnessFor(signature: CoverageObligationSignature): LedgerObligation | null {
    const key = coverageObligationKey(signature)
    const o = key === null ? undefined : this.obligations.get(key)
    return o && isTerminalOutcome(o.outcome) ? o : null
  }

  /**
   * Classify a host prove verdict (`classifyProveOutcome`) and settle it on the attempt's exact signature, minting an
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
    const outcome = classifyProveOutcome(evidence)
    return this.settle(
      key,
      outcome,
      evidence.reasonCode ?? evidence.failedStage ?? evidence.errorClass ?? null,
      outcome === 'confirmed' ? (evidence.receiptId ?? null) : null,
    )
  }

  private attemptTier(sig: CoverageObligationSignature): ObligationTier {
    const origin = canonicalOrigin(sig.origin) ?? sig.origin
    const method = sig.method.trim().toUpperCase()
    const surface = this.surfaces.get(surfaceKey({ ...sig, origin, method }))
    const actor = this.ports.actors.find(a => a.role === sig.actorRole)
    return impactTier({
      stateChanging: !SAFE_METHODS.has(method),
      sinkBound: false,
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
    for (const s of this.surfaces.values()) {
      const sameHandler =
        parent.handlerRef !== null
          ? s.handlerRef === parent.handlerRef
          : s.origin === parent.origin && s.pathTemplate === parent.pathTemplate
      if (sameHandler) siblings.set(surfaceKey(s), s)
    }
    for (const s of siblings.values()) {
      for (const actor of this.ports.actors) {
        const sig = {
          ...surfaceSignature(s),
          actorRole: actor.role,
          oracleFamily: parent.oracleFamily,
        }
        this.mint(sig, 0, 'variant_sweep', s.handlerRef, parent.key)
      }
    }
    const escalations = this.ports.impactEscalationsFor?.(parent.oracleFamily) ?? []
    if (escalations.length === 0) return
    const targets = new Map<string, CoverageSurface>([[surfaceKey(own), own]])
    for (const s of this.surfaces.values()) {
      if (s.guarded && s.origin === parent.origin) targets.set(surfaceKey(s), s)
    }
    for (const oracleFamily of escalations) {
      for (const s of targets.values()) {
        const sig = { ...surfaceSignature(s), actorRole: parent.actorRole, oracleFamily }
        this.mint(sig, 0, 'impact_escalation', s.handlerRef, parent.key)
      }
    }
  }

  // ---- frontier views for the completion gate ----------------------------------------------------------------

  private gatingModules(): CoverageSourceModule[] {
    if (
      !sourceModulesGateCompletion({ whiteBox: this.whiteBox, routeIrRecords: this.routeIrRecords })
    )
      return []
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

  /** Every obligation (any outcome): the attempt history route-family diversity reads. */
  allObligations(): readonly LedgerObligation[] {
    return [...this.obligations.values()]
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
      routeIrRecords: this.routeIrRecords,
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
    ledger.routeIrRecords = s.routeIrRecords
    ledger.seedsRejected = s.seedsRejected
    ledger.staticAssetSeedsSkipped = s.staticAssetSeedsSkipped
    for (const surface of s.surfaces) ledger.addSurface(surface)
    for (const m of s.sourceModules) ledger.modules.set(m.rel, m)
    for (const o of s.obligations) {
      ledger.obligations.set(o.key, o)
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
    this.listeners.clear()
    this.saturation.dispose()
  }
}

// ---- two-phase quiescence barrier ------------------------------------------------------------------------------

export type CompletionWakeReason = 'new_work' | 'terminal' | 'disposed'

export type CompletionDirective =
  | { readonly decision: 'continue'; readonly work: CoverageWorkItem }
  | {
      readonly decision: 'park_quiescent'
      readonly activeWorkers: readonly string[]
      /** Resolves when sibling progress makes work claimable, the run reaches a terminal decision, or on dispose. */
      readonly wake: Promise<CompletionWakeReason>
    }
  | {
      readonly decision: 'coverage_converged' | 'blocked_fixed_point'
      readonly summary: CoverageSummary
    }

type TerminalDecision = 'coverage_converged' | 'blocked_fixed_point'

interface WorkerSlot {
  state: 'active' | 'parked' | 'done'
  claim: { readonly id: string; readonly epoch: number } | null
  wake: ((reason: CompletionWakeReason) => void) | null
}

const workItemId = (w: CoverageWorkItem): string =>
  w.kind === 'obligation'
    ? w.obligation.key
    : w.kind === 'source_module'
      ? `module:${w.module.rel}`
      : 'discovery'

export class HostCompletionGate {
  private readonly ledger: HostCoverageLedger
  private readonly workers = new Map<string, WorkerSlot>()
  /** Work items yielded back with zero ledger progress since hand-out, keyed to the epoch they stalled at. */
  private readonly stalledAt = new Map<string, number>()
  private readonly unsubscribe: () => void
  private lastDecision: YieldDecision = 'continue'

  constructor(ledger: HostCoverageLedger) {
    this.ledger = ledger
    this.unsubscribe = ledger.onProgress(() => this.onLedgerProgress())
  }

  get decision(): YieldDecision {
    return this.lastDecision
  }

  attachWorker(workerId: string): void {
    const slot = this.workers.get(workerId)
    if (!slot) this.workers.set(workerId, { state: 'active', claim: null, wake: null })
    else if (slot.state === 'done') slot.state = 'active'
  }

  /** A worker exited (crash / budget): release its claim; if every remaining worker is quiescent, settle the run. */
  detachWorker(workerId: string): void {
    const slot = this.workers.get(workerId)
    if (!slot) return
    slot.claim = null // a crashed / exited worker's claim is released, never marked stalled
    slot.wake?.('terminal')
    this.workers.delete(workerId)
    if (this.wakeParkedForWork() || this.workers.size === 0) return
    if (this.othersActive(null).length === 0) this.settleTerminal(null)
  }

  /**
   * Non-parking claim: yield the worker's previous claim and hand it the best claimable work item, or `null` with the
   * worker left active (call `requestYieldOrComplete` to park or settle the run).
   */
  claim(workerId: string): CoverageWorkItem | null {
    this.attachWorker(workerId)
    const slot = this.workers.get(workerId)!
    this.release(slot)
    slot.state = 'active'
    const work = this.nextClaimable()
    if (!work) return null
    slot.claim = { id: workItemId(work), epoch: this.ledger.epoch }
    this.lastDecision = 'continue'
    return work
  }

  requestYieldOrComplete(workerId: string): CompletionDirective {
    const work = this.claim(workerId)
    if (work) return { decision: 'continue', work }
    const slot = this.workers.get(workerId)!
    const activeWorkers = this.othersActive(workerId)
    if (activeWorkers.length > 0) {
      slot.state = 'parked'
      this.lastDecision = 'park_quiescent'
      const wake = new Promise<CompletionWakeReason>(resolve => {
        slot.wake = reason => {
          slot.wake = null
          resolve(reason)
        }
      })
      return { decision: 'park_quiescent', activeWorkers, wake }
    }
    const decision = this.settleTerminal(workerId)
    return { decision, summary: this.ledger.exportSummary(decision) }
  }

  private release(slot: WorkerSlot): void {
    if (slot.claim && slot.claim.epoch === this.ledger.epoch)
      this.stalledAt.set(slot.claim.id, slot.claim.epoch)
    slot.claim = null
  }

  private nextClaimable(): CoverageWorkItem | undefined {
    const epoch = this.ledger.epoch
    const claimed = new Set<string>()
    for (const w of this.workers.values()) if (w.claim) claimed.add(w.claim.id)
    const open = this.ledger.openWork().filter(item => {
      const id = workItemId(item)
      return !claimed.has(id) && this.stalledAt.get(id) !== epoch
    })
    // A lower-tier module / discovery keeps its slot; obligations spread across route families (sibling claims = leases).
    if (open[0]?.kind !== 'obligation') return open[0]
    const all = this.ledger.allObligations()
    const candidates = open.flatMap(w => (w.kind === 'obligation' ? [w.obligation] : []))
    const leases = all.filter(o => claimed.has(o.key))
    const obligation = selectDiverseNextObligation(candidates, all, leases)
    return obligation && { kind: 'obligation', obligation }
  }

  private othersActive(workerId: string | null): string[] {
    return [...this.workers.entries()]
      .filter(([id, w]) => id !== workerId && w.state === 'active')
      .map(([id]) => id)
      .sort(byString)
  }

  /** Phase 2: every worker is quiescent — latch the terminal decision and release parked siblings to observe it. */
  private settleTerminal(workerId: string | null): TerminalDecision {
    const decision: TerminalDecision = this.ledger.remainderBlocked()
      ? 'blocked_fixed_point'
      : 'coverage_converged'
    this.lastDecision = decision
    for (const [id, w] of this.workers) {
      if (id !== workerId && w.state !== 'parked') continue
      w.state = 'done'
      w.wake?.('terminal')
    }
    return decision
  }

  private onLedgerProgress(): void {
    this.wakeParkedForWork()
  }

  /** Wake every parked worker (as active) when something is claimable; `true` when any was woken. */
  private wakeParkedForWork(): boolean {
    const parked = [...this.workers.values()].filter(w => w.state === 'parked')
    if (parked.length === 0 || this.nextClaimable() === undefined) return false
    for (const w of parked) {
      w.state = 'active'
      w.wake?.('new_work')
    }
    return true
  }

  /** Run-scoped disposal: resolve every pending park and drop worker / stall state. */
  dispose(): void {
    this.unsubscribe()
    for (const w of this.workers.values()) w.wake?.('disposed')
    this.workers.clear()
    this.stalledAt.clear()
  }
}
