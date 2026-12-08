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
 *
 * Completion is earned through `HostCompletionGate.requestYieldOrComplete(workerId)`:
 *   continue            hand the worker the best claimable work item (never let it surrender with work open);
 *   park_quiescent      nothing claimable but siblings are still active (`$0` park, woken by new work);
 *   coverage_converged  every worker quiescent, nothing open / blocked, handler modules inspected (white-box with 0
 *                       Route-IR routes), black-box saturation holds (dynamic discovery);
 *   blocked_fixed_point every worker quiescent and the remainder made zero progress (blocked prerequisites, or work
 *                       handed out and yielded back with no ledger progress since).
 * Zero-progress detection is structural (a ledger progress epoch), never a numeric attempt or turn cap.
 */
import { createHash } from 'node:crypto'
import type {
  CoverageObligationSignature,
  ObligationOutcome,
  ObligationTier,
  RuntimeCoveragePort,
  YieldDecision,
} from '../ports/kovo-scan-runtime.ts'
import { splitLeadOperationKey } from '../url/lead-operation-key.ts'
import { BlackBoxSaturationEstimator } from './blackbox-saturation.ts'
import type { BlackBoxSaturationStats, SaturationEdge } from './blackbox-saturation.ts'
import {
  compareObligations,
  isTerminalOutcome,
  openFrontierOf,
  parseCoverageLedgerSnapshot,
  sourceModulesGateCompletion,
  summarizeCoverage,
} from './coverage-summary.ts'
import type {
  CoverageLedgerSnapshot,
  CoverageSourceModule,
  CoverageSummary,
  CoverageSurface,
  LedgerFrontier,
  LedgerObligation,
  ObligationKind,
} from './coverage-summary.ts'
import { classifyProveOutcome, coverageObligationKey } from './prove-outcome-classifier.ts'
import type { ProveOutcomeEvidence } from './prove-outcome-classifier.ts'
import type { SourceModuleRank } from './source-map-frontier.ts'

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

export type CoverageWorkItem =
  | { readonly kind: 'obligation'; readonly obligation: LedgerObligation }
  | { readonly kind: 'source_module'; readonly module: CoverageSourceModule }
  | { readonly kind: 'discovery_frontier'; readonly saturation: BlackBoxSaturationStats }

/** RFC 9110 safe methods plus the GraphQL read operation; anything else (incl. `ALL` / `EVENT`) may change state. */
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE', 'QUERY'])

interface ImpactFacts {
  readonly stateChanging: boolean
  readonly sinkBound: boolean
  readonly guarded: boolean
  readonly callerControlledInput: boolean
  readonly actorAuthenticated: boolean
}

function impactTier(f: ImpactFacts): ObligationTier {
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

const canonicalOrigin = (origin: string): string | null => {
  if (!URL.canParse(origin)) return null
  const o = new URL(origin).origin
  return o === 'null' ? null : o
}
const surfaceKey = (
  s: Pick<CoverageSurface, 'origin' | 'method' | 'pathTemplate' | 'paramOrBodyShapeHash'>,
) => JSON.stringify([s.origin, s.method, s.pathTemplate, s.paramOrBodyShapeHash])
const routeKey = (origin: string, method: string, pathTemplate: string) =>
  JSON.stringify([origin, method, pathTemplate])
const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const normalizeRel = (p: string): string => p.replaceAll('\\', '/').replace(/^(?:\.\/)+/, '')

function moduleTier(m: SourceModuleRank): ObligationTier {
  if (m.routeRegistrations > 0) return 0
  return m.pathLiteralCalls > 0 || m.walkTier === 0 ? 1 : 2
}

export class HostCoverageLedger implements RuntimeCoveragePort {
  private readonly obligations = new Map<string, LedgerObligation>()
  private readonly surfaces = new Map<string, CoverageSurface>()
  private readonly routes = new Set<string>()
  private readonly modules = new Map<string, CoverageSourceModule>()
  /** Epoch at which each obligation entered `blocked_missing_prereq`; retryable once the ledger progresses. */
  private readonly blockedAt = new Map<string, number>()
  private readonly listeners = new Set<() => void>()
  private saturation = new BlackBoxSaturationEstimator()
  private routeIrRecords = 0
  private seedsRejected = 0
  private progressEpoch = 0
  private readonly ports: HostCoverageLedgerPorts
  readonly whiteBox: boolean
  readonly dynamicDiscovery: boolean

  constructor(options: HostCoverageLedgerOptions) {
    this.ports = options
    this.whiteBox = options.whiteBox
    this.dynamicDiscovery = options.dynamicDiscovery
  }

  /** Monotone progress epoch: bumps on a new obligation / surface / species, an outcome change, or an inspection. */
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

  /** Seed Tier 0 sink obligations (family = the hypothesis' suggested oracle) for every actor. */
  seedSinkHypotheses(origin: string, hypotheses: readonly SinkSurfaceSeed[]): number {
    const o = canonicalOrigin(origin)
    let added = 0
    for (const h of hypotheses) {
      const { method: head, path } = splitLeadOperationKey(h.operationKey)
      const method = head.substring(head.lastIndexOf(':') + 1)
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
      if (e.origin === null || e.pathTemplate === null || e.pathTemplate.length === 0) continue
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
    for (const s of this.surfaces.values()) {
      if (
        s.guarded &&
        s.origin === origin &&
        s.method === method &&
        s.pathTemplate === pathTemplate
      )
        return true
    }
    return false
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
        const sig = { ...this.signatureOf(surface), actorRole: actor.role, oracleFamily }
        if (this.mint(sig, tier, kind, surface.handlerRef, null) === 'added') added += 1
      }
    }
    return added
  }

  private signatureOf(
    s: CoverageSurface,
  ): Omit<CoverageObligationSignature, 'actorRole' | 'oracleFamily'> {
    return {
      origin: s.origin,
      method: s.method,
      pathTemplate: s.pathTemplate,
      paramOrBodyShapeHash: s.paramOrBodyShapeHash,
    }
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
  register(signature: CoverageObligationSignature, tier: ObligationTier): LedgerObligation {
    const result = this.mint(signature, tier, 'attempt', null, null)
    const key = coverageObligationKey(signature)
    const obligation = key === null ? undefined : this.obligations.get(key)
    if (result === 'rejected' || !obligation)
      throw new Error('coverage obligation signature has no exact key')
    if (result === 'added') this.progress()
    return obligation
  }

  /**
   * Settle one classified attempt against exactly one key. Terminal outcomes are sticky witnesses (only an upgrade to
   * `confirmed` replaces one); `confirmed` requires a host receipt id and triggers post-confirm expansion.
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
    if (nextOutcome === current.outcome) return next
    if (nextOutcome === 'blocked_missing_prereq') this.blockedAt.set(key, this.progressEpoch + 1)
    else this.blockedAt.delete(key)
    if (nextOutcome === 'confirmed') this.expandConfirmed(next)
    this.progress()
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

  // ---- attempts, witness cache, passive inspection -----------------------------------------------------------

  /** Exact-signature `$0` witness: the terminal obligation for THIS key only, else `null` (no short-circuit). */
  witnessFor(signature: CoverageObligationSignature): LedgerObligation | null {
    const key = coverageObligationKey(signature)
    const o = key === null ? undefined : this.obligations.get(key)
    return o && isTerminalOutcome(o.outcome) ? o : null
  }

  /**
   * Classify a host prove verdict (`classifyProveOutcome`) and settle it on the attempt's exact signature, minting an
   * `attempt` obligation when the worker exercised a signature nothing seeded. `null` when the signature has no key.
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
    if (!this.obligations.has(key)) this.register(signature, this.attemptTier(signature))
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
          ...this.signatureOf(s),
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
        const sig = { ...this.signatureOf(s), actorRole: parent.actorRole, oracleFamily }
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

  /** Every claimable work item, best tier first (obligations before modules within a tier), discovery last. */
  openWork(): readonly CoverageWorkItem[] {
    const blockedRetry = [...this.obligations.values()].filter(
      o =>
        o.outcome === 'blocked_missing_prereq' &&
        (this.blockedAt.get(o.key) ?? -1) < this.progressEpoch,
    )
    const obligations = [...this.frontier().pending, ...blockedRetry].sort(compareObligations)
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
      routeIrRecords: this.routeIrRecords,
      obligations: [...this.obligations.values()].sort((a, b) => byString(a.key, b.key)),
      surfaces: [...this.surfaces.entries()].sort((a, b) => byString(a[0], b[0])).map(([, s]) => s),
      sourceModules: [...this.modules.values()].sort((a, b) => byString(a.rel, b.rel)),
      saturation: this.saturation.toSnapshot(),
      seedsRejected: this.seedsRejected,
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
    for (const surface of s.surfaces) ledger.addSurface(surface)
    for (const m of s.sourceModules) ledger.modules.set(m.rel, m)
    for (const o of s.obligations) {
      ledger.obligations.set(o.key, o)
      if (o.outcome === 'blocked_missing_prereq') ledger.blockedAt.set(o.key, -1)
    }
    return ledger
  }

  /** Run-scoped disposal of every per-run map, listener, and estimator. */
  dispose(): void {
    this.obligations.clear()
    this.surfaces.clear()
    this.routes.clear()
    this.modules.clear()
    this.blockedAt.clear()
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

  requestYieldOrComplete(workerId: string): CompletionDirective {
    this.attachWorker(workerId)
    const slot = this.workers.get(workerId)!
    this.release(slot)
    slot.state = 'active'
    const work = this.nextClaimable()
    if (work) {
      slot.claim = { id: workItemId(work), epoch: this.ledger.epoch }
      this.lastDecision = 'continue'
      return { decision: 'continue', work }
    }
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
    return this.ledger.openWork().find(item => {
      const id = workItemId(item)
      return !claimed.has(id) && this.stalledAt.get(id) !== epoch
    })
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
