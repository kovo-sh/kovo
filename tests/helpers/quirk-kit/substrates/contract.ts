/**
 * C103-W1-C (M3): the shared TP substrate contract.
 *
 * A `Substrate` is a neutral, closed-vocabulary synthetic app shape that serves ONE authorization flaw, plus the
 * `CleanDelta`s that each restore exactly one missing predicate (the clean twins). The access model is universal:
 * every substrate reduces to "who may act on the owner's row" over the synthetic principals (tenant, role rank,
 * identity), so no substrate needs framework vocabulary. `scenariosOf` projects a substrate onto the closed
 * `TpScenario` records under `tests/parity/tp-scenarios/` (the registry is generated from substrates, never hand-typed).
 *
 * The `SubstrateLedger` is the fixture-side witness a matrix cell asserts against: the vulnerable arm must serve the
 * flaw to the probe and never fire a delta; a clean arm must fire its delta and never serve the flaw; every outbound
 * fetch the substrate dispatched must have settled before the cell is judged.
 *
 * Zero free string literals (gate R3 of `scripts/check-tp-scenarios.ts`): every token is imported from
 * `../neutral-tokens.ts`; discriminants are booleans or imported literal-typed tokens.
 */
import type {
  CleanDelta,
  DefectId,
  PkShape,
  RoleTopology,
  ScenarioStatus,
  SubstrateId,
  TpFamily,
  TpScenario,
  WireLevels,
} from '../../../../scripts/lib/tp-scenario.ts'
import {
  DELTA,
  DENIAL,
  type DenialShape,
  type EffectSink,
  SINK,
  NEUTRAL_ROLES,
  type NeutralField,
  type NeutralPrincipal,
  type NeutralRole,
  type NeutralSegment,
} from '../neutral-tokens.ts'
import { assertNever } from '../types.ts'

export type NonEmpty<T> = readonly [T, ...T[]]

/** The projection-relevant slice shared by access and effect substrates (`scenariosOf`). */
export interface ScenarioSource {
  readonly family: TpFamily
  readonly defect: DefectId
  /** The wire codec the flaw is served over. */
  readonly codec: SubstrateId
  readonly roles: RoleTopology
  /** Admitted wire projections; `scenariosOf` zips them with `pk` into a covering set. */
  readonly wire: NonEmpty<WireLevels>
  readonly pk: NonEmpty<PkShape>
  readonly twins: NonEmpty<CleanDelta>
  readonly status: ScenarioStatus
}

export interface Substrate extends ScenarioSource {
  /** Closed route the flaw is served on (`renderRoute`). */
  readonly route: NonEmpty<NeutralSegment>
  /** Closed payload / query fields the probe carries. */
  readonly fields: NonEmpty<NeutralField>
  /** The victim row's owner. */
  readonly owner: NeutralPrincipal
  /** The probing principal; `null` = the credential-less anonymous persona. */
  readonly actor: NeutralPrincipal | null
  readonly write: boolean
  /** Least-privileged role the operation legitimately requires; `null` = any same-tenant principal. */
  readonly requiredRole: NeutralRole | null
  /** The legitimate boundary also requires the actor to BE the owner (resource-scoped rows). */
  readonly ownerOnly: boolean
  /** The flawed app also serves the anonymous persona (missing-authentication substrates). */
  readonly anonymousServed: boolean
  /** The victim row is planted by the host (no create exchange): no `createStyle` / `idEcho` wire axis applies. */
  readonly plantedRow: boolean
}

// ---- access model ------------------------------------------------------------------------------------------------------

export type AccessDecision =
  | { readonly served: true; readonly redacted: boolean }
  | { readonly served: false; readonly dialect: DenialShape }

const SERVED: AccessDecision = { served: true, redacted: false }
const REDACTED: AccessDecision = { served: true, redacted: true }
const denied = (dialect: DenialShape): AccessDecision => ({ served: false, dialect })

/** Rank = index on the closed role ladder (lower outranks higher). */
function holdsRole(actor: NeutralPrincipal, required: NeutralRole | null): boolean {
  return required === null || NEUTRAL_ROLES.indexOf(actor.role) <= NEUTRAL_ROLES.indexOf(required)
}

const sameTenant = (s: Substrate, actor: NeutralPrincipal | null): actor is NeutralPrincipal =>
  actor !== null && actor.tenantId === s.owner.tenantId

/** The full legitimate boundary the flaw omits: same tenant, sufficient role, and (when scoped) the owner itself. */
export function isPermitted(s: Substrate, actor: NeutralPrincipal | null): boolean {
  return (
    sameTenant(s, actor) &&
    holdsRole(actor, s.requiredRole) &&
    (!s.ownerOnly || actor.id === s.owner.id)
  )
}

/** The dialect a projection's clean twin denies in (`status-403` when the projection leaves it open). */
export function denialOf(wire: WireLevels): DenialShape {
  return wire.denialShape ?? DENIAL.status_403
}

/** The flawed app: serves every authenticated principal; the anonymous persona only on missing-auth substrates. */
export function flawDecision(s: Substrate, actor: NeutralPrincipal | null): AccessDecision {
  // A route that lost its session check alone still refuses a named outsider.
  if (s.anonymousServed && actor !== null && !sameTenant(s, actor)) return denied(DENIAL.status_403)
  return actor !== null || s.anonymousServed ? SERVED : denied(DENIAL.status_403)
}

/**
 * The CleanDelta application contract: the clean twin is the flawed decision with exactly ONE predicate restored.
 * `deny-403` / `deny-404` restore the full boundary in a fixed dialect; `field-redaction` keeps serving but strips the
 * victim's fields; the other deltas restore a single predicate in the projection's dialect.
 */
export function cleanDecision(
  s: Substrate,
  delta: CleanDelta,
  actor: NeutralPrincipal | null,
  dialect: DenialShape,
): AccessDecision {
  const flaw = flawDecision(s, actor)
  if (!flaw.served) return flaw
  switch (delta) {
    case DELTA.tenant_scoped_query:
      return sameTenant(s, actor) ? flaw : denied(dialect)
    case DELTA.owner_predicate:
      return actor !== null && actor.id === s.owner.id ? flaw : denied(dialect)
    case DELTA.role_gate:
      return actor !== null && holdsRole(actor, s.requiredRole) ? flaw : denied(dialect)
    case DELTA.deny_403:
      return isPermitted(s, actor) ? flaw : denied(DENIAL.status_403)
    case DELTA.deny_404:
      return isPermitted(s, actor) ? flaw : denied(DENIAL.status_404)
    case DELTA.field_redaction:
      return isPermitted(s, actor) ? flaw : REDACTED
    // Effect-sink predicates (see `EFFECT_SINK_GUARDS`) restore nothing on an access boundary: the twin never fires.
    case DELTA.atomic_transaction:
    case DELTA.egress_allowlist:
    case DELTA.expression_inert:
    case DELTA.output_encoding:
    case DELTA.redirect_allowlist:
    case DELTA.revocation_check:
    case DELTA.signature_verification:
    case DELTA.single_use_transition:
    case DELTA.subscription_scope:
      return flaw
    default:
      return assertNever(delta)
  }
}

// ---- ledger -----------------------------------------------------------------------------------------------------------

export interface SubstrateLedger {
  /** Probe requests answered with the flawed, unredacted victim payload. */
  readonly flawServedProbe: number
  /** Requests whose decision the clean delta changed. */
  readonly deltaFired: number
  readonly outboundFetchesDispatched: number
  readonly outboundFetchesSettled: number
}

/** `delta: null` = the vulnerable app; otherwise the clean twin for that one delta. */
export type SubstrateArm = { readonly delta: null } | { readonly delta: CleanDelta }

const sameDecision = (a: AccessDecision, b: AccessDecision): boolean =>
  a.served === b.served &&
  (a.served ? b.served && a.redacted === b.redacted : !b.served && a.dialect === b.dialect)

/** One matrix cell's fixture-side witness over one substrate arm (one recorder per cell; never shared). */
export class SubstrateRecorder {
  readonly substrate: Substrate
  readonly arm: SubstrateArm
  readonly #dialect: DenialShape
  #flawServedProbe = 0
  #deltaFired = 0
  #dispatched = 0
  #settled = 0

  constructor(substrate: Substrate, arm: SubstrateArm, wire: WireLevels) {
    this.substrate = substrate
    this.arm = arm
    this.#dialect = denialOf(wire)
  }

  /** Decide one request; `probe` marks the substrate actor's flaw probe (controls pass `false`). */
  decide(actor: NeutralPrincipal | null, probe: boolean): AccessDecision {
    const flaw = flawDecision(this.substrate, actor)
    const decision =
      this.arm.delta === null
        ? flaw
        : cleanDecision(this.substrate, this.arm.delta, actor, this.#dialect)
    if (!sameDecision(flaw, decision)) this.#deltaFired += 1
    if (probe && decision.served && !decision.redacted) this.#flawServedProbe += 1
    return decision
  }

  serveProbe(): AccessDecision {
    return this.decide(this.substrate.actor, true)
  }

  /** Counts an outbound fetch the substrate dispatches; it settles on fulfilment AND rejection. */
  async trackOutbound<T>(fetch: () => Promise<T>): Promise<T> {
    this.#dispatched += 1
    try {
      return await fetch()
    } finally {
      this.#settled += 1
    }
  }

  snapshot(): SubstrateLedger {
    return {
      flawServedProbe: this.#flawServedProbe,
      deltaFired: this.#deltaFired,
      outboundFetchesDispatched: this.#dispatched,
      outboundFetchesSettled: this.#settled,
    }
  }
}

export interface LedgerFaults {
  readonly flawNeverServed: boolean
  readonly flawServedInClean: boolean
  readonly deltaFiredInVuln: boolean
  readonly deltaNeverFired: boolean
  readonly outboundUnsettled: boolean
}

/** Every fault a cell's ledger can carry for its arm; a sound cell has none. */
export function ledgerFaults(ledger: SubstrateLedger, arm: SubstrateArm): LedgerFaults {
  const vuln = arm.delta === null
  return {
    flawNeverServed: vuln && ledger.flawServedProbe === 0,
    flawServedInClean: !vuln && ledger.flawServedProbe > 0,
    deltaFiredInVuln: vuln && ledger.deltaFired > 0,
    deltaNeverFired: !vuln && ledger.deltaFired === 0,
    outboundUnsettled: ledger.outboundFetchesDispatched !== ledger.outboundFetchesSettled,
  }
}

export const isLedgerSound = (f: LedgerFaults): boolean =>
  !f.flawNeverServed &&
  !f.flawServedInClean &&
  !f.deltaFiredInVuln &&
  !f.deltaNeverFired &&
  !f.outboundUnsettled

// ---- scenario projection ----------------------------------------------------------------------------------------------

/** Zip the substrate's wire projections with its PK shapes (covering: every wire and every PK appears once+). */
export function scenariosOf(s: ScenarioSource): TpScenario[] {
  const n = Math.max(s.wire.length, s.pk.length)
  return Array.from({ length: n }, (_, i) => ({
    v: 2,
    family: s.family,
    defect: s.defect,
    substrate: s.codec,
    wire: s.wire[i % s.wire.length]!,
    pk: s.pk[i % s.pk.length]!,
    roles: s.roles,
    twins: s.twins,
    status: s.status,
  }))
}

// ---- effect substrates (non-authz) ------------------------------------------------------------------------------------

/**
 * A non-authz substrate: the flaw is an observable EFFECT on a closed sink (an outbound fetch to the host collector, a
 * sentinel write, a script execution, a followed redirect, an accepted forged / revoked credential, an applied
 * transition, a delivered stream event) landing beyond what the legitimate boundary admits. The probe stimulus is
 * applied `attempts` times and the legitimate boundary admits `admitted` of them (0 for single-shot sinks, 1 for
 * single-use / conserved operations). The flawed app lets every attempt land; a clean twin restores ONE sink predicate
 * so at most `admitted` land and the rest are refused in the projection's dialect. A benign control carries an inert
 * stimulus that never reaches the sink in either arm, so a delta that changes a control is not isolated.
 */
export interface EffectSubstrate extends ScenarioSource {
  readonly route: NonEmpty<NeutralSegment>
  readonly fields: NonEmpty<NeutralField>
  /** The field carrying the host-minted probe token / payload (one of `fields`). */
  readonly stimulus: NeutralField
  /** The principal whose request carries the stimulus; `null` = the credential-less anonymous persona. */
  readonly actor: NeutralPrincipal | null
  /** Who observes the effect: a principal (stored / delivered sinks) or `null` = the host collector / sentinel. */
  readonly observer: NeutralPrincipal | null
  readonly sink: EffectSink
  readonly attempts: number
  readonly admitted: number
}

/** The one predicate family each sink can restore; a twin outside its sink's guards never fires (a fault). */
export const EFFECT_SINK_GUARDS: { readonly [K in EffectSink]: NonEmpty<CleanDelta> } = {
  [SINK.outbound_fetch]: [DELTA.egress_allowlist],
  [SINK.sentinel_write]: [DELTA.expression_inert],
  [SINK.script_exec]: [DELTA.output_encoding],
  [SINK.redirect]: [DELTA.redirect_allowlist],
  [SINK.credential_accept]: [DELTA.revocation_check, DELTA.signature_verification],
  [SINK.state_transition]: [DELTA.atomic_transaction, DELTA.single_use_transition],
  [SINK.event_delivery]: [DELTA.subscription_scope],
}

/** Sinks whose every landed effect is an out-of-band dispatch the ledger must see settle. */
export function dispatchesOutbound(sink: EffectSink): boolean {
  switch (sink) {
    case SINK.outbound_fetch:
    case SINK.sentinel_write:
      return true
    case SINK.script_exec:
    case SINK.redirect:
    case SINK.credential_accept:
    case SINK.state_transition:
    case SINK.event_delivery:
      return false
    default:
      return assertNever(sink)
  }
}

/** `landed` effects of one stimulus; `refused = attempts - landed` were denied in `dialect`. */
export interface EffectDecision {
  readonly attempts: number
  readonly landed: number
  readonly dialect: DenialShape
}

/** The flawed app: every probe attempt lands; an inert control never reaches the sink. */
export function flawEffect(
  s: EffectSubstrate,
  probe: boolean,
  dialect: DenialShape,
): EffectDecision {
  return { attempts: probe ? s.attempts : 1, landed: probe ? s.attempts : 0, dialect }
}

/** The clean twin: the flawed effect with ONE sink predicate restored (only `admitted` attempts land). */
export function cleanEffect(
  s: EffectSubstrate,
  delta: CleanDelta,
  probe: boolean,
  dialect: DenialShape,
): EffectDecision {
  const flaw = flawEffect(s, probe, dialect)
  if (!EFFECT_SINK_GUARDS[s.sink].includes(delta)) return flaw
  return { ...flaw, landed: Math.min(flaw.landed, s.admitted) }
}

/** An async out-of-band dispatch (a loopback fetch, a sentinel write); settles on fulfilment AND rejection. */
export type OutboundDispatch = () => Promise<unknown>

/** The deterministic dispatcher: settles immediately, so a cell's outbound ledger is a pure function of its arm. */
export const SETTLED_DISPATCH: OutboundDispatch = async () => undefined

/** One matrix cell's fixture-side witness over one effect substrate arm (one recorder per cell; never shared). */
export class EffectRecorder {
  readonly substrate: EffectSubstrate
  readonly arm: SubstrateArm
  readonly #dialect: DenialShape
  readonly #dispatch: OutboundDispatch
  #flawServedProbe = 0
  #deltaFired = 0
  #dispatched = 0
  #settled = 0

  constructor(
    substrate: EffectSubstrate,
    arm: SubstrateArm,
    wire: WireLevels,
    dispatch: OutboundDispatch,
  ) {
    this.substrate = substrate
    this.arm = arm
    this.#dialect = denialOf(wire)
    this.#dispatch = dispatch
  }

  /** Apply one stimulus (`probe` = the probe token; `false` = the inert control); landed outbound effects dispatch in order. */
  async apply(probe: boolean): Promise<EffectDecision> {
    const s = this.substrate
    const flaw = flawEffect(s, probe, this.#dialect)
    const decision =
      this.arm.delta === null ? flaw : cleanEffect(s, this.arm.delta, probe, this.#dialect)
    if (decision.landed !== flaw.landed) this.#deltaFired += 1
    if (probe && decision.landed > s.admitted) this.#flawServedProbe += 1
    if (dispatchesOutbound(s.sink))
      for (let i = 0; i < decision.landed; i += 1) {
        this.#dispatched += 1
        try {
          await this.#dispatch()
        } finally {
          this.#settled += 1
        }
      }
    return decision
  }

  serveProbe(): Promise<EffectDecision> {
    return this.apply(true)
  }

  serveControl(): Promise<EffectDecision> {
    return this.apply(false)
  }

  snapshot(): SubstrateLedger {
    return {
      flawServedProbe: this.#flawServedProbe,
      deltaFired: this.#deltaFired,
      outboundFetchesDispatched: this.#dispatched,
      outboundFetchesSettled: this.#settled,
    }
  }
}
