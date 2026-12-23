/**
 * Host-sealed round facts (`layer: verify`, pure): the read-only projection of a finished proof round that every
 * auto-discovered route row's `canSettle(facts)` reads to decide whether its oracle is a candidate of a universal
 * `kovo-run --prove` (no `<oracle>` token) set settlement (`route-settlement-dispatch.ts` `settleUniversalSet`).
 *
 * Only host-owned facts: the kinds of the round's host mints, the typed witnesses its `kovo.prove({ witness })` calls
 * declared (`prove-prove-api.ts`), the slots bound by `kovo.prove` / `kovo.diff` / `kovo.bind`, and the single bound
 * probe's wire method and persona authentication. A candidate predicate never searches role bindings: every candidate
 * settles the ONE script-marked probe through the untouched kernel, and the set settlement fails closed unless exactly
 * one oracle id confirms.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isNamedTenant, normStr } from '../../kernel/support/tenant-identity.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type {
  ProveMintKind,
  RoundExecutionResult,
  RoundLedgerMintKind,
} from './prove-round-state.ts'
import type { SettleOutcome, SettleSeriesRecord } from './prove-settle-poll.ts'

/**
 * The `kovo.mint(kind)` a composite mint's per-arm ledger entry came from: a composite mint (`mathChallenge`,
 * `booleanPair`, `booleanOperands`) only records its arm plaintexts in `RoundState.mints`, so the round's mint kinds
 * name the script's own mint call through this exhaustive table (a new ledger kind is a `tsc` error until mapped).
 */
const COMPOSITE_MINT_OF_LEDGER_KIND: Readonly<Record<RoundLedgerMintKind, ProveMintKind>> = {
  mathBenign: 'mathChallenge',
  mathTwin: 'mathChallenge',
  booleanBase: 'booleanPair',
  booleanTrue: 'booleanPair',
  booleanFalse: 'booleanPair',
  booleanOperandA: 'booleanOperands',
  booleanOperandEqual: 'booleanOperands',
  booleanOperandUnequal: 'booleanOperands',
}
const compositeMintOf = (kind: string): string | null =>
  Object.hasOwn(COMPOSITE_MINT_OF_LEDGER_KIND, kind)
    ? COMPOSITE_MINT_OF_LEDGER_KIND[kind as RoundLedgerMintKind]
    : null

/**
 * Every typed `kovo.prove({ witness })` kind: a physically distinct transducer or an irreducible clean-twin
 * disambiguator (the C1 / C5 / C80 traps). A family that needs one is never a candidate without it.
 */
export const PROVE_WITNESS_KINDS = [
  'browser_exec',
  'oob_custody',
  'protocol_race',
  'protocol_state',
  'field_scope',
  'handle_squat',
  'identity_binding',
  'secondary_fk',
  'self_grant',
  'timing_dose',
] as const
export type ProveWitnessKind = (typeof PROVE_WITNESS_KINDS)[number]

const WITNESS_KIND_SET: ReadonlySet<string> = new Set(PROVE_WITNESS_KINDS)
export const isProveWitnessKind = (v: unknown): v is ProveWitnessKind =>
  typeof v === 'string' && WITNESS_KIND_SET.has(v)

/**
 * One completed `kovo.prove` call: the recorded exchange id of its probe, of its marked control and setup (`null`: the
 * call marked none), and its declared witness kind.
 */
export interface ProveCallRecord {
  readonly probe: string
  readonly control: string | null
  readonly setup: string | null
  readonly witness:
    | { readonly kind: 'none' }
    | { readonly kind: 'declared'; readonly of: ProveWitnessKind }
}

/** The round's single bound probe (`roleTag === 'probe'`), as a candidate predicate reads it. */
export type SealedProbe =
  | { readonly kind: 'none' }
  | { readonly kind: 'many'; readonly count: number }
  | { readonly kind: 'one'; readonly read: boolean; readonly authenticated: boolean }

/**
 * The recorded arms the round's ONE `kovo.prove` call marked (`none`: zero or several calls), as a candidate predicate
 * reads them: host-recorded exchanges only, never script values.
 */
export type SealedProveArms =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'one'
      readonly setup: RecordedProveExchange | null
      readonly control: RecordedProveExchange | null
      readonly probe: RecordedProveExchange
    }

/**
 * The tenants the round's authenticated actors acted from (each exchange's host-stamped `actorTenant`): `single` when
 * every authenticated exchange of the round was sent from ONE named tenant, `cross` when 2+ named tenants acted,
 * `unknown` when no authenticated exchange was sent or one came from a persona with no named tenant.
 */
export type SealedRoundTenancy = 'single' | 'cross' | 'unknown'

/**
 * One sealed `kovo.settle` series, as a candidate predicate reads it: its host-minted id, its recorded member exchanges
 * in issue order, why it stopped, and whether every member was sent by an authenticated persona (`ownedReads`: a
 * credential-free poll never anchors an owner-side queued job).
 */
export interface SealedSettleSeries {
  readonly seriesId: string
  readonly exchangeIds: readonly string[]
  readonly outcome: SettleOutcome
  readonly ownedReads: boolean
}

export interface SealedRoundFacts {
  /** Kinds of every host mint of the round (`victimCanary`, `mathChallenge`, `browserExecNonce`, ...). */
  readonly mintKinds: ReadonlySet<string>
  /** Completed `kovo.prove` calls (a universal set settlement needs at least one). */
  readonly proveCalls: number
  /** Witness kinds the round's `kovo.prove` calls declared. */
  readonly witnesses: ReadonlySet<ProveWitnessKind>
  /** Every slot bound on a recorded exchange (`probe`, `control`, `beforeRead`, `spoofed`, ...). */
  readonly boundSlots: ReadonlySet<string>
  readonly probe: SealedProbe
  /** The arms of the round's single `kovo.prove` call. */
  readonly arms: SealedProveArms
  readonly tenancy: SealedRoundTenancy
  /** Every `kovo.settle` series of the round, in host order (`RoundState.settleSeries`). */
  readonly settleSeries: readonly SealedSettleSeries[]
}

/** The host state a {@link SealedRoundFacts} is sealed from (a finished round, never script values). */
export interface SealedRoundSource {
  readonly mints: ReadonlyMap<string, { readonly kind: string }>
  readonly oobMints: readonly unknown[]
  readonly browserExecNonces: readonly unknown[]
  readonly exchanges: readonly RecordedProveExchange[]
  readonly proveCalls: readonly ProveCallRecord[]
  readonly settleSeries: readonly SettleSeriesRecord[]
}

export function sealedRoundFactsOf(
  state: SealedRoundSource,
  personas: ReadonlyMap<string, { readonly authenticated: boolean }>,
): SealedRoundFacts {
  const mintKinds = new Set(
    [...state.mints.values()].flatMap(m => [m.kind, compositeMintOf(m.kind) ?? m.kind]),
  )
  if (state.oobMints.length > 0) mintKinds.add('oobCanary')
  if (state.browserExecNonces.length > 0) mintKinds.add('browserExecNonce')
  const witnesses = new Set(
    state.proveCalls.flatMap(c => (c.witness.kind === 'declared' ? [c.witness.of] : [])),
  )
  const boundSlots = new Set(
    state.exchanges.flatMap(e => (e.roleTag === undefined ? [] : [e.roleTag])),
  )
  const probes = state.exchanges.filter(e => e.roleTag === 'probe')
  const probe: SealedProbe =
    probes.length === 0
      ? { kind: 'none' }
      : probes.length > 1
        ? { kind: 'many', count: probes.length }
        : {
            kind: 'one',
            read: isReplaySafeReadMethod(probes[0]!.method),
            // A persona outside the run's configured map (the anonymous persona) carries no credential.
            authenticated: personas.get(probes[0]!.actorPersona)?.authenticated === true,
          }
  return {
    mintKinds,
    proveCalls: state.proveCalls.length,
    witnesses,
    boundSlots,
    probe,
    arms: proveArmsOf(state),
    tenancy: tenancyOf(state.exchanges, personas),
    settleSeries: state.settleSeries.map(series => sealedSeriesOf(series, state, personas)),
  }
}

/** {@link SealedSettleSeries} of one recorded series (a member the round did not record is never owned). */
function sealedSeriesOf(
  series: SettleSeriesRecord,
  state: SealedRoundSource,
  personas: ReadonlyMap<string, { readonly authenticated: boolean }>,
): SealedSettleSeries {
  const members = series.exchangeIds.map(id => state.exchanges.find(e => e.exchangeId === id))
  const ownedReads =
    members.length > 0 &&
    members.every(e => e !== undefined && personas.get(e.actorPersona)?.authenticated === true)
  return Object.freeze({
    seriesId: series.seriesId,
    exchangeIds: series.exchangeIds,
    outcome: series.outcome,
    ownedReads,
  })
}

/** Whether the round sealed at least one `kovo.settle` series every read of which an authenticated persona sent. */
export const ownedSettleSeries = (f: SealedRoundFacts): boolean =>
  f.settleSeries.some(s => s.ownedReads)

/** {@link SealedRoundTenancy} of a round's exchanges (an anonymous / unconfigured persona carries no tenant). */
function tenancyOf(
  exchanges: readonly RecordedProveExchange[],
  personas: ReadonlyMap<string, { readonly authenticated: boolean }>,
): SealedRoundTenancy {
  const authed = exchanges.filter(e => personas.get(e.actorPersona)?.authenticated === true)
  const tenants = authed.map(e => normStr(e.actorTenant))
  const named = new Set(tenants.filter(isNamedTenant))
  if (named.size > 1) return 'cross'
  return named.size === 1 && tenants.every(isNamedTenant) ? 'single' : 'unknown'
}

/** The recorded arms of the round's single `kovo.prove` call (`none`: zero or several calls, or an unrecorded probe). */
function proveArmsOf(state: SealedRoundSource): SealedProveArms {
  const [call, ...rest] = state.proveCalls
  if (call === undefined || rest.length > 0) return { kind: 'none' }
  const byId = (id: string | null): RecordedProveExchange | null =>
    id === null ? null : (state.exchanges.find(e => e.exchangeId === id) ?? null)
  const probe = byId(call.probe)
  if (probe === null) return { kind: 'none' }
  return { kind: 'one', setup: byId(call.setup), control: byId(call.control), probe }
}

/** Whether the round declared no witness (the auto-inferable families' precondition). */
export const unwitnessed = (f: SealedRoundFacts): boolean => f.witnesses.size === 0

/** Whether the round declared exactly this one witness kind (a witness-gated family's precondition). */
export const witnessedOnly = (f: SealedRoundFacts, kind: ProveWitnessKind): boolean =>
  f.witnesses.size === 1 && f.witnesses.has(kind)

export const minted = (f: SealedRoundFacts, ...kinds: readonly string[]): boolean =>
  kinds.some(k => f.mintKinds.has(k))

/**
 * Whether every authenticated exchange of the round acted from ONE named tenant: no foreign-tenant persona acted (so
 * none planted a foreign canary), and a cross-tenant candidate has no foreign owner to settle against.
 */
export const singleTenantRound = (f: SealedRoundFacts): boolean => f.tenancy === 'single'

/** The single bound probe (`null`: none or several, so no candidate can settle it). */
export const singleProbe = (f: SealedRoundFacts): Extract<SealedProbe, { kind: 'one' }> | null =>
  f.probe.kind === 'one' ? f.probe : null

/** One confirming candidate of a universal set settlement: its oracle id and the exchanges its receipt cites. */
export interface OracleCitation {
  readonly oracle: string
  readonly citedExchangeIds: readonly string[]
}

/**
 * How a universal (`kovo-run --prove` without `<oracle>`) round settled: `candidates` are the route rows whose
 * `canSettle(facts)` held, in menu order. Confirmed iff exactly ONE oracle id confirmed (`settled`).
 */
export type UniversalSettlement =
  | { readonly kind: 'settled'; readonly oracle: string; readonly candidates: readonly string[] }
  | {
      readonly kind: 'ambiguous'
      readonly confirming: readonly OracleCitation[]
      readonly candidates: readonly string[]
    }
  | {
      readonly kind: 'unconfirmed'
      readonly candidates: readonly string[]
      /** Every candidate's own raw rejection, in menu order (the verdict renders the first as its own facts). */
      readonly rejects: readonly UniversalCandidateReject[]
    }
  | { readonly kind: 'no_candidate'; readonly facts: SealedRoundFacts }

/** One rejected candidate of an unconfirmed universal set: its oracle id and its settlement's raw typed facts. */
export interface UniversalCandidateReject extends Pick<
  RoundExecutionResult,
  'reasonCode' | 'failedStage' | 'facts' | 'obligationUnsat' | 'citations' | 'errorLine'
> {
  readonly oracle: string
}
