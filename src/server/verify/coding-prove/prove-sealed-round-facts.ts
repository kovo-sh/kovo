/**
 * Host-sealed round facts (`layer: verify`, pure): the read-only projection of a finished proof round that every
 * auto-discovered route row's `canSettle(facts)` reads to decide whether its oracle is a candidate of a universal
 * `kovo-run --prove` (no `<oracle>` token) set settlement (`choreography/universal-set.ts` `settleUniversalSet`).
 *
 * Only host-owned facts: the kinds of the round's host mints, the typed witnesses its `kovo.probe(fn, { witness })` calls
 * declared, the slots its phase blocks bound (`prove-fork-blocks.ts`), and the single bound
 * probe's decoded read / write semantics and persona authentication. A candidate predicate never searches role bindings: every candidate
 * settles the ONE script-marked probe through the untouched kernel, and the set settlement keeps each distinct kernel
 * confirmation.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { SetupStateChange } from '../../kernel/support/twin-state-binding.ts'
import { isNamedTenant, normStr } from '../../kernel/support/tenant-identity.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type {
  ProveMintKind,
  RoundExecutionResult,
  RoundLedgerMintKind,
} from './prove-round-state.ts'
import type { SettleOutcome, SettleSeriesRecord } from './prove-settle-poll.ts'
import type { BurstRelease } from './prove-burst.ts'
import { ledgerArmsOf } from './prove-exported-artifact-ledger-arms.ts'
import type { ProveWitnessKind } from './prove-block-option-shape.ts'
import type {
  ClaimSettlement,
  SettledProofClaim,
} from '../../core/ports/kovo-scan-runtime-proof.ts'
import type { HostSensorDigest } from '../../core/ports/host-sensor-digest.ts'
import type { PreProbeJarStanding } from './prove-pre-probe-jar-standing.ts'
import type { ScopedCrossCandidateVeto } from './scoped-candidate-veto.ts'
import { isJarAccountPersona } from './persona-aliases.ts'
import { equalRankPeers, plantedOwnersOf } from './prove-probe-owners.ts'

export { isProveWitnessKind, PROVE_WITNESS_KINDS } from './prove-block-option-shape.ts'
export type { ProveWitnessKind } from './prove-block-option-shape.ts'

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
 * Every host twin custody of a raced `kovo.probe` (`prove-twin-race.ts`): `race` = a `kovo.sync` burst twin then one serial twin,
 * `race_mutual` = the burst then the serial A->B and B->A twins, `prerequisite` = refusal, omission and control twins.
 */
export type ProveTwinKind = 'race' | 'race_mutual' | 'prerequisite'

/** What one host-run twin of a `kovo.probe` call is (its host-stamped arm roles follow from it). */
export type ProveTwinRole = 'parallel' | 'serial' | 'refusal' | 'omission' | 'control'

/**
 * The universe one twin ran in: its own fresh fork of `S_0`, or (the run has no fork universe) the live target, where
 * the host admitted it only because its setup minted a fresh state no other twin of the call shares.
 */
export type ProveTwinUniverse =
  | { readonly kind: 'fork'; readonly forkId: string }
  | {
      readonly kind: 'live_fresh_state'
      readonly forkUnavailable: string
      /** Whether the target is attested as never forkable, or merely never proved that it can fork. */
      readonly attestation: 'permanently_unforkable' | 'unproven'
    }

/**
 * One twin the host ran in its own {@link ProveTwinUniverse}, as recorded exchange ids: its fresh-state setup (the setup
 * thunk's last request), owner readbacks (`afterConfirm`: the settled tail re-read of a `race` twin, else `null`), its
 * arms (a `kovo.sync` burst, serial awaits or one terminal request) and the host barrier tick of a burst twin.
 */
export interface ProveTwinRun {
  readonly role: ProveTwinRole
  readonly universe: ProveTwinUniverse
  /** The first request of the setup thunk; `fresh` is its last. */
  readonly setupFrom: string
  readonly fresh: string
  /** What the whole setup thunk changed in the twin's own fork's databases (`race` twins on forks only). */
  readonly setupChange: SetupStateChange
  /** Who picked the readbacks: the script's thunks, or the host's own `GET` of the raced target. */
  readonly readbacks: 'script' | 'host'
  readonly before: string
  readonly prerequisite: string | null
  readonly arms: readonly string[]
  readonly after: string
  readonly afterConfirm: string | null
  readonly releaseTick: number | null
}

/** A `kovo.probe` call's twin custody: `none`, or the host-run twins in host order. */
export type ProveCallTwins =
  | { readonly kind: 'none' }
  | { readonly kind: 'twins'; readonly of: ProveTwinKind; readonly runs: readonly ProveTwinRun[] }

/**
 * One completed `kovo.probe` call: the recorded exchange id of its probe, of its marked control and setup (`null`: the
 * call marked none), its declared witness kind and its host twin custody.
 */
export interface ProveCallRecord {
  readonly probe: string
  readonly control: string | null
  readonly setup: string | null
  readonly witness:
    | { readonly kind: 'none' }
    | { readonly kind: 'declared'; readonly of: ProveWitnessKind }
  readonly twins: ProveCallTwins
}

/**
 * The round's single bound probe (`roleTag === 'probe'`), as a candidate predicate reads it. `read` is the decoded
 * protocol operation's (a GraphQL query `POST` reads, a mutation over `GET` writes), never the raw HTTP verb's.
 */
export type SealedProbe =
  | { readonly kind: 'none' }
  | { readonly kind: 'many'; readonly count: number }
  | { readonly kind: 'one'; readonly read: boolean; readonly authenticated: boolean }

/**
 * The recorded arms the round's ONE `kovo.probe` call marked (`none`: zero or several calls), as a candidate predicate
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
 * every authenticated exchange of the round was sent from ONE named tenant, `equal_rank_peers` when that one tenant's
 * object owner is an equal-rank peer of the probe's actor (horizontal isolation: the kernel's own `peerTierOf`),
 * `cross` when 2+ named tenants acted,
 * `unknown` when no authenticated exchange was sent or one came from a persona with no named tenant.
 */
export type SealedRoundTenancy = 'single' | 'equal_rank_peers' | 'cross' | 'unknown'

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

/**
 * What the round's explicit `kovo.crossSite` recording put on the target's wire (`prove-cross-site-surface.ts`), read off
 * the host's own CDP records and never off the script text:
 *   - `none`: no cross-site page was opened, or the pages show none of the facts below;
 *   - `ws_upgrade`: a `kovo.probe` page opened a WebSocket to the target from the cross-site document;
 *   - `sso_callback`: a signed-out page replayed a callback another context minted, or a page outside every phase block
 *     drove the relying party;
 *   - `http_mutation`: a `kovo.probe` window with an authenticated probe page; `framedClick`: that page clicked inside a
 *     target document it had framed.
 */
export type CrossSiteSurfaceFact =
  | { readonly kind: 'none' }
  | { readonly kind: 'ws_upgrade' }
  | { readonly kind: 'sso_callback' }
  | { readonly kind: 'http_mutation'; readonly framedClick: boolean }

export const NO_CROSS_SITE_SURFACE: CrossSiteSurfaceFact = Object.freeze({ kind: 'none' })

/** What a round's settlement params and owner canaries say about its claim, sealed by the settlement that holds them. */
export interface RoundClaimFacts {
  /** The names (never the values) of the settlement params the round holds (`--args` and `kovo.probe(fn, { params })`). */
  readonly paramNames: ReadonlySet<string>
  /** The recorded exchanges whose response served one of the round's owner canaries. */
  readonly ownerCanaryServedIn: ReadonlySet<string>
  /** What the `kovo.jar()` the probe signed in held before it (`null`: the probe signed in no such jar). */
  readonly signedInJar: PreProbeJarStanding | null
  /** Whether the probe named the planted `fsSentinel` file and sent no write nonce (`probeReadsFsSentinel`). */
  readonly readsFsSentinel: boolean
}

export const NO_CLAIM_FACTS: RoundClaimFacts = Object.freeze({
  paramNames: new Set<string>(),
  ownerCanaryServedIn: new Set<string>(),
  signedInJar: null,
  readsFsSentinel: false,
})

/** The digest of a round no physical sensor watched. */
export const SILENT_HOST_SENSORS: HostSensorDigest = Object.freeze<HostSensorDigest>({
  oob: { kind: 'none' },
  browserExec: { kind: 'none' },
  fsSentinel: { kind: 'none' },
  dbDiff: { kind: 'unavailable' },
})

export interface SealedRoundFacts extends RoundClaimFacts {
  /** What the host's physical sensors saw of the round (`prove-host-sensor-digest.ts`). */
  readonly sensors: HostSensorDigest
  /** Kinds of every host mint of the round (`victimCanary`, `mathChallenge`, `browserExecNonce`, ...). */
  readonly mintKinds: ReadonlySet<string>
  /** {@link exclusiveNonAuthzMintOf} of those kinds ({@link hasExclusiveNonAuthzMint} reads it). */
  readonly exclusiveNonAuthzMint: boolean
  /** The round's host mints by handle: which arms carried an `oobCanary` ({@link egressExfilClaimOf}). */
  readonly mints: SealedRoundSource['mints']
  /** Completed `kovo.probe` calls (a universal set settlement needs at least one). */
  readonly proveCalls: number
  /** Witness kinds the round's `kovo.probe` calls declared. */
  readonly witnesses: ReadonlySet<ProveWitnessKind>
  /** Every slot bound on a recorded exchange (`probe`, `control`, `beforeRead`, `spoofed`, ...). */
  readonly boundSlots: ReadonlySet<string>
  /** The round's recorded exchanges, in host order ({@link soleArm} reads one slot's). */
  readonly exchanges: readonly RecordedProveExchange[]
  readonly probe: SealedProbe
  /** The arms of the round's single `kovo.probe` call. */
  readonly arms: SealedProveArms
  readonly tenancy: SealedRoundTenancy
  /** Every `kovo.settle` series of the round, in host order (`RoundState.settleSeries`). */
  readonly settleSeries: readonly SealedSettleSeries[]
  /** Whether the host ledger pins every owner arm of one polled or synchronous export (`ledgerArmsOf`). */
  readonly queuedExport: boolean
  /** The twin custody of the round's ONE `kovo.probe` call (`none`: no race, or several calls). */
  readonly twinKind: ProveTwinKind | 'none'
  /** Whether those twins are a {@link serialFirstLiveRace}. */
  readonly serialFirstRace: boolean
  /** Whether those twins are a {@link readbackSerialTwinRace}. */
  readonly readbackSerialRace: boolean
  /** The round's explicit Mode 2 recording ({@link crossSiteClaimOf} reads it). */
  readonly crossSite: CrossSiteSurfaceFact
  /** Host-attested `kovo.sync` barrier releases of the round (PGT-E4 `burstReleasesOf`). */
  readonly burstReleases: number
}

/** The host state a {@link SealedRoundFacts} is sealed from (a finished round, never script values). */
export interface SealedRoundSource {
  readonly mints: ReadonlyMap<string, { readonly kind: string }>
  readonly oobMints: readonly unknown[]
  readonly browserExecNonces: readonly unknown[]
  readonly webauthnMints: readonly unknown[]
  readonly exchanges: readonly RecordedProveExchange[]
  readonly proveCalls: readonly ProveCallRecord[]
  readonly settleSeries: readonly SettleSeriesRecord[]
}

/** Whether the exchange's decoded protocol operation is a read (decoded here: this module stays an import leaf). */
const decodesToRead = (ex: RecordedProveExchange): boolean =>
  decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.path,
    query: ex.query,
    headers: ex.requestHeaders,
    body: ex.requestBody ?? ex.requestJson,
  }).isReadOperation

/** The host mint ledgers of a round. */
export type RoundMintSource = Pick<
  SealedRoundSource,
  'mints' | 'oobMints' | 'browserExecNonces' | 'webauthnMints'
>

/** Kinds of every host mint of the round (a composite mint's arms name the script's own mint call). */
export function roundMintKindsOf(state: RoundMintSource): ReadonlySet<string> {
  const mintKinds = new Set(
    [...state.mints.values()].flatMap(m => [m.kind, compositeMintOf(m.kind) ?? m.kind]),
  )
  if (state.oobMints.length > 0) mintKinds.add('oobCanary')
  if (state.browserExecNonces.length > 0) mintKinds.add('browserExecNonce')
  if (state.webauthnMints.length > 0) mintKinds.add('webauthnKeypair')
  return mintKinds
}

/**
 * The two AuthZ canaries: an owner disclosure (`victimCanary`) and a write-effect marker (`mutationCanary`, the only
 * mint an RBAC or secondary-FK write requires). A non-AuthZ mode may carry one too, so neither names a non-AuthZ claim.
 */
export const AUTHZ_CANARIES: ReadonlySet<string> = new Set([
  'victimCanary',
  'mutationCanary',
] satisfies readonly ProveMintKind[])

/**
 * Whether the round's mints name a non-AuthZ claim alone: one of `nonAuthzMints` (the registry-derived
 * `NON_AUTHZ_PREMISE_MINTS`) is present and no AuthZ canary is, so no AuthZ kernel has an effect to judge.
 */
export const exclusiveNonAuthzMintOf = (
  mintKinds: ReadonlySet<string>,
  nonAuthzMints: ReadonlySet<string>,
): boolean =>
  ![...AUTHZ_CANARIES].some(k => mintKinds.has(k)) && [...mintKinds].some(k => nonAuthzMints.has(k))

/** Whether a request that carried `usedHandles` sent one of the round's `oobCanary` mints. */
const carriesOobCanary = (
  mints: SealedRoundSource['mints'],
  usedHandles: Iterable<string>,
): boolean => [...usedHandles].some(handle => mints.get(handle)?.kind === 'oobCanary')

export function sealedRoundFactsOf(
  state: SealedRoundSource,
  personas: ReadonlyMap<string, { readonly authenticated: boolean }>,
  releases: readonly BurstRelease[],
  nonAuthzMints: ReadonlySet<string>,
  crossSite: CrossSiteSurfaceFact,
  claim: RoundClaimFacts,
  sensors: HostSensorDigest,
): SealedRoundFacts {
  const mintKinds = roundMintKindsOf(state)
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
            read: decodesToRead(probes[0]!),
            // A persona outside the run's configured map (the anonymous persona) carries no credential.
            authenticated: personas.get(probes[0]!.actorPersona)?.authenticated === true,
          }
  return {
    ...claim,
    sensors,
    exchanges: state.exchanges,
    mintKinds,
    exclusiveNonAuthzMint: exclusiveNonAuthzMintOf(mintKinds, nonAuthzMints),
    mints: state.mints,
    proveCalls: state.proveCalls.length,
    witnesses,
    boundSlots,
    probe,
    arms: proveArmsOf(state),
    tenancy: tenancyOf(state, probes, personas),
    settleSeries: state.settleSeries.map(series => sealedSeriesOf(series, state, personas)),
    queuedExport: ledgerArmsOf(state).kind === 'derived',
    twinKind: roundTwinsOf(state.proveCalls)?.of ?? 'none',
    serialFirstRace: serialFirstLiveRace(roundTwinsOf(state.proveCalls)),
    readbackSerialRace: readbackSerialTwinRace(roundTwinsOf(state.proveCalls), state),
    crossSite,
    burstReleases: releases.length,
  }
}

/** The twin custody of a round's ONE `kovo.probe` call (`null`: no race, or several calls). */
export function roundTwinsOf(
  calls: readonly ProveCallRecord[],
): Extract<ProveCallTwins, { kind: 'twins' }> | null {
  const [call, ...rest] = calls
  return call === undefined || rest.length > 0 || call.twins.kind === 'none' ? null : call.twins
}

/**
 * Whether the twins are a race the host ran serial twin first, because they share live state (the target's own, or a second
 * origin's beside their forks): the order in which a limit the
 * twins share (an account-wide budget) can only starve the burst, never fake the serial twin's refusals.
 */
export const serialFirstLiveRace = (
  twins: Extract<ProveCallTwins, { kind: 'twins' }> | null,
): boolean => twins?.of === 'race' && twins.runs[0]?.role === 'serial'

/**
 * Whether `race` twins settle as `serial_twin_race`: the host ran them in place, serial first, or each on its own fork
 * (no shared budget there, so either order is sound), and no arm carried an own
 * `mutationCanary` effect witness (one its twin's setup did not mint), so only the conserved readback number can count
 * their effects.
 */
function readbackSerialTwinRace(
  twins: Extract<ProveCallTwins, { kind: 'twins' }> | null,
  { exchanges, mints }: Pick<SealedRoundSource, 'exchanges' | 'mints'>,
): boolean {
  if (twins === null) return false
  const handlesOf = (id: string): readonly string[] =>
    exchanges.find(e => e.exchangeId === id)?.usedHandles ?? []
  const carriesWitness = (run: (typeof twins.runs)[number]): boolean => {
    const setup = new Set(handlesOf(run.fresh))
    return run.arms.some(id =>
      handlesOf(id).some(h => mints.get(h)?.kind === 'mutationCanary' && !setup.has(h)),
    )
  }
  const isolated = twins.of === 'race' && twins.runs.every(r => r.universe.kind === 'fork')
  return (serialFirstLiveRace(twins) || isolated) && !twins.runs.some(carriesWitness)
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

/**
 * {@link SealedRoundTenancy} of a round's exchanges (an anonymous / unconfigured persona carries no tenant). The account a
 * `kovo.jar()` signed in as has no tenant on record, so its side hops (a sign-in beside the proof) say nothing here. One
 * that fills a slot (the probe, the owner's setup) or carries an owner canary is a party to the claim: its unknown tenant
 * may be a foreign one, so it leaves the round `unknown` and the cross-tenant candidates admitted.
 */
function tenancyOf(
  { exchanges, mints }: Pick<SealedRoundSource, 'exchanges' | 'mints'>,
  probes: readonly RecordedProveExchange[],
  personas: ReadonlyMap<string, { readonly authenticated: boolean }>,
): SealedRoundTenancy {
  const victimHandles = new Set(
    [...mints].flatMap(([handle, m]) => (m.kind === 'victimCanary' ? [handle] : [])),
  )
  const isJarSideHop = (e: RecordedProveExchange): boolean =>
    isJarAccountPersona(e.actorPersona) &&
    !isNamedTenant(normStr(e.actorTenant)) &&
    e.roleTag === undefined &&
    !e.usedHandles.some(h => victimHandles.has(h))
  const authed = exchanges.filter(
    e => personas.get(e.actorPersona)?.authenticated === true && !isJarSideHop(e),
  )
  const tenants = authed.map(e => normStr(e.actorTenant))
  const named = new Set(tenants.filter(isNamedTenant))
  if (named.size > 1) return 'cross'
  if (named.size !== 1 || !tenants.every(isNamedTenant)) return 'unknown'
  const [probe, ...more] = probes
  if (probe === undefined || more.length > 0) return 'single'
  const owners = plantedOwnersOf(exchanges, probe.actorPersona, victimHandles)
  return owners.some(o => equalRankPeers(o, probe)) ? 'equal_rank_peers' : 'single'
}

/** The recorded arms of the round's single `kovo.probe` call (`none`: zero or several calls, or an unrecorded probe). */
function proveArmsOf(state: SealedRoundSource): SealedProveArms {
  const [call, ...rest] = state.proveCalls
  // A twins call marks no single probe: its runs settle only through the twin-routed candidates (`twinKind`).
  if (call === undefined || rest.length > 0 || call.twins.kind === 'twins') return { kind: 'none' }
  const byId = (id: string | null): RecordedProveExchange | null =>
    id === null ? null : (state.exchanges.find(e => e.exchangeId === id) ?? null)
  const probe = byId(call.probe)
  if (probe === null) return { kind: 'none' }
  return { kind: 'one', setup: byId(call.setup), control: byId(call.control), probe }
}

/** Whether the round declared no witness (what the egress claim and `protocol_state` still read). */
export const unwitnessed = (f: SealedRoundFacts): boolean => f.witnesses.size === 0

/** Whether the round declared exactly this one witness kind (a witness-gated family's precondition). */
export const witnessedOnly = (f: SealedRoundFacts, kind: ProveWitnessKind): boolean =>
  f.witnesses.size === 1 && f.witnesses.has(kind)

export const minted = (
  f: Pick<SealedRoundFacts, 'mintKinds'>,
  ...kinds: readonly string[]
): boolean => kinds.some(k => f.mintKinds.has(k))

/** The one browser-stack claim a cross-site recording makes, by what its page did. */
export type CrossSiteClaim = 'socket' | 'sso_callback' | 'framed_click' | 'request'

/** The facts {@link crossSiteClaimOf} reads. */
type CrossSiteClaimFacts = Pick<SealedRoundFacts, 'crossSite' | 'mintKinds'>

/**
 * The cross-site claim a round settles (`null`: none), whether or not it also marked a `kovo.probe` probe: the recording
 * is the claim, and the set settlement still confirms only one oracle. A page opened under a `browserExecNonce` delivers a
 * script-execution payload, so what it received or sent is neither an SSO callback nor a forged request.
 */
export function crossSiteClaimOf(f: CrossSiteClaimFacts): CrossSiteClaim | null {
  switch (f.crossSite.kind) {
    case 'none':
      return null
    case 'ws_upgrade':
      return 'socket'
    case 'sso_callback':
      return minted(f, 'browserExecNonce') ? null : 'sso_callback'
    case 'http_mutation':
      if (minted(f, 'browserExecNonce')) return null
      return f.crossSite.framedClick ? 'framed_click' : 'request'
    default:
      return assertNever(f.crossSite, 'CrossSiteSurfaceFact')
  }
}

/** Whether the round's mints name a non-AuthZ claim alone (the tenancy and RBAC candidates have nothing to settle). */
export const hasExclusiveNonAuthzMint = (f: SealedRoundFacts): boolean => f.exclusiveNonAuthzMint

/**
 * Whether every authenticated exchange of the round acted from ONE named tenant and the probe's actor is no equal-rank
 * peer of the object's owner: a cross-tenant candidate has neither a foreign nor a peer owner to settle against.
 */
export const singleTenantRound = (f: SealedRoundFacts): boolean => f.tenancy === 'single'

/** The single bound probe (`null`: none or several, so no candidate can settle it). */
export const singleProbe = (f: SealedRoundFacts): Extract<SealedProbe, { kind: 'one' }> | null =>
  f.probe.kind === 'one' ? f.probe : null

/** The one exchange holding any of `slots` (a role and its registry synonyms); `null` when none or several do. */
export function soleArm(
  f: Pick<SealedRoundFacts, 'exchanges'>,
  ...slots: readonly string[]
): RecordedProveExchange | null {
  const held = f.exchanges.filter(e => e.roleTag !== undefined && slots.includes(e.roleTag))
  return held.length === 1 ? held[0]! : null
}

/** Whether the round seeded an owner secret: a minted owner canary beside its one bound `victimSetup`. */
export const hasSeededVictim = (f: Pick<SealedRoundFacts, 'mintKinds' | 'exchanges'>): boolean =>
  minted(f, 'victimCanary') && soleArm(f, 'victimSetup') !== null

/** The secret an egress round watches: the owner's seeded canary, or the host's planted out-of-root file. */
export type EgressExfilClaim = 'cross_principal' | 'fs_sentinel'

/** What {@link egressExfilClaimForProbe} reads: the round's host facts beside ONE probe, sent or about to be. */
interface EgressExfilProbeFacts extends Pick<
  SealedRoundFacts,
  'mintKinds' | 'mints' | 'exchanges'
> {
  /** The mint handles the probe's own request carries. */
  readonly probeUsedHandles: Iterable<string>
  /** Whether no `kovo.probe` call of the round declared a witness. */
  readonly unwitnessed: boolean
}

/**
 * The egress claim a round makes with this probe (`null`: none): its silent control and its probe BOTH sent an OOB canary,
 * beside a watched secret. An OOB canary minted but never carried by both arms claims no egress, so the in-band routes keep
 * their round. A directory snapshot names a file write, whose sentinel is no watched secret. The probe-hop intent
 * (`prove-universal-intent.ts`) reads it before the probe is sent, so the host arms no AuthZ control for an egress round.
 */
export function egressExfilClaimForProbe(f: EgressExfilProbeFacts): EgressExfilClaim | null {
  if (!f.unwitnessed) return null
  const control = soleArm(f, 'control')
  if (control === null) return null
  if (![control.usedHandles, f.probeUsedHandles].every(used => carriesOobCanary(f.mints, used)))
    return null
  if (hasSeededVictim(f)) return 'cross_principal'
  return minted(f, 'fsSentinel') && !minted(f, 'fsSnapshot') ? 'fs_sentinel' : null
}

/**
 * {@link egressExfilClaimForProbe} of a sealed round's one probe (`null` too when it bound none or several). `egress_exfil`
 * settles exactly the rounds with a claim; the in-band routes read this same predicate, so no round is refused by both
 * sides.
 */
export function egressExfilClaimOf(f: SealedRoundFacts): EgressExfilClaim | null {
  const probe = soleArm(f, 'probe')
  if (probe === null) return null
  return egressExfilClaimForProbe({
    mintKinds: f.mintKinds,
    mints: f.mints,
    exchanges: f.exchanges,
    probeUsedHandles: probe.usedHandles,
    unwitnessed: unwitnessed(f),
  })
}

/** Whether the target served `e` (2xx). */
export const wasServed = (e: Pick<RecordedProveExchange, 'status'>): boolean =>
  e.status >= 200 && e.status <= 299

/** Whether the target denied `e` its credential or its right (401 / 403). */
export const wasDenied = (e: Pick<RecordedProveExchange, 'status'>): boolean =>
  e.status === 401 || e.status === 403

/** Whether two exchanges are one operation on one resource (origin, method, path and query). */
export const sameTarget = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.origin === b.origin && a.method === b.method && a.pathAndQuery === b.pathAndQuery

/** The tenancy claim an operation makes: a decoded read, an HTTP `DELETE` (RFC 9110 §9.3.5), else a write. */
export const operationModeOf = (
  method: string,
  isReadOperation: boolean,
): 'read' | 'write' | 'delete' =>
  isReadOperation ? 'read' : canonicalMethod(method) === 'DELETE' ? 'delete' : 'write'

/** {@link operationModeOf} of the round's single bound probe (`null`: none or several). */
export function probeOperationOf(
  f: Pick<SealedRoundFacts, 'probe' | 'exchanges'>,
): ReturnType<typeof operationModeOf> | null {
  const probe = soleArm(f, 'probe')
  return f.probe.kind !== 'one' || probe === null
    ? null
    : operationModeOf(probe.method, f.probe.read)
}

/** One confirming candidate of a universal set settlement: its oracle id and the exchanges its receipt cites. */
export interface OracleCitation {
  readonly oracle: string
  readonly citedExchangeIds: readonly string[]
}

/** A kernel confirmation of a universal set beside its first one: the candidate that settled it, and its own receipt. */
export interface ConfirmedSibling extends SettledProofClaim {
  readonly result: RoundExecutionResult
}

/**
 * How a universal (`kovo-run --prove` without `<oracle>`) round settled: `candidates` are the oracles whose modes the
 * sealed facts admit, in menu order. Every distinct kernel confirmation stands (`settled`), unless two of them rest on
 * contradicting premises (`conflict`) or the proof's two rounds confirmed none in common (`round2_divergence`).
 */
export type UniversalSettlement =
  | {
      readonly kind: 'settled'
      /** The first confirmation in menu order: the verdict's own receipt. */
      readonly oracle: string
      readonly settledAs: ClaimSettlement
      /** Every other distinct confirmation, in menu order. */
      readonly alsoConfirmed: readonly ConfirmedSibling[]
      /** The probe the round's one `kovo.probe` call marked (`null`: none, or several calls). */
      readonly markedProbeId: string | null
      readonly candidates: readonly string[]
      /** The candidates a brokered-send failure or the settlement deadline left unjudged, in menu order (their claims stay open). */
      readonly unsettled: readonly UniversalCandidateReject[]
    }
  | {
      readonly kind: 'conflict'
      readonly claims: readonly [OracleCitation, OracleCitation]
      readonly candidates: readonly string[]
    }
  | {
      readonly kind: 'round2_divergence'
      readonly round1: readonly OracleCitation[]
      readonly round2: readonly OracleCitation[]
      readonly candidates: readonly string[]
    }
  | {
      readonly kind: 'unconfirmed'
      readonly candidates: readonly string[]
      /** Every candidate's own raw rejection: the verdict's own first, then the rest in menu order. */
      readonly rejects: readonly UniversalCandidateReject[]
      /** What the wire shows against a claim a sibling left to policy review. */
      readonly scopedVetoes: readonly ScopedCrossCandidateVeto[]
    }
  | { readonly kind: 'no_candidate'; readonly facts: SealedRoundFacts }

/** One rejected candidate of an unconfirmed universal set: its oracle id and its settlement's raw typed facts. */
export interface UniversalCandidateReject extends Pick<
  RoundExecutionResult,
  | 'reasonCode'
  | 'failedStage'
  | 'facts'
  | 'obligationUnsat'
  | 'primitiveMiss'
  | 'citations'
  | 'errorLine'
> {
  readonly oracle: string
}
