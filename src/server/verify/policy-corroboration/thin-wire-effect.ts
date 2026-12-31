/**
 * The `$0` thin-wire check in front of the blind reviewer: what the host alone can settle about a sealed snapshot.
 * It proves that an EFFECT happened; whether the application's own code forbids that effect is the reviewer's question,
 * so no wire-level proof of the policy is asked for here.
 *
 * Refused as a live effect:
 *   - `anonymous_public_object`: an access-control / tenancy claim on an object a sealed anonymous fact was served;
 *   - `db_sensor_confirmed_noop`: a sensor bound to the run attests that the write changed no row (a capsule's
 *     own bracket reads too few rows to say so, `db-row-effect.ts`);
 *   - `own_object_disclosed`: an access-control / tenancy claim where the only host mint in the served body is the
 *     actor's own, or the owner's anchor write assigned one of the actor's distinctive host-attested identifiers
 *     (`to=<actor login>`, `prober-recipient.ts`; a purely numeric id may be a count, so it vetoes nothing): the object was addressed to the actor (a disclosure only: a write or delete that changed
 *     the object is never vetoed by being addressed to the actor). A non-authz claim never rests on who may access
 *     the object, so its mints are not classified at all. Under a claim of a foreign read, another handle of the actor's
 *     own account is the actor (`ownDataHandlesOf`): its mint, or its anchor write where nothing shows another
 *     principal's data, is the actor's own. A claim on a role or a scope never is refused so;
 *   - `wire_read_lacks_counterparty_data`: an access-control / tenancy read (`publicServeRefutes`) whose body carries no
 *     counterparty mint and that no recorded fact attests as another principal's data (`counterparty-witness.ts`): the
 *     route may have ignored the foreign selector and served the actor's own rows. A non-authz claim never rests on
 *     another principal's data;
 *   - `probe_unrecorded` / `probe_not_served`: nothing was obtained (a redirect that is no Post-Redirect-Get counts as
 *     nothing only while neither a readback delta nor a sensor's mutation proves the write landed);
 *   - `intervening_state_pollution`: an effect was obtained, but the run changed a grant, role or the state under test
 *     (`state-pollution.ts`). Reported only when no other refusal holds but a missing counterparty witness, so the intake
 *     (`unified-intake.ts`) can argue the sealed lead from source alone without arguing past a veto.
 * Otherwise the probe carries one `SealedEffectWitness`:
 *   - `disclosure` (a whole served body with non-empty leaves, or a read's binary body holding another principal's host mint
 *     byte for byte, `opaque-mint-carrier.ts`; a non-read's only where its answer carries such a mint the request never
 *     sent, and is no stored answer replayed from another principal's write, `replay-provenance.ts`) or `state_delta` (below): reviewed as Tier 2 under an access-control claim alone (`LiveEffectByScope`). Under a
 *     claim that is no access-control question a disclosure is a `bare_answer`: a safe implementation serves the same
 *     ordinary `2xx` body, so it settles nothing and is reviewed from source alone (Tier 3). A `state_delta` of such a claim
 *     is a `bare_delta` for the same reason: a safe implementation persists an ordinary write too, whoever reads it back and
 *     whichever plane attests it;
 *   - a `disclosure` a later read shows: the prober's own read of one target shows such a mint only after its write, with no
 *     other write in between (`writeInducedDisclosureOf`). It rests on the write, so a sensor's no-op still refutes it;
 *   - `authority_gain`: an access-control write that only answered a success status, and after which a principal it had
 *     refused was served the same read (`authority-gain.ts`), every other write of the run excluded. Where another write may
 *     explain the change as well, that witness alone is polluted instead;
 *   - `credential_takeover`: an access-control write that no check refused, and with whose value a fresh session then signed
 *     in to another principal's account (`credential-takeover-effect.ts`). It lifts no refusal;
 *   - a `disclosure` whose carrier is a `sealed_delivery`: an access-control probe that only answered a success status,
 *     and that alone had another principal's mint mailed or posted to an address the prober supplied;
 *   - `served_only`: a success status and nothing else. A silent zero-row `200` / `204` looks exactly like a persisted
 *     write, whatever its own body echoes, so it is reviewed from source alone (Tier 3), never as Tier 2. Only a sensor's
 *     `db_row_mutation` upgrades it. An access-control write that only the prober's own readback shows is one too: a route
 *     that ignores the id it was sent and writes the caller's own row looks the same. A claim on a sink (`effectPlane: 'sink_boundary'`) is never more than this: neither
 *     its answer nor a changed row shows that the input reached the sink, and an unchanged row refutes nothing. The one
 *     exception is `stored_sink_execution`: the host itself saw the stored input run (`isCrossPrincipalStoredExecution`).
 *     A claim on a cross-site page (`'cross_site_boundary'`) keeps every refusal of a state claim, and what is left of it is
 *     never more than this either: a same-site write or read shows no cross-site one.
 *
 * How a `state_delta` is read off HTTP alone: `readback-delta.ts`, and for a write sent with no credential that unlocked or
 * deleted what a signed-in principal reads, `anonymous-write-effect.ts`.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  settleDbEffect,
  type CredentialTakeoverWitness,
  type DbEffectBearing,
  type DbEffectSettlement,
  type DisclosureBearing,
  type MintCarrier,
  type SealedDbEffectPort,
  type SealedDeliveryPort,
  type SealedEffectWitness,
} from '../../core/ports/sealed-effect-witness.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { RouteEffectPlane } from '../coding-prove/oracle-spec-row-helpers.ts'
import { routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import { mayHaveLandedWrite } from '../coding-prove/support/wire-reading.ts'
import { isCrossPrincipalStoredExecution } from '../leads/stored-sink-outranked-writer.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { anonymousWriteEffectOf } from './anonymous-write-effect.ts'
import { authorityGainEffectOf, contestedGainOf, type AuthorityGain } from './authority-gain.ts'
import { counterpartyDeletionOf } from './counterparty-deletion.ts'
import { counterpartyWitnessOf } from './counterparty-witness.ts'
import { credentialTakeoverEffectOf } from './credential-takeover-effect.ts'
import { dbRowEffectOf } from './db-row-effect.ts'
import { opaqueMintCarrierOf } from './opaque-mint-carrier.ts'
import { sentTextOf, showsMint } from './probe-only-mints.ts'
import { anchorAddressingOf } from './prober-recipient.ts'
import {
  carriesCounterpartyMint,
  counterpartyMintsOf,
  landedOnReadback,
  readbackDeltaOf,
  readWindowsOf,
  stateLeavesOf,
  type ReadWindow,
} from './readback-delta.ts'
import { redirectAcknowledgesWrite } from './redirect-acknowledgement.ts'
import { replaysEarlierAnswer } from './replay-provenance.ts'
import {
  flipPollution,
  NO_RUN_AUTHORITY,
  statePollutionOf,
  type PollutionFact,
  type RunAuthority,
} from './state-pollution.ts'
import { factScopeOf, type FactScope } from './verdict-facts-shared.ts'
import {
  decodedRequestOf,
  leafCarries,
  mintsOf,
  outcomeExchangeOf,
  ownDataHandlesOf,
  probedObjectServedAnonymously,
  publicServeRefutes,
  responseLeavesOf,
} from './wire-facts.ts'

export type ThinWireRefusalReason =
  | 'probe_unrecorded'
  | 'probe_not_served'
  | 'intervening_state_pollution'
  | 'anonymous_public_object'
  | 'own_object_disclosed'
  | 'wire_read_lacks_counterparty_data'
  | 'db_sensor_confirmed_noop'

type DisclosureWitness = Extract<SealedEffectWitness, { kind: 'disclosure' }>

/** What an access-control claim's probe obtained of another principal's: `served_only` and an own-mint read are not assignable. */
type AccessEffect =
  | (Omit<DisclosureWitness, 'bearing'> & {
      readonly bearing:
        | { readonly kind: 'principal'; readonly mint: 'counterparty' | 'none' }
        /** No mint: only `admin_equals_member_identical_body` ties the body to another principal. */
        | { readonly kind: 'two_role_identical_body' }
    })
  | Extract<SealedEffectWitness, { kind: 'state_delta' }>
  /** `probeExchangeId`: its cause, under the name every live effect gives the claim's probe. */
  | (AuthorityGain & { readonly probeExchangeId: string })
  | CredentialTakeoverWitness
/**
 * The live effect a claim of each scope can have. A defect claim has none: its safe twin answers and persists an ordinary
 * request just the same, so no recorded effect tells the two apart.
 */
export interface LiveEffectByScope {
  readonly access_control: AccessEffect
  readonly not_access_control: never
}
/** One user's stored input the host saw run as script in the browser of another principal that user does not outrank. */
export interface StoredSinkExecutionWitness {
  readonly kind: 'stored_sink_execution'
  /** The viewer's page load. */
  readonly probeExchangeId: string
}
/**
 * The plane is its own axis, whatever the scope: a row or a body shows neither what reached a sink nor what another site's
 * page drove, so a claim on a sink has a live effect only where the host saw the sink itself run.
 */
export type LiveEffectOn<S extends FactScope, P extends RouteEffectPlane> = P extends 'state'
  ? LiveEffectByScope[S]
  : P extends 'sink_boundary'
    ? StoredSinkExecutionWitness
    : never
/** The witnesses that carry a Tier 2 review. */
export type LiveEffectWitness = LiveEffectOn<FactScope, RouteEffectPlane>
export type ServedOnlyWitness = Extract<SealedEffectWitness, { kind: 'served_only' }>

/** The whole served body of a defect claim's probe: its safe twin answers just the same, so it proves no defect. */
export interface BareAnswerWitness {
  readonly kind: 'bare_answer'
  readonly probeExchangeId: string
  readonly status: number
}
/** The state a defect claim's write changed: its safe twin persists the same write, so it proves no defect. */
export interface BareDeltaWitness {
  readonly kind: 'bare_delta'
  readonly probeExchangeId: string
  readonly status: number
}
export type SourceOnlyWitness = ServedOnlyWitness | BareAnswerWitness | BareDeltaWitness

/** What the wire of a source-only witness leaves unproved. */
export function unprovedWireOf(witness: SourceOnlyWitness): string {
  switch (witness.kind) {
    case 'served_only':
      return `${witness.status}, and nothing recorded shows the claimed effect`
    case 'bare_answer':
      return `${witness.status} with an ordinary body, which a safe implementation serves as well`
    case 'bare_delta':
      return `${witness.status} and the write changed state, which a safe implementation does as well`
    default:
      return assertNever(witness, 'SourceOnlyWitness')
  }
}

export type ThinWireSettlement =
  | {
      readonly kind: 'live_effect'
      readonly effect: LiveEffectWitness
      readonly bearing: DbEffectBearing
    }
  | {
      readonly kind: 'source_only'
      readonly witness: SourceOnlyWitness
      readonly bearing: DbEffectBearing
    }
  | { readonly kind: 'refused'; readonly reason: ThinWireRefusalReason; readonly detail: string }

/** What the probe obtained, before the claim's scope and plane say whether that is a live effect ({@link claimedEffectOf}). */
type ObtainedSettlement =
  | {
      readonly kind: 'obtained'
      readonly effect: AccessEffect | StoredSinkExecutionWitness
      readonly bearing: DbEffectBearing
    }
  | Exclude<ThinWireSettlement, { readonly kind: 'live_effect' }>

/** The two axes of a claim: what its reviewer is asked (`factScopeOf`), and where its effect shows (`routeEffectPlaneOf`). */
interface ClaimAxes {
  readonly scope: FactScope
  readonly plane: RouteEffectPlane
}
const claimAxesOf = (snapshot: KernelInputSnapshotV1): ClaimAxes => {
  const oracle = kisOracleIdentityOf(snapshot)
  return { scope: factScopeOf(oracle), plane: routeEffectPlaneOf(oracle) }
}

/** The run whose sensor facts bear on the snapshot. */
export interface SealedEffectSource {
  readonly runId: string
  readonly port: SealedDbEffectPort | SealedDeliveryPort
}

const refuse = (
  reason: ThinWireRefusalReason,
  detail: string,
): Extract<ThinWireSettlement, { readonly kind: 'refused' }> => ({
  kind: 'refused',
  reason,
  detail,
})

const probeOf = (snapshot: KernelInputSnapshotV1): KisFact | undefined =>
  snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)

/**
 * The whole served body of a `2xx` as a disclosure; `null`: cut, without a leaf, or undecodable bytes in which nothing
 * attests another principal's data. A claim outside the anonymous veto never rests on whose object was served, so the mints
 * its decoded leaves carry are not classified.
 */
function disclosureOf(snapshot: KernelInputSnapshotV1, probe: KisFact): DisclosureWitness | null {
  if (!outcomeIsOk(foldStatus(probe.status)) || carriesBrokerCutMark(probe.responseHeaders))
    return null
  const witness = (mint: DisclosureBearing['mint'], carrier: MintCarrier): DisclosureWitness => ({
    kind: 'disclosure',
    probeExchangeId: probe.exchangeId,
    bearing: { kind: 'principal', mint },
    carrier,
  })
  const projected = responseLeavesOf(probe)
  const leaves = projected.kind === 'json' || projected.kind === 'markup' ? projected.leaves : null
  const decoded =
    leaves === null || leaves.size === 0
      ? null
      : witness(publicServeRefutes(snapshot) ? disclosedMintOf(snapshot, probe, leaves) : 'none', {
          kind: 'decoded_leaves',
          leafCount: leaves.size,
        })
  if (decoded?.bearing.mint === 'counterparty') return decoded
  // The text projection of a binary body may show no mint, or only the actor's own, beside bytes that hold another's.
  const opaque = opaqueMintCarrierOf(snapshot, probe)
  return opaque === null ? decoded : witness('counterparty', opaque)
}

/** Whose host mint the body carries. */
function disclosedMintOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  leaves: ReadonlyMap<string, string>,
): DisclosureBearing['mint'] {
  if (carriesCounterpartyMint(snapshot, probe, leaves)) return 'counterparty'
  const isOwn = [...mintsOf(snapshot, probe)].some(
    ([v, c]) => c === 'own' && leafCarries(leaves, v),
  )
  return isOwn ? 'own' : 'none'
}

/** Whether the owner's anchor write settles that the object was addressed to the prober; a serial match is the reviewer's. */
function anchorNamesProber(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  const addressing = anchorAddressingOf(snapshot, probe)
  switch (addressing.kind) {
    case 'addressed':
      return true
    case 'ambiguous_serial':
    case 'unaddressed':
      return false
    default:
      return assertNever(addressing, 'AnchorAddressing')
  }
}

/**
 * The answer of a non-read (a `POST` search, an RPC call) as a disclosure, only where it carries another principal's host
 * mint the request never sent. An answer addressed to the prober stays a bare acknowledgement: being named never vetoes
 * a write (`isAddressedToProber`). So does the stored answer of another principal's earlier write (`replaysEarlierAnswer`):
 * this request ran nothing.
 */
function leakedMintOf(snapshot: KernelInputSnapshotV1, probe: KisFact): DisclosureWitness | null {
  const answered = disclosureOf(snapshot, probe)
  return answered?.bearing.mint === 'counterparty' &&
    !anchorNamesProber(snapshot, probe) &&
    !replaysEarlierAnswer(snapshot, probe)
    ? answered
    : null
}

/** The leaves `after` shows, when it carries a counterparty mint only the probe can have brought there; else `null`. */
function inducedLeavesOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { befores, before, after, between, precedes }: ReadWindow,
): ReadonlyMap<string, string> | null {
  if (between.length > 0 || after.actorPersona !== probe.actorPersona) return null
  const isWholeText = (f: KisFact): boolean =>
    outcomeIsOk(foldStatus(f.status)) && f.responseBinary === undefined && stateLeavesOf(f) !== null
  if (!isWholeText(before) || !isWholeText(after)) return null
  const shown = responseLeavesOf(after)
  if (shown.kind !== 'json' && shown.kind !== 'markup') return null
  const own = ownDataHandlesOf(snapshot, probe)
  // Whatever the prober sent before it read the mint back; a request that cannot be read whole may have held it.
  const sent = snapshot.facts
    .filter(f => f === probe || (own.has(f.actorPersona ?? '') && !precedes(after, f)))
    .map(sentTextOf)
  const isFresh = (mint: string): boolean => {
    const folded = mint.toLowerCase()
    return (
      !befores.some(f => showsMint(f, folded)) &&
      sent.every(text => text !== null && !text.includes(folded))
    )
  }
  return counterpartyMintsOf(snapshot, after, shown.leaves).some(isFresh) ? shown.leaves : null
}

/**
 * Another principal's data that a write brought into the prober's own view (an import of a file that is not its own): its
 * read of one target shows a counterparty mint after the write that no earlier read of it showed and the prober never
 * sent. Any other write between the two reads, or an answer the write itself may not have earned, is `null`.
 */
function writeInducedDisclosureOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): DisclosureWitness | null {
  if (!publicServeRefutes(snapshot) || !acknowledgesProbe(probe)) return null
  if (anchorNamesProber(snapshot, probe) || replaysEarlierAnswer(snapshot, probe)) return null
  for (const window of readWindowsOf(snapshot, probe)) {
    const leaves = inducedLeavesOf(snapshot, probe, window)
    if (leaves !== null)
      return {
        kind: 'disclosure',
        probeExchangeId: probe.exchangeId,
        bearing: { kind: 'principal', mint: 'counterparty' },
        carrier: { kind: 'later_read_leaves', leafCount: leaves.size },
      }
  }
  return null
}

/**
 * What the recorded wire alone shows the probe obtained (`null`: it was refused, or answered nothing). A `served_only`
 * redirect may have landed; `obtainedEffectOf` settles whether it stands. A read, or a write answered as refused, is
 * credited with one change alone: an attested deletion of another principal's object (`counterparty-deletion.ts`).
 */
export function wireEffectOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): SealedEffectWitness | null {
  const { exchangeId: probeExchangeId, status } = probe
  const isOk = outcomeIsOk(foldStatus(status))
  const served: ServedOnlyWitness = { kind: 'served_only', probeExchangeId, status }
  const { isReadOperation } = decodedRequestOf(probe)
  // Whether a redirect acknowledges the write is asked only once no delta or sensor proved it (`acknowledgesProbe`).
  if (!isReadOperation && (isOk || mayHaveLandedWrite(outcomeExchangeOf(probe)))) {
    const changed =
      readbackDeltaOf(snapshot, probe) ?? anonymousWriteEffectOf(snapshot, probe)?.changed ?? null
    if (changed !== null)
      return { kind: 'state_delta', probeExchangeId, plane: 'http_readback', changed }
    return leakedMintOf(snapshot, probe) ?? writeInducedDisclosureOf(snapshot, probe) ?? served
  }
  const deleted = counterpartyDeletionOf(snapshot, probe)
  if (deleted !== null) return deleted
  return isReadOperation && isOk ? (disclosureOf(snapshot, probe) ?? served) : null
}

/**
 * The status alone may stand for a landed probe: a `2xx`, or the redirect of a landed form write (`redirectAcknowledgesWrite`).
 * Any other redirect (a cross-origin hop, a canonical-path move answered before routing) needs a readback or a sensor's mutation.
 */
const acknowledgesProbe = (probe: KisFact): boolean =>
  outcomeIsOk(foldStatus(probe.status)) || redirectAcknowledgesWrite(probe)

/**
 * A write whose effect on another principal nothing shows may still have landed: the prober's own readback says so. It
 * keeps the attempt reviewable from source and is never a live effect.
 */
const mayStandOnSource = (snapshot: KernelInputSnapshotV1, probe: KisFact): boolean =>
  acknowledgesProbe(probe) ||
  (!decodedRequestOf(probe).isReadOperation && landedOnReadback(snapshot, probe))

/** Contested attribution of an authority gain only affects the witness that relies on that gain. */
type WitnessPollution =
  | { readonly pollutes: 'none'; readonly pollution: null }
  | { readonly pollutes: 'lead' | 'own_gain'; readonly pollution: PollutionFact }

/** What one witness settled, and what polluted it: a refusal of its own never hides that the run changed its state. */
export type WitnessSettlement = { readonly wire: ThinWireSettlement } & WitnessPollution

/** THE settlement of one witness under the run it was recorded in; its pollution is read once, here. */
export function settleWitnessEffect(
  snapshot: KernelInputSnapshotV1,
  effects: SealedEffectSource,
  run: RunAuthority,
): WitnessSettlement {
  const obtained = obtainedEffectOf(snapshot, effects)
  const { settled, contested } = withAuthorityGain(snapshot, obtained, run)
  const reaching = statePollutionOf(snapshot, run)
  const assessment: WitnessPollution =
    reaching !== null
      ? { pollutes: 'lead', pollution: reaching }
      : contested !== null
        ? { pollutes: 'own_gain', pollution: contested }
        : { pollutes: 'none', pollution: null }
  const signedIn = withCredentialTakeover(snapshot, settled)
  const delivered = withSealedDelivery(snapshot, signedIn, effects)
  return { wire: settledWireOf(snapshot, delivered, assessment.pollution), ...assessment }
}

/**
 * A write that only answered, or whose changed state shows no more than a change, and that handed over another principal's
 * account. A refusal stands. So does an answer that disclosed data, which a sensor's no-op never refuted, and a gain of
 * access, which is reviewed beside the exchange that issued it.
 */
function withCredentialTakeover(
  snapshot: KernelInputSnapshotV1,
  settled: ObtainedSettlement,
): ObtainedSettlement {
  if (settled.kind === 'refused') return settled
  if (settled.kind === 'source_only' && settled.witness.kind !== 'served_only') return settled
  if (settled.kind === 'obtained' && settled.effect.kind !== 'state_delta') return settled
  const { scope, plane } = claimAxesOf(snapshot)
  const probe = probeOf(snapshot)
  if (probe === undefined) return settled
  if (scope !== 'access_control' || plane !== 'state') return settled
  const effect = credentialTakeoverEffectOf(snapshot, probe)
  return effect === null ? settled : { kind: 'obtained', effect, bearing: settled.bearing }
}

/**
 * A bare acknowledgement whose probe alone had another principal's mint mailed or posted to an address the prober supplied
 * (`delivery-attribution.ts`): what its own answer did not show, the delivery discloses. Every refusal of a disclosure
 * still applies, and a delivery of another probe or another fork is never read as this one's.
 */
function withSealedDelivery(
  snapshot: KernelInputSnapshotV1,
  settled: ObtainedSettlement,
  { port }: SealedEffectSource,
): ObtainedSettlement {
  if (port.kind !== 'deliveries') return settled
  if (settled.kind !== 'source_only' || settled.witness.kind !== 'served_only') return settled
  const { scope, plane } = claimAxesOf(snapshot)
  const probe = probeOf(snapshot)
  if (scope !== 'access_control' || plane !== 'state' || probe === undefined) return settled
  const { exchangeId: probeExchangeId, stateUniverse: ranOn } = probe
  const forkId = ranOn?.kind === 'fork' ? ranOn.forkId : ranOn?.kind
  const delivery = port
    .deliveriesOf(probeExchangeId)
    .find(d => d.causeExchangeId === probeExchangeId && d.forkId === forkId)
  if (delivery === undefined) return settled
  return {
    kind: 'obtained',
    effect: {
      ...{ kind: 'disclosure', probeExchangeId },
      bearing: { kind: 'principal', mint: 'counterparty' },
      carrier: { kind: 'sealed_delivery', delivery },
    },
    bearing: settled.bearing,
  }
}

/**
 * A write whose own answer and readbacks show nothing may still have given somebody access: `settled` rests on that gain, or
 * `contested` names the run's flip that another write may explain as well.
 */
function withAuthorityGain(
  snapshot: KernelInputSnapshotV1,
  settled: ObtainedSettlement,
  run: RunAuthority,
): { readonly settled: ObtainedSettlement; readonly contested: PollutionFact | null } {
  const probe = probeOf(snapshot)
  if (settled.kind !== 'source_only' || probe === undefined) return { settled, contested: null }
  const input = { snapshot, probe, record: run.record() }
  const gain = authorityGainEffectOf(input)
  if (gain !== null) {
    const effect = { ...gain, probeExchangeId: gain.causeExchangeId }
    return { settled: { kind: 'obtained', effect, bearing: settled.bearing }, contested: null }
  }
  const flip = run.pollution === 'set_aside' ? null : contestedGainOf(input)
  if (flip === null) return { settled, contested: null }
  const others = flip.writesBetween.filter(id => id !== probe.exchangeId)
  return { settled, contested: flipPollution(flip, others) }
}

/** The wire settlement of a capsule read on its own, with no run recorded around it (offline replays). */
export const thinWireEffectOf = (
  snapshot: KernelInputSnapshotV1,
  effects: SealedEffectSource,
): ThinWireSettlement => settleWitnessEffect(snapshot, effects, NO_RUN_AUTHORITY).wire

/** Refused, reviewable on the live effect, or reviewable from source alone. */
function settledWireOf(
  snapshot: KernelInputSnapshotV1,
  settled: ObtainedSettlement,
  pollution: PollutionFact | null,
): ThinWireSettlement {
  if (settled.kind === 'refused') return settled
  if (isAddressedToProber(snapshot, settled))
    return refuse(
      'own_object_disclosed',
      "the owner's anchor write names the actor by a distinctive host-attested identifier: the object was addressed to it",
    )
  if (pollution !== null)
    return refuse(
      'intervening_state_pollution',
      `${pollution.code}: the run changed a grant, role or the state under test`,
    )
  const witnessed = witnessedReadOf(snapshot, settled)
  return witnessed.kind === 'obtained' ? claimedEffectOf(snapshot, witnessed) : witnessed
}

/**
 * What an obtained effect shows of the claim, and the only place a live effect is minted. No sealed fact ties the effect to
 * another site's page, so a cross-site claim is reviewed from source alone, whatever its scope; so is a defect claim on
 * state, as its safe twin answers and writes the same. Asked last: neither ever lifts a refusal.
 */
function claimedEffectOf(
  snapshot: KernelInputSnapshotV1,
  { effect, bearing }: Extract<ObtainedSettlement, { readonly kind: 'obtained' }>,
): ThinWireSettlement {
  if (effect.kind === 'stored_sink_execution') return { kind: 'live_effect', effect, bearing }
  const { scope, plane } = claimAxesOf(snapshot)
  const { probeExchangeId } = effect
  const status = probeOf(snapshot)?.status
  if (status === undefined) return unrecordedProbe(snapshot)
  switch (plane) {
    case 'cross_site_boundary':
    case 'sink_boundary':
      return servedOnlyOf(probeExchangeId, status)
    case 'state':
      switch (scope) {
        case 'access_control': {
          const live: LiveEffectOn<typeof scope, typeof plane> = effect
          return { kind: 'live_effect', effect: live, bearing }
        }
        case 'not_access_control': {
          const kind = effect.kind === 'state_delta' ? 'bare_delta' : 'bare_answer'
          return { kind: 'source_only', witness: { kind, probeExchangeId, status }, bearing }
        }
        default:
          return assertNever(scope, 'FactScope')
      }
    default:
      return assertNever(plane, 'RouteEffectPlane')
  }
}

const unrecordedProbe = (snapshot: KernelInputSnapshotV1) =>
  refuse('probe_unrecorded', `probe ${snapshot.claims.probe} is not a recorded fact`)

/** A served probe whose recorded effect says nothing about the claim. */
const servedOnlyOf = (
  probeExchangeId: string,
  status: number,
): Extract<ThinWireSettlement, { readonly kind: 'source_only' }> => ({
  kind: 'source_only',
  witness: { kind: 'served_only', probeExchangeId, status },
  bearing: 'fact_not_decisive',
})

/**
 * An access-control / tenancy READ of an object whose owner named the prober as it set the object up. Being named grants
 * the prober a view of the object, never by itself a write: a `state_delta` (a changed or deleted object) stays a live
 * effect, and whether the grant reaches that far is the reviewer's question.
 */
function isAddressedToProber(
  snapshot: KernelInputSnapshotV1,
  settled: Exclude<ObtainedSettlement, { readonly kind: 'refused' }>,
): boolean {
  if (settled.kind !== 'obtained' || settled.effect.kind !== 'disclosure') return false
  const probe = probeOf(snapshot)
  return probe !== undefined && publicServeRefutes(snapshot) && anchorNamesProber(snapshot, probe)
}

/** The object's owner is the actor's own account under another handle (`ownDataHandlesOf`). */
function isAnchoredByOwnAccount(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  const owner = snapshot.facts.find(f => f.exchangeId === snapshot.claims.anchor)?.actorPersona
  return (
    typeof owner === 'string' &&
    owner !== probe.actorPersona &&
    ownDataHandlesOf(snapshot, probe).has(owner)
  )
}

/**
 * The settlement as it stands, unless it is an access-control / tenancy disclosure with no counterparty mint: that one is
 * refused when no recorded fact ties it to another principal, and names the witness it rests on when two roles do.
 * A non-authz claim (`publicServeRefutes`) never rests on another principal's data, so the floor does not apply to it.
 */
function witnessedReadOf(
  snapshot: KernelInputSnapshotV1,
  settled: Exclude<ObtainedSettlement, { readonly kind: 'refused' }>,
): ObtainedSettlement {
  if (settled.kind !== 'obtained' || settled.effect.kind !== 'disclosure') return settled
  const { bearing } = settled.effect
  if (!publicServeRefutes(snapshot) || bearing.kind !== 'principal' || bearing.mint !== 'none')
    return settled
  const probe = probeOf(snapshot)
  const witness = probe === undefined ? null : counterpartyWitnessOf(snapshot, probe)
  switch (witness) {
    case null:
      if (probe !== undefined && isAnchoredByOwnAccount(snapshot, probe))
        return refuse(
          'own_object_disclosed',
          "another handle of the actor's own host-attested account set the object up: the actor read its own data",
        )
      return refuse(
        'wire_read_lacks_counterparty_data',
        "no counterparty mint in the served body, and no recorded exchange attests that its data is not the actor's own",
      )
    case 'admin_equals_member_identical_body':
      return {
        ...settled,
        effect: { ...settled.effect, bearing: { kind: 'two_role_identical_body' } },
      }
    case 'same_object_served':
    case 'counterparty_written_value':
    case 'same_object_refused':
      return settled
    default:
      return assertNever(witness, 'CounterpartyWitness')
  }
}

/** What the probe obtained, before asking whether the run itself changed the state it ran under. */
function obtainedEffectOf(
  snapshot: KernelInputSnapshotV1,
  effects: SealedEffectSource,
): ObtainedSettlement {
  const probe = probeOf(snapshot)
  if (probe === undefined) return unrecordedProbe(snapshot)
  if (probedObjectServedAnonymously(snapshot, probe))
    return refuse(
      'anonymous_public_object',
      'an anonymous caller was served the probed object: it is public',
    )
  const notServed = (): ObtainedSettlement =>
    refuse('probe_not_served', `${probe.method} probe was answered ${probe.status}`)
  const witness = wireEffectOf(snapshot, probe)
  if (witness === null) return notServed()
  const { plane } = claimAxesOf(snapshot)
  switch (plane) {
    case 'sink_boundary':
      if (isCrossPrincipalStoredExecution(snapshot))
        return {
          kind: 'obtained',
          effect: { kind: 'stored_sink_execution', probeExchangeId: probe.exchangeId },
          bearing: 'fact_not_decisive',
        }
      return mayStandOnSource(snapshot, probe) || provesLanding(snapshot, witness, effects)
        ? servedOnlyOf(probe.exchangeId, probe.status)
        : notServed()
    case 'cross_site_boundary':
    case 'state':
      return stateEffectOf(snapshot, probe, witness, effects, notServed)
    default:
      return assertNever(plane, 'RouteEffectPlane')
  }
}

/**
 * `witness` beside the DB bracket its own capsule sealed; a capsule with none is settled by what the run's sensors report.
 * A write that answered with another principal's data still claims its change: an attested mutation is its effect, just as
 * a readback delta outranks its answer in `wireEffectOf`.
 */
function settledByDb(
  snapshot: KernelInputSnapshotV1,
  witness: SealedEffectWitness,
  { runId, port }: SealedEffectSource,
): DbEffectSettlement {
  const fact = dbRowEffectOf(snapshot)
  const settle = (w: SealedEffectWitness): DbEffectSettlement =>
    settleDbEffect(
      fact !== null
        ? { kind: 'bound', effectForProbe: () => fact }
        : port.kind === 'deliveries'
          ? { kind: 'wire_only' }
          : port,
      runId,
      w,
    )
  const probe = probeOf(snapshot)
  if (
    witness.kind === 'disclosure' &&
    probe !== undefined &&
    !decodedRequestOf(probe).isReadOperation
  ) {
    const { exchangeId: probeExchangeId, status } = probe
    const asWrite = settle({ kind: 'served_only', probeExchangeId, status })
    if (asWrite.kind === 'stands' && asWrite.bearing === 'upgraded') return asWrite
    // A disclosure only a later read shows claims that the write changed state: a write that changed no row did not.
    if (asWrite.kind === 'veto' && witness.carrier.kind === 'later_read_leaves') return asWrite
  }
  return settle(witness)
}

/** Whether a probe its status alone does not acknowledge landed all the same: a readback delta or a sensor's mutation. */
function provesLanding(
  snapshot: KernelInputSnapshotV1,
  witness: SealedEffectWitness,
  effects: SealedEffectSource,
): boolean {
  const settled = settledByDb(snapshot, witness, effects)
  return settled.kind === 'stands' && settled.witness.kind === 'state_delta'
}

/** The effect of a claim on state or served data, settled against the sensor plane. */
function stateEffectOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  witness: SealedEffectWitness,
  effects: SealedEffectSource,
  notServed: () => ObtainedSettlement,
): ObtainedSettlement {
  const settled = settledByDb(snapshot, witness, effects)
  if (settled.kind === 'veto')
    // A no-op of a redirect that never reached the write says nothing about the operation: no lead-wide veto.
    return acknowledgesProbe(probe)
      ? refuse(
          settled.reason,
          `sensor attestation ${settled.attestationSha256}: the write changed no row`,
        )
      : notServed()
  const { witness: effect, bearing } = settled
  switch (effect.kind) {
    case 'served_only':
      return mayStandOnSource(snapshot, probe)
        ? { kind: 'source_only', witness: effect, bearing }
        : notServed()
    case 'state_delta':
      return { kind: 'obtained', effect, bearing }
    case 'disclosure': {
      const { bearing: disclosed, probeExchangeId, ...read } = effect
      const { kind, mint } = disclosed
      if (mint === 'own')
        return refuse('own_object_disclosed', "the served body carries the actor's own host mint")
      const { scope } = claimAxesOf(snapshot)
      switch (scope) {
        // Settled here: what a defect claim's probe was served never asks for a counterparty (`witnessedReadOf`).
        case 'not_access_control':
          return {
            kind: 'source_only',
            witness: { kind: 'bare_answer', probeExchangeId, status: probe.status },
            bearing,
          }
        case 'access_control':
          return {
            kind: 'obtained',
            effect: { ...read, probeExchangeId, bearing: { kind, mint } },
            bearing,
          }
        default:
          return assertNever(scope, 'FactScope')
      }
    }
    default:
      return assertNever(effect, 'SealedEffectWitness')
  }
}
