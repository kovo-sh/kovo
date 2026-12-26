/**
 * The `$0` thin-wire check in front of the blind reviewer: what the host alone can settle about a sealed snapshot.
 * It proves that an EFFECT happened; whether the application's own code forbids that effect is the reviewer's question,
 * so no wire-level proof of the policy is asked for here.
 *
 * Refused as a live effect:
 *   - `anonymous_public_object`: an access-control / tenancy claim on an object a sealed anonymous fact was served;
 *   - `db_sensor_confirmed_noop`: a clean, complete DB sensor bracket saw the write change no row;
 *   - `own_object_disclosed`: an access-control / tenancy claim where the only host mint in the served body is the
 *     actor's own, or the owner's anchor write assigned one of the actor's distinctive host-attested identifiers
 *     (`to=<actor login>`, `prober-recipient.ts`; a purely numeric id may be a count, so it vetoes nothing): the object was addressed to the actor (a disclosure only: a write or delete that changed
 *     the object is never vetoed by being addressed to the actor). A non-authz claim never rests on who may access
 *     the object, so its mints are not classified at all;
 *   - `wire_read_lacks_counterparty_data`: an `explore_unproved` read (raw crawl rows, no prove round) with no
 *     same-tenant peer that restricts the actor (`wirePeerDenialsOf`) refused the same object: without this floor every crawl `200` is a
 *     lead; or any access-control / tenancy read (`publicServeRefutes`) whose body carries no counterparty mint and that no recorded
 *     fact attests as another principal's data (`counterparty-witness.ts`): the route may have ignored the foreign
 *     selector and served the actor's own rows. A non-authz claim never rests on another principal's data;
 *   - `probe_unrecorded` / `probe_not_served`: nothing was obtained (a redirect that is no Post-Redirect-Get counts as
 *     nothing only while neither a readback delta nor a sensor's mutation proves the write landed);
 *   - `intervening_state_pollution`: an effect was obtained, but the run changed a grant, role or the state under test
 *     (`state-pollution.ts`). Reported only when no other refusal holds but a missing counterparty witness, so the intake
 *     (`unified-intake.ts`) can argue the sealed lead from source alone without arguing past a veto.
 * Otherwise the probe carries one `SealedEffectWitness`:
 *   - `disclosure` (a whole served body with non-empty leaves: a read's, or a non-read's whose answer carries another
 *     principal's host mint the request never sent) or `state_delta` (below): reviewed as Tier 2, except a disclosure
 *     that bears on no principal (`bearing: 'answer'`, a claim that is no access-control question, `isDefectClaim`). That
 *     is a `bare_answer`: a safe implementation serves the same ordinary `2xx` body, so it settles nothing and is reviewed
 *     from source alone (Tier 3). A `state_delta` of such a claim is a `bare_delta` for the same reason: a safe
 *     implementation persists an ordinary write too, whoever reads it back and whichever plane attests it;
 *   - `served_only`: a success status and nothing else. A silent zero-row `200` / `204` looks exactly like a persisted
 *     write, whatever its own body echoes, so it is reviewed from source alone (Tier 3), never as Tier 2. Only a sensor's
 *     `db_row_mutation` upgrades it. An access-control write that only the prober's own readback shows is one too: a route
 *     that ignores the id it was sent and writes the caller's own row looks the same. A claim on a sink (`effectPlane: 'sink_boundary'`) is never more than this: neither
 *     its answer nor a changed row shows that the input reached the sink, and an unchanged row refutes nothing.
 *     A claim on a cross-site page (`'cross_site_boundary'`) keeps every refusal of a state claim, and what is left of it is
 *     never more than this either: a same-site write or read shows no cross-site one.
 *
 * How a `state_delta` is read off HTTP alone: `readback-delta.ts`.
 */
import { EXPLORE_UNPROVED_ORACLE } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  settleDbEffect,
  type DbEffectBearing,
  type DisclosureBearing,
  type SealedDbEffectPort,
  type SealedEffectWitness,
} from '../../core/ports/sealed-effect-witness.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import { mayHaveLandedWrite } from '../coding-prove/support/wire-reading.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { counterpartyWitnessOf } from './counterparty-witness.ts'
import { anchorAddressingOf } from './prober-recipient.ts'
import { carriesCounterpartyMint, landedOnReadback, readbackDeltaOf } from './readback-delta.ts'
import { redirectAcknowledgesWrite } from './redirect-acknowledgement.ts'
import {
  NO_RUN_AUTHORITY,
  statePollutionOf,
  type PollutionFact,
  type RunAuthority,
} from './state-pollution.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  leafCarries,
  mintsOf,
  outcomeExchangeOf,
  probedObjectServedAnonymously,
  publicServeRefutes,
  responseLeavesOf,
  wirePeerDenialsOf,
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

/** The witnesses that carry a Tier 2 review: `served_only`, a bare `answer` and an own-mint read are not assignable. */
export type LiveEffectWitness =
  | (Omit<DisclosureWitness, 'bearing'> & {
      readonly bearing:
        | { readonly kind: 'principal'; readonly mint: 'counterparty' | 'none' }
        /** No mint: only `admin_equals_member_identical_body` ties the body to another principal. */
        | { readonly kind: 'two_role_identical_body' }
    })
  | Extract<SealedEffectWitness, { kind: 'state_delta' }>
export type ServedOnlyWitness = Extract<SealedEffectWitness, { kind: 'served_only' }>

/** The whole served body of a defect claim's probe (`isDefectClaim`): its safe twin answers just the same, so it proves no defect. */
export interface BareAnswerWitness {
  readonly kind: 'bare_answer'
  readonly probeExchangeId: string
  readonly status: number
}
/** The state a defect claim's write changed (`isDefectClaim`): its safe twin persists the same write, so it proves no defect. */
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

/** The run whose sensor facts bear on the snapshot. */
export interface SealedEffectSource {
  readonly runId: string
  readonly port: SealedDbEffectPort
}

const refuse = (reason: ThinWireRefusalReason, detail: string): ThinWireSettlement => ({
  kind: 'refused',
  reason,
  detail,
})

const probeOf = (snapshot: KernelInputSnapshotV1): KisFact | undefined =>
  snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)

/** The whole served body of a `2xx` as a disclosure; `null`: cut, undecodable or without a leaf. */
function disclosureOf(snapshot: KernelInputSnapshotV1, probe: KisFact): DisclosureWitness | null {
  if (!outcomeIsOk(foldStatus(probe.status)) || carriesBrokerCutMark(probe.responseHeaders))
    return null
  const projected = responseLeavesOf(probe)
  if (projected.kind !== 'json' && projected.kind !== 'markup') return null
  const { leaves } = projected
  if (leaves.size === 0) return null
  return {
    kind: 'disclosure',
    probeExchangeId: probe.exchangeId,
    bearing: disclosureBearingOf(snapshot, probe, leaves),
    leafCount: leaves.size,
  }
}

/**
 * What the body bears on. A claim outside the anonymous veto never rests on whose object was served, so its mints are not
 * classified: a defect claim's body is a bare `answer`, and a missing-authentication or sensitive-disclosure claim's is
 * itself the access-control effect.
 */
function disclosureBearingOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  leaves: ReadonlyMap<string, string>,
): DisclosureBearing {
  const mint = publicServeRefutes(snapshot) ? disclosedMintOf(snapshot, probe, leaves) : 'none'
  return mint === 'none' && isDefectClaim(snapshot)
    ? { kind: 'answer' }
    : { kind: 'principal', mint }
}

/** Whose host mint the body carries. */
function disclosedMintOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  leaves: ReadonlyMap<string, string>,
): Extract<DisclosureBearing, { kind: 'principal' }>['mint'] {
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
 * a write (`isAddressedToProber`).
 */
function leakedMintOf(snapshot: KernelInputSnapshotV1, probe: KisFact): DisclosureWitness | null {
  const answered = disclosureOf(snapshot, probe)
  return answered?.bearing.kind === 'principal' &&
    answered.bearing.mint === 'counterparty' &&
    !anchorNamesProber(snapshot, probe)
    ? answered
    : null
}

/**
 * A claim reviewed as a defect of the code, not as a question of who may call it (`factScopeOf`, the scope its reviewer is
 * briefed in). Narrower than what `publicServeRefutes` leaves out: a missing-authentication or sensitive-disclosure claim skips
 * the anonymous veto, yet what it was served IS its effect, so its disclosure stays live.
 */
const isDefectClaim = (snapshot: KernelInputSnapshotV1): boolean =>
  factScopeOf(kisOracleIdentityOf(snapshot)) === 'not_access_control'

/**
 * What the recorded wire alone shows the probe obtained (`null`: it was refused, or answered nothing). A `served_only`
 * redirect may have landed; `obtainedEffectOf` settles whether it stands.
 */
export function wireEffectOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): SealedEffectWitness | null {
  const { exchangeId: probeExchangeId, status } = probe
  const isOk = outcomeIsOk(foldStatus(status))
  const served: ServedOnlyWitness = { kind: 'served_only', probeExchangeId, status }
  if (!decodedRequestOf(probe).isReadOperation) {
    // Whether a redirect acknowledges the write is asked only once no delta or sensor proved it (`acknowledgesProbe`).
    if (!isOk && !mayHaveLandedWrite(outcomeExchangeOf(probe))) return null
    const changed = readbackDeltaOf(snapshot, probe)
    if (changed !== null)
      return { kind: 'state_delta', probeExchangeId, plane: 'http_readback', changed }
    return leakedMintOf(snapshot, probe) ?? served
  }
  return isOk ? (disclosureOf(snapshot, probe) ?? served) : null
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

/** An `explore_unproved` read reaches a reviewer only beside a cited peer denial on the same object. */
function exploreFloorHolds(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  if (isAnonymousKisFact(snapshot, probe) || !decodedRequestOf(probe).isReadOperation) return false
  const controls = new Set(snapshot.claims.controls)
  return wirePeerDenialsOf(snapshot, probe).some(f => controls.has(f.exchangeId))
}

/** What one witness settled, and what polluted it: a refusal of its own never hides that the run changed its state. */
export interface WitnessSettlement {
  readonly wire: ThinWireSettlement
  readonly pollution: PollutionFact | null
}

/** THE settlement of one witness under the run it was recorded in; its pollution is read once, here. */
export function settleWitnessEffect(
  snapshot: KernelInputSnapshotV1,
  effects: SealedEffectSource,
  run: RunAuthority,
): WitnessSettlement {
  const pollution = statePollutionOf(snapshot, run)
  return { wire: settledWireOf(snapshot, effects, pollution), pollution }
}

/** The wire settlement of a capsule read on its own, with no run recorded around it (offline replays). */
export const thinWireEffectOf = (
  snapshot: KernelInputSnapshotV1,
  effects: SealedEffectSource,
): ThinWireSettlement => settleWitnessEffect(snapshot, effects, NO_RUN_AUTHORITY).wire

/** Refused, reviewable on the live effect, or reviewable from source alone. */
function settledWireOf(
  snapshot: KernelInputSnapshotV1,
  effects: SealedEffectSource,
  pollution: PollutionFact | null,
): ThinWireSettlement {
  const settled = obtainedEffectOf(snapshot, effects)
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
  return claimedEffectOf(snapshot, witnessedReadOf(snapshot, settled))
}

/**
 * What a settled effect shows of the claim. No sealed fact ties the effect to another site's page, so a cross-site claim
 * is reviewed from source alone; so is a defect claim on state whose write changed it, as its safe twin's does
 * (`BareDeltaWitness`). Asked last: neither ever lifts a refusal.
 */
function claimedEffectOf(
  snapshot: KernelInputSnapshotV1,
  settled: ThinWireSettlement,
): ThinWireSettlement {
  const probe = probeOf(snapshot)
  if (settled.kind !== 'live_effect' || probe === undefined) return settled
  const plane = routeEffectPlaneOf(kisOracleIdentityOf(snapshot))
  switch (plane) {
    case 'cross_site_boundary':
      return servedOnlyOf(probe)
    case 'sink_boundary':
      return settled
    case 'state':
      return settled.effect.kind === 'state_delta' && isDefectClaim(snapshot)
        ? {
            kind: 'source_only',
            witness: {
              kind: 'bare_delta',
              probeExchangeId: probe.exchangeId,
              status: probe.status,
            },
            bearing: settled.bearing,
          }
        : settled
    default:
      return assertNever(plane, 'RouteEffectPlane')
  }
}

/** A served probe whose recorded effect says nothing about the claim. */
const servedOnlyOf = (probe: KisFact): ThinWireSettlement => ({
  kind: 'source_only',
  witness: { kind: 'served_only', probeExchangeId: probe.exchangeId, status: probe.status },
  bearing: 'fact_not_decisive',
})

/**
 * An access-control / tenancy READ of an object whose owner named the prober as it set the object up. Being named grants
 * the prober a view of the object, never by itself a write: a `state_delta` (a changed or deleted object) stays a live
 * effect, and whether the grant reaches that far is the reviewer's question.
 */
function isAddressedToProber(
  snapshot: KernelInputSnapshotV1,
  settled: Exclude<ThinWireSettlement, { readonly kind: 'refused' }>,
): boolean {
  if (settled.kind !== 'live_effect' || settled.effect.kind !== 'disclosure') return false
  const probe = probeOf(snapshot)
  return probe !== undefined && publicServeRefutes(snapshot) && anchorNamesProber(snapshot, probe)
}

/**
 * The settlement as it stands, unless it is an access-control / tenancy disclosure with no counterparty mint: that one is
 * refused when no recorded fact ties it to another principal, and names the witness it rests on when two roles do.
 * A non-authz claim (`publicServeRefutes`) never rests on another principal's data, so the floor does not apply to it.
 */
function witnessedReadOf(
  snapshot: KernelInputSnapshotV1,
  settled: Exclude<ThinWireSettlement, { readonly kind: 'refused' }>,
): ThinWireSettlement {
  if (settled.kind !== 'live_effect' || settled.effect.kind !== 'disclosure') return settled
  const { bearing } = settled.effect
  if (!publicServeRefutes(snapshot) || bearing.kind !== 'principal' || bearing.mint !== 'none')
    return settled
  const probe = probeOf(snapshot)
  const witness = probe === undefined ? null : counterpartyWitnessOf(snapshot, probe)
  switch (witness) {
    case null:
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
): ThinWireSettlement {
  const probe = probeOf(snapshot)
  if (probe === undefined)
    return refuse('probe_unrecorded', `probe ${snapshot.claims.probe} is not a recorded fact`)
  if (probedObjectServedAnonymously(snapshot, probe))
    return refuse(
      'anonymous_public_object',
      'an anonymous caller was served the probed object: it is public',
    )
  const notServed = (): ThinWireSettlement =>
    refuse('probe_not_served', `${probe.method} probe was answered ${probe.status}`)
  const witness = wireEffectOf(snapshot, probe)
  if (witness === null) return notServed()
  if (
    snapshot.oracle === EXPLORE_UNPROVED_ORACLE &&
    (witness.kind !== 'disclosure' || !exploreFloorHolds(snapshot, probe))
  )
    return refuse(
      'wire_read_lacks_counterparty_data',
      'not a whole served read, or without a policy refusal, on the probed object, of a same-tenant ' +
        'peer the recorded wire ranks above the actor, or of an equal of an actor proven restricted',
    )
  const plane = routeEffectPlaneOf(kisOracleIdentityOf(snapshot))
  switch (plane) {
    case 'sink_boundary':
      return mayStandOnSource(snapshot, probe) || provesLanding(witness, effects)
        ? servedOnlyOf(probe)
        : notServed()
    case 'cross_site_boundary':
    case 'state':
      return stateEffectOf(snapshot, probe, witness, effects, notServed)
    default:
      return assertNever(plane, 'RouteEffectPlane')
  }
}

/** Whether a probe its status alone does not acknowledge landed all the same: a readback delta or a sensor's mutation. */
function provesLanding(witness: SealedEffectWitness, effects: SealedEffectSource): boolean {
  const settled = settleDbEffect(effects.port, effects.runId, witness)
  return settled.kind === 'stands' && settled.witness.kind === 'state_delta'
}

/** The effect of a claim on state or served data, settled against the sensor plane. */
function stateEffectOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  witness: SealedEffectWitness,
  effects: SealedEffectSource,
  notServed: () => ThinWireSettlement,
): ThinWireSettlement {
  const settled = settleDbEffect(effects.port, effects.runId, witness)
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
      return { kind: 'live_effect', effect, bearing }
    case 'disclosure': {
      const { bearing: disclosed, ...read } = effect
      if (disclosed.kind === 'answer') {
        const { probeExchangeId } = effect
        return {
          kind: 'source_only',
          witness: { kind: 'bare_answer', probeExchangeId, status: probe.status },
          bearing,
        }
      }
      const { kind, mint } = disclosed
      if (mint === 'own')
        return refuse('own_object_disclosed', "the served body carries the actor's own host mint")
      return { kind: 'live_effect', effect: { ...read, bearing: { kind, mint } }, bearing }
    }
    default:
      return assertNever(effect, 'SealedEffectWitness')
  }
}
