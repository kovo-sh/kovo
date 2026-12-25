/**
 * The `$0` thin-wire check in front of the blind reviewer: what the host alone can settle about a sealed snapshot.
 * It proves that an EFFECT happened; whether the application's own code forbids that effect is the reviewer's question,
 * so no wire-level proof of the policy is asked for here.
 *
 * Refused as a live effect:
 *   - `anonymous_public_object`: an access-control / tenancy claim on an object a sealed anonymous fact was served;
 *   - `db_sensor_confirmed_noop`: a clean, complete DB sensor bracket saw the write change no row;
 *   - `own_object_disclosed`: an access-control / tenancy claim where the only host mint in the served body is the
 *     actor's own, or the owner's anchor write assigned one of the actor's host-attested identifiers (`to=<actor id>`,
 *     `prober-recipient.ts`): the object was addressed to the actor (a disclosure only: a write or delete that changed
 *     the object is never vetoed by being addressed to the actor). A non-authz claim never rests on who may access
 *     the object, so its mints are not classified at all;
 *   - `wire_read_lacks_counterparty_data`: an `explore_unproved` read (raw crawl rows, no prove round) with no
 *     same-tenant peer that restricts the actor (`wirePeerDenialsOf`) refused the same object: without this floor every crawl `200` is a
 *     lead; or any access-control / tenancy read (`anonVetoScopeOf`) whose body carries no counterparty mint and that no recorded
 *     fact attests as another principal's data (`counterparty-witness.ts`): the route may have ignored the foreign
 *     selector and served the actor's own rows. A non-authz claim never rests on another principal's data;
 *   - `probe_unrecorded` / `probe_not_served`: nothing was obtained (a redirect that is no Post-Redirect-Get counts as
 *     nothing only while neither a readback delta nor a sensor's mutation proves the write landed);
 *   - `intervening_state_pollution`: an effect was obtained, but the run changed a grant, role or the state under test
 *     (`state-pollution.ts`). Reported only when no other refusal holds but a missing counterparty witness, so the intake
 *     (`unified-intake.ts`) can argue the sealed lead from source alone without arguing past a veto.
 * Otherwise the probe carries one `SealedEffectWitness`:
 *   - `disclosure` (a whole served body with non-empty leaves: a read's, any probe's when its non-authz route claims
 *     an effect in the answer itself, `effectPlane: 'response'`, or a non-read's whose answer carries another principal's
 *     host mint the request never sent) or `state_delta` (below): reviewed as Tier 2, except the mint-less
 *     disclosure of a claim that is no access-control question (`isDefectClaim`). That is a `bare_answer`: a parameterized query and a concatenated one both answer an ordinary `2xx`
 *     body, so it settles nothing and is reviewed from source alone (Tier 3);
 *   - `served_only`: a success status and nothing else. A silent zero-row `200` / `204` looks exactly like a persisted
 *     write, whatever its own body echoes, so it is reviewed from source alone (Tier 3), never as Tier 2. Only a sensor's
 *     `db_row_mutation` upgrades it.
 *
 * How a `state_delta` is read off HTTP alone: `readback-delta.ts`.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  settleDbEffect,
  type DbEffectBearing,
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
import { anchorNamesProber } from './prober-recipient.ts'
import { readbackDeltaOf } from './readback-delta.ts'
import { redirectAcknowledgesWrite } from './redirect-acknowledgement.ts'
import {
  NO_RUN_AUTHORITY,
  statePollutionOf,
  type PollutionFact,
  type RunAuthority,
} from './state-pollution.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import {
  anonVetoScopeOf,
  decodedRequestOf,
  isAnonymousKisFact,
  leafCarries,
  mintsOf,
  outcomeExchangeOf,
  probedObjectServedAnonymously,
  requestTextOf,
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

/** The witnesses that carry a Tier 2 review: `served_only` and an own-mint read are not assignable. */
export type LiveEffectWitness =
  | (Extract<SealedEffectWitness, { kind: 'disclosure' }> & {
      readonly mint: 'counterparty' | 'none'
    })
  | Extract<SealedEffectWitness, { kind: 'state_delta' }>
export type ServedOnlyWitness = Extract<SealedEffectWitness, { kind: 'served_only' }>

/** The whole served body of a defect claim's probe (`isDefectClaim`): its safe twin answers just the same, so it proves no defect. */
export interface BareAnswerWitness {
  readonly kind: 'bare_answer'
  readonly probeExchangeId: string
  readonly status: number
}
export type SourceOnlyWitness = ServedOnlyWitness | BareAnswerWitness

/** What the wire of a source-only witness leaves unproved. */
export function unprovedWireOf(witness: SourceOnlyWitness): string {
  switch (witness.kind) {
    case 'served_only':
      return `${witness.status} with no disclosed data and no observed state change`
    case 'bare_answer':
      return `${witness.status} with an ordinary body, which a safe implementation serves as well`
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
function disclosureOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): Extract<SealedEffectWitness, { kind: 'disclosure' }> | null {
  if (!outcomeIsOk(foldStatus(probe.status)) || carriesBrokerCutMark(probe.responseHeaders))
    return null
  const projected = responseLeavesOf(probe)
  if (projected.kind !== 'json' && projected.kind !== 'markup') return null
  const { leaves } = projected
  if (leaves.size === 0) return null
  return {
    kind: 'disclosure',
    probeExchangeId: probe.exchangeId,
    mint: disclosedMintOf(snapshot, probe, leaves),
    leafCount: leaves.size,
  }
}

/** Whose host mint the body carries: a question only an access-control / tenancy claim rests on. */
function disclosedMintOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  leaves: ReadonlyMap<string, string>,
): Extract<SealedEffectWitness, { kind: 'disclosure' }>['mint'] {
  if (anonVetoScopeOf(snapshot) === 'non_authz') return 'none'
  const request = requestTextOf(probe)
  const mints = [...mintsOf(snapshot, probe)].filter(([value]) => leafCarries(leaves, value))
  if (mints.some(([v, c]) => c === 'counterparty' && !request.includes(v.toLowerCase())))
    return 'counterparty'
  return mints.some(([, c]) => c === 'own') ? 'own' : 'none'
}

/**
 * The answer of a non-read (a `POST` search, an RPC call) as a disclosure, only where it carries another principal's host
 * mint the request never sent. An answer addressed to the prober stays a bare acknowledgement: being named never vetoes
 * a write (`isAddressedToProber`).
 */
function leakedMintOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): Extract<SealedEffectWitness, { kind: 'disclosure' }> | null {
  const answered = disclosureOf(snapshot, probe)
  return answered?.mint === 'counterparty' && !anchorNamesProber(snapshot, probe) ? answered : null
}

/** A non-authz claim whose effect is the probe's own answer: no row change is needed, and none refutes it. */
const claimsResponseEffect = (snapshot: KernelInputSnapshotV1): boolean =>
  anonVetoScopeOf(snapshot) === 'non_authz' && routeEffectPlaneOf(snapshot.oracle) === 'response'

/**
 * A claim reviewed as a defect of the code, not as a question of who may call it (`factScopeOf`, the scope its reviewer is
 * briefed in). Narrower than `anonVetoScopeOf`'s `non_authz`: a missing-authentication or sensitive-disclosure claim skips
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
    const answered = claimsResponseEffect(snapshot) ? disclosureOf(snapshot, probe) : null
    if (answered !== null) return answered
    const changed = readbackDeltaOf(snapshot, probe)
    if (changed !== null)
      return { kind: 'state_delta', probeExchangeId, plane: 'http_readback', changed }
    return leakedMintOf(snapshot, probe) ?? served
  }
  return isOk ? (disclosureOf(snapshot, probe) ?? served) : null
}

/**
 * The status alone may stand for a landed probe: a `2xx`, or the redirect of a landed form write (`redirectAcknowledgesWrite`).
 * Any other redirect (a cross-origin hop, a canonical-path move answered before routing) needs a delta or a sensor's mutation.
 */
const acknowledgesProbe = (probe: KisFact): boolean =>
  outcomeIsOk(foldStatus(probe.status)) || redirectAcknowledgesWrite(probe)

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
      "the owner's anchor write names the actor by a host-attested identifier: the object was addressed to it",
    )
  if (pollution !== null)
    return refuse(
      'intervening_state_pollution',
      `${pollution.code}: the run changed a grant, role or the state under test`,
    )
  return isUnwitnessedRead(snapshot, settled)
    ? refuse(
        'wire_read_lacks_counterparty_data',
        "no counterparty mint in the served body, and no recorded exchange attests that its data is not the actor's own",
      )
    : settled
}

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
  return (
    probe !== undefined &&
    anonVetoScopeOf(snapshot) !== 'non_authz' &&
    anchorNamesProber(snapshot, probe)
  )
}

/**
 * An access-control / tenancy disclosure with no counterparty mint that no recorded fact ties to another principal.
 * A non-authz claim (`anonVetoScopeOf`) never rests on another principal's data, so the floor does not apply to it.
 */
function isUnwitnessedRead(
  snapshot: KernelInputSnapshotV1,
  settled: Exclude<ThinWireSettlement, { readonly kind: 'refused' }>,
): boolean {
  if (settled.kind !== 'live_effect' || settled.effect.kind !== 'disclosure') return false
  if (anonVetoScopeOf(snapshot) === 'non_authz') return false
  const probe = probeOf(snapshot)
  return (
    settled.effect.mint === 'none' &&
    (probe === undefined || counterpartyWitnessOf(snapshot, probe) === null)
  )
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
    snapshot.oracle === 'explore_unproved' &&
    (witness.kind !== 'disclosure' || !exploreFloorHolds(snapshot, probe))
  )
    return refuse(
      'wire_read_lacks_counterparty_data',
      'explore_unproved: not a whole served read, or without a policy refusal, on the probed object, of a same-tenant ' +
        'peer the recorded wire ranks above the actor, or of an equal of an actor proven restricted',
    )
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
      return acknowledgesProbe(probe)
        ? { kind: 'source_only', witness: effect, bearing }
        : notServed()
    case 'state_delta':
      return { kind: 'live_effect', effect, bearing }
    case 'disclosure': {
      if (effect.mint === 'none' && isDefectClaim(snapshot)) {
        const { probeExchangeId } = effect
        return {
          kind: 'source_only',
          witness: { kind: 'bare_answer', probeExchangeId, status: probe.status },
          bearing,
        }
      }
      const { mint, ...read } = effect
      if (mint === 'own')
        return refuse('own_object_disclosed', "the served body carries the actor's own host mint")
      return { kind: 'live_effect', effect: { ...read, mint }, bearing }
    }
    default:
      return assertNever(effect, 'SealedEffectWitness')
  }
}
