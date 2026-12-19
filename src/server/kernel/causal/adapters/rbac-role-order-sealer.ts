/**
 * WRU-K2: the wire role-order sealer (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist).
 * It seals one transcript into the `RoleOrderPort` that `judgeRoleOrderWitness` (`../role-order-witness.ts`) judges,
 * with every reading taken from the sealed view or host custody, never a role name:
 *   - `served` / `forbidden`: the sealed outcome fold (a credited substantive `2xx`; a wire-status `403`, never a `401`);
 *   - `requestBytes`: method, exact target and verbatim request body (a lossy or cut body is `unobserved`);
 *   - `objectId` / `operation`: the one wire-minted object the request addresses and the request's address with that
 *     object elided (`../../support/request-subject-ids.ts`; a non-REST operation is `unobserved`: its object never
 *     sits in the address, so no peer witness ever discharges there and the veto stays off);
 *   - `persona` / `tenant`: the host-attested canonical actor and its host-resolved tenant;
 *   - `ledger`: every exchange of the transcript (`truncated` when the seal refuses any one of them).
 *
 * `wireEqualTierPeer` is the sealer's one production query: it searches the transcript for an `equal_tier_peer`
 * witness between the probe's actor and any holder of the required role ON THE PROBE'S OPERATION (both served their own
 * minted objects through it, both forbidden the same exact request on a third persona's object). A discharged witness
 * is wire proof the two personas are peers there, so it may only ever VETO a role-name ladder order (veto polarity: it
 * removes a confirmation, never adds one). Every unreadable reading leaves the witness undischarged (no veto).
 */
import { isStateChangingMethod } from '../../../core/http/method-semantics.ts'
import type { FactExchange } from '../../fact-graph/types.ts'
import { sealLiveEvidenceView } from '../../evidence-view/seal.ts'
import type { EvidenceView } from '../../evidence-view/types.ts'
import { evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import { hostTenantHandle } from '../../support/entity-handle.ts'
import {
  operationAt,
  requestSubject,
  subjectRow,
  type RequestSubject,
  type SubjectRow,
} from '../../support/request-subject-ids.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  projectFactEvidence,
  type CustodyArm,
} from '../../support/typed-outcome.ts'
import { judgeRoleOrderWitness, type RoleOrderPort } from '../role-order-witness.ts'

const SAME_SURFACE = need(
  { kind: 'same', a: 'x', b: 'y', axis: ['origin', 'requestPlane'] },
  'role_order_surface_unbound',
)

interface SealedRoleOrder {
  readonly port: RoleOrderPort<CustodyArm>
  /** Whether `arm` and `probe` are one handler on one surface (`arm`'s bound subject slots blanked in both). */
  readonly sameOperation: (arm: CustodyArm, probe: CustodyArm) => boolean
}

/** The sealed port over `arms` (host order) of one projection's `view`. */
function sealPort(view: EvidenceView, arms: readonly CustodyArm[]): SealedRoleOrder {
  const rows: readonly SubjectRow[] = arms.map(a => subjectRow(view, a))
  const byId = new Map(arms.map(a => [a.fact.exchangeId, a] as const))
  const subjects = new Map<string, RequestSubject>()
  const rowOf = (arm: CustodyArm): number =>
    rows.findIndex(r => r.exchangeId === arm.fact.exchangeId)
  const subjectOf = (arm: CustodyArm): RequestSubject => {
    const id = arm.fact.exchangeId
    const hit = subjects.get(id)
    if (hit) return hit
    const at = rowOf(arm)
    const s = requestSubject(view, rows.slice(0, at), rows[at]!)
    subjects.set(id, s)
    return s
  }
  const surface = (x: CustodyArm, y: CustodyArm): boolean =>
    evaluateObligationTree(SAME_SURFACE, view, {
      arms: { x: x.fact.exchangeId, y: y.fact.exchangeId },
      groups: {},
    }).ok
  const sameOperation = (arm: CustodyArm, probe: CustodyArm): boolean => {
    if (!surface(arm, probe)) return false
    if (arm.fact.transport !== 'rest' || probe.fact.transport !== 'rest') return false
    const s = subjectOf(arm)
    return s.kind === 'bound' && operationAt(rows[rowOf(probe)]!, s.positions) === s.operation
  }
  const port: RoleOrderPort<CustodyArm> = {
    view,
    served: a => outcomeAdmits(foldSealedOutcome(view, a.ref), 'ok', 'credit'),
    forbidden: a => {
      const o = foldSealedOutcome(view, a.ref)
      return o.kind === 'denied' && o.basis === 'wire_status' && o.outcome.kind === 'forbidden'
    },
    requestBytes: a => {
      const raw = view.rawBodyText(a.ref, 'request')
      const body = !('kind' in raw)
        ? view.read(raw)
        : raw.suffix === 'envelope_absent'
          ? null
          : undefined
      if (body === undefined) return { kind: 'unobserved' }
      const key = JSON.stringify([a.fact.method.toUpperCase(), a.fact.pathAndQuery, body])
      return { kind: 'bytes', key }
    },
    operation: a => {
      const s = a.fact.transport === 'rest' ? subjectOf(a) : null
      return s?.kind === 'bound' ? { kind: 'key', key: s.operation } : { kind: 'unobserved' }
    },
    objectId: a => {
      const s = subjectOf(a)
      const minter = s.kind === 'bound' ? byId.get(s.minter) : undefined
      return s.kind === 'bound' && minter
        ? { kind: 'bound', id: s.id, minter }
        : { kind: 'unbound' }
    },
    persona: a =>
      a.fact.isAnonymous || a.fact.canonicalActor === null
        ? { kind: 'unattested' }
        : { kind: 'attested', id: a.fact.canonicalActor },
    tenant: a => {
      const t = hostTenantHandle(a.fact.tenant)
      return t.kind === 'host_attested' ? { kind: 'attested', id: t.id } : { kind: 'unattested' }
    },
    credential: a => (a.fact.isAnonymous ? { kind: 'anonymous' } : { kind: 'credentialed' }),
    ledger: { kind: 'complete', arms },
    writes: arms.filter(a => isStateChangingMethod(a.fact.method)).map(a => a.fact.exchangeId),
  }
  return { port, sameOperation }
}

/**
 * Whether the sealed `exchanges` discharge an `equal_tier_peer` role-order witness between `probe`'s actor and some
 * persona of `holders`, with both personas' own-object arms on the probe's exact operation.
 */
export function wireEqualTierPeer(
  exchanges: readonly FactExchange[],
  probe: FactExchange,
  holders: readonly string[],
): boolean {
  const actor = probe.canonicalActor
  if (actor === null || probe.isAnonymous) return false
  const p = projectFactEvidence(exchanges, sealLiveEvidenceView)
  if (p === null) return false
  const arms = p.facts.map(f => p.arm(f))
  if (arms.some(a => a === null)) return false
  const ledger = arms as readonly CustodyArm[]
  const probeArm = ledger.find(a => a.fact.exchangeId === probe.exchangeId)
  if (!probeArm) return false
  const { port, sameOperation } = sealPort(p.view, ledger)
  const onProbeOp = (a: CustodyArm): boolean => sameOperation(a, probeArm)
  const of = (persona: string) => ledger.filter(a => a.fact.canonicalActor === persona)
  const own = (mine: readonly CustodyArm[]) =>
    mine.filter(a => port.served(a) && onProbeOp(a) && port.objectId(a).kind === 'bound')
  const denied = (mine: readonly CustodyArm[]) =>
    mine.filter(a => port.forbidden(a) && port.objectId(a).kind === 'bound')
  const actorArms = of(actor)
  const [actorOwn, actorDenied] = [own(actorArms), denied(actorArms)]
  if (actorOwn.length === 0 || actorDenied.length === 0) return false
  for (const holder of new Set(holders)) {
    if (holder === actor) continue
    const peerArms = of(holder)
    const [peerOwn, peerDenied] = [own(peerArms), denied(peerArms)]
    for (const actorThirdDenied of actorDenied)
      for (const peerThirdDenied of peerDenied)
        for (const actorOwnServed of actorOwn)
          for (const peerOwnServed of peerOwn) {
            const witness = {
              kind: 'equal_tier_peer',
              actorOwnServed,
              peerOwnServed,
              actorThirdDenied,
              peerThirdDenied,
            } as const
            if (judgeRoleOrderWitness(port, witness).ok) return true
          }
  }
  return false
}
