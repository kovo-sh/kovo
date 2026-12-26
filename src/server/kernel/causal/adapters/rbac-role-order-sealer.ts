/**
 * WRU-K2: the wire role-order sealer (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist).
 * It seals one transcript into the `RoleOrderPort` that `judgeRoleOrderWitness` (`../role-order-witness.ts`) judges,
 * with every reading taken from the sealed view or host custody, never a role name:
 *   - `served` / `forbidden`: the sealed outcome fold (a credited substantive `2xx`; a wire-status `403`, or a `2xx`
 *     clean typed GraphQL / tRPC / JSON-RPC `forbidden` envelope over the sealed raw body (`isTypedEnvelopeForbidden`,
 *     the one typed-denial reading), never a `401`);
 *   - `requestBytes`: method, exact target and verbatim request body (a lossy or cut body is `unobserved`);
 *   - `objectId` / `operation`: the one wire-minted object the request addresses and the request's address with that
 *     object elided (`../../support/request-subject-ids.ts`; a non-REST operation is `unobserved`: its object never
 *     sits in the address, so no peer witness ever discharges there and the veto stays off);
 *   - `persona` / `tenant`: the host-attested canonical actor and its host-resolved tenant;
 *   - `ledger`: every exchange of the transcript (`truncated` when the seal refuses any one of them);
 *   - `separatingSoftForbidden` / `softTemplated` (DJ-SDR S2): the ONE soft-denial differential
 *     (`assessSealedViewSoftDenial`) read through this port's own sealed view, persona-only (the actor's persona is
 *     the only non-veto principal, the superior's the only replay one; no role name and no rank ever enters), bounded by
 *     the witness probe; `forbidden` stays the wire `403` alone.
 *
 * `sealWireRoleOrderDominance` is the sealer's one production query: it searches the transcript for role-order witnesses
 * between the probe's actor and the holders of the required role. An `equal_tier_peer` witness ON THE PROBE'S OPERATION
 * (both served their own minted objects through it, both forbidden the same exact request on a third persona's object)
 * or a capability dominance of the actor over a holder is wire proof the actor is not below that holder (veto polarity:
 * it removes a confirmation, never adds one). A global or scoped capability dominance of a holder over the actor, with
 * the probe as its probe and a pre-probe separating pair bound to an object a third persona minted, is wire proof the
 * actor IS below (positive polarity), and only ever counts when no holder refutes. Every unreadable reading leaves its
 * witness undischarged. A separating pair is proposed on either denial basis: a wire `403`, or a soft-200 refusal the
 * differential proves (both polarities; the judge re-proves it bounded by the witness probe).
 * A mint feeds both polarities, so when the two `CreateReading`s of the transcript differ it is sealed under each: a
 * refutation under EITHER reading refutes, and a dominance or a bound object credits only when BOTH agree.
 * An unrecorded request header plane is polarity-aware the same way: it never seals a served own read or an exact
 * third-object denial, so a missing refutation proves nothing while the actor, a holder or an unattested sender has such
 * an arm, or while one leaves a request undecodable for first sight (`refutationReadable`), and no dominance credits.
 */
import { isStateChangingMethod } from '../../../core/http/method-semantics.ts'
import type { FactExchange } from '../../fact-graph/types.ts'
import { sealLiveEvidenceView } from '../../evidence-view/seal.ts'
import { isHttp2xx } from '../../fact-graph/predicates.ts'
import type { EvidenceView } from '../../evidence-view/types.ts'
import { evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import { hostTenantHandle, victimPrivateObjectHandle } from '../../support/entity-handle.ts'
import {
  createReadingsDiffer,
  firstCreateMint,
  shownAtExactSlot,
  type CreateReading,
} from '../../support/first-sight.ts'
import { extractRequestAddressSurface } from '../../support/object-address.ts'
import { isTypedEnvelopeForbidden } from '../../support/typed-envelope-denial.ts'
import {
  jsonRpcAllAuthRefused,
  jsonRpcBatchAllServed,
  readJsonRpcCalls,
  type JsonRpcCallReading,
} from '../../../protocol/operation-ir.ts'
import {
  assessSealedViewSoftDenial,
  sealedViewTemplate,
} from '../../support/rbac-wire-soft-denial.ts'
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
import {
  judgeRoleOrderWitness,
  type ActorDeniedBasis,
  type CoveragePair,
  type RoleOrderPort,
  type RoleOrderWitnessKind,
  type SoftDenialReading,
} from '../role-order-witness.ts'

const SAME_SURFACE = need(
  { kind: 'same', a: 'x', b: 'y', axis: ['origin', 'requestPlane'] },
  'role_order_surface_unbound',
)

interface SealedRoleOrder {
  readonly view: EvidenceView
  /** One first-sight ledger row per arm, in host order. */
  readonly rows: readonly SubjectRow[]
  readonly port: RoleOrderPort<CustodyArm>
  /** Whether `arm` and `probe` are one handler on one surface (`arm`'s bound subject slots blanked in both). */
  readonly sameOperation: (arm: CustodyArm, probe: CustodyArm) => boolean
  /**
   * Search-only prefilter: whether the soft template `actorDenied` carries is provable before `probe` against the
   * superior's persona on one representative receipt (it only withholds proposals; the judge re-proves every pair).
   */
  readonly softBefore: (
    actorDenied: CustodyArm,
    superiorServed: CustodyArm,
    probe: CustodyArm,
  ) => boolean
}

/** The sealed port over `arms` (host order) of one projection's `view`, every mint read under `creates`. */
function sealPort(
  view: EvidenceView,
  arms: readonly CustodyArm[],
  rows: readonly SubjectRow[],
  creates: CreateReading,
): SealedRoleOrder {
  const byId = new Map(arms.map(a => [a.fact.exchangeId, a] as const))
  const subjects = new Map<string, RequestSubject>()
  const rowOf = (arm: CustodyArm): number =>
    rows.findIndex(r => r.exchangeId === arm.fact.exchangeId)
  const subjectOf = (arm: CustodyArm): RequestSubject => {
    const id = arm.fact.exchangeId
    const hit = subjects.get(id)
    if (hit) return hit
    const at = rowOf(arm)
    const s = requestSubject(view, rows.slice(0, at), rows[at]!, creates)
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
  const requestBytes: RoleOrderPort<CustodyArm>['requestBytes'] = a => {
    const raw = view.rawBodyText(a.ref, 'request')
    const body = !('kind' in raw)
      ? view.read(raw)
      : raw.suffix === 'envelope_absent'
        ? null
        : undefined
    if (body === undefined) return { kind: 'unobserved' }
    const key = JSON.stringify([a.fact.method.toUpperCase(), a.fact.pathAndQuery, body])
    return { kind: 'bytes', key }
  }
  // One outcome fold per arm (the view and arms are immutable): every witness judgement re-reads the same arms.
  const outcomes = new Map<string, ReturnType<typeof foldSealedOutcome>>()
  const outcomeOf = (a: CustodyArm): ReturnType<typeof foldSealedOutcome> => {
    const hit = outcomes.get(a.fact.exchangeId)
    if (hit) return hit
    const o = foldSealedOutcome(view, a.ref)
    outcomes.set(a.fact.exchangeId, o)
    return o
  }
  const served = (a: CustodyArm): boolean => outcomeAdmits(outcomeOf(a), 'ok', 'credit')
  const soft = softReadings(view, arms, requestBytes, served)
  const port: RoleOrderPort<CustodyArm> = {
    view,
    served,
    forbidden: a => {
      const o = outcomeOf(a)
      if (o.kind !== 'denied' || o.outcome.kind !== 'forbidden') return false
      return o.basis === 'wire_status' || typedEnvelopeForbidden(view, a)
    },
    separatingSoftForbidden: (actorDenied, superiorServed, probe) =>
      soft.reading(actorDenied, superiorServed, probe),
    softTemplated: soft.templated,
    requestBytes,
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
  return { view, rows, port, sameOperation, softBefore: soft.before }
}

/** The complete sealed raw body text of one plane (`null`: absent, lossy or cut). */
function rawText(view: EvidenceView, a: CustodyArm, plane: 'request' | 'response'): string | null {
  const raw = view.rawBodyText(a.ref, plane)
  return 'kind' in raw ? null : view.read(raw)
}

/**
 * A `2xx` envelope denial (the sealed fold's `envelope` basis) credits as an authorization refusal only through the ONE
 * typed-denial reading over the sealed raw body and the sealed decoded operation (a clean single-operation `forbidden`
 * envelope: every error a structured denial code, no surviving data; a batch never reads here).
 */
function typedEnvelopeForbidden(view: EvidenceView, a: CustodyArm): boolean {
  const op = view.decodedOperation(a.ref)
  return op.ok && isTypedEnvelopeForbidden(a.fact.status, rawText(view, a, 'response'), op.value)
}

/** The host-attested persona of an arm's sender (`null`: anonymous or unattested). */
const personaOf = (f: FactExchange): string | null => (f.isAnonymous ? null : f.canonicalActor)

/**
 * The port's soft-200 readings over one sealed view (memoized per arm triple; the view and arms are immutable):
 * `reading` runs the one differential with `denied`'s persona the only non-veto principal and `replay`'s the only
 * replay one, bounded by `cutoff`; `templated` is an arm whose (persona, skeleton) is a proven refusal template.
 */
function softReadings(
  view: EvidenceView,
  arms: readonly CustodyArm[],
  requestBytes: RoleOrderPort<CustodyArm>['requestBytes'],
  served: (a: CustodyArm) => boolean,
) {
  const facts = arms.map(a => a.fact)
  const byId = new Map(arms.map(a => [a.fact.exchangeId, a] as const))
  const memo = new Map<string, SoftDenialReading<CustodyArm>>()
  const reading = (
    denied: CustodyArm,
    replay: CustodyArm,
    cutoff: CustodyArm | null,
  ): SoftDenialReading<CustodyArm> => {
    const ids = [denied, replay, cutoff].map(a => a?.fact.exchangeId ?? null)
    const key = JSON.stringify(ids)
    const hit = memo.get(key)
    if (hit) return hit
    const [low, high] = [personaOf(denied.fact), personaOf(replay.fact)]
    const v =
      low === null || high === null || low === high
        ? ({ ok: false, code: 'soft_denial_candidate_ineligible' } as const)
        : assessSealedViewSoftDenial(denied.fact, replay.fact, facts, {
            view,
            cutoff: cutoff?.ref ?? null,
            principalOf: f => personaOf(f) ?? '',
            vetoPrincipal: f => personaOf(f) !== low,
            replayPrincipal: f => personaOf(f) === high,
          })
    const out: SoftDenialReading<CustodyArm> = v.ok
      ? {
          kind: 'soft_denied',
          skeleton: v.skeleton,
          corroborating: v.corroboratingIds.flatMap(i => byId.get(i) ?? []),
        }
      : { kind: 'not_soft', code: v.code }
    memo.set(key, out)
    return out
  }
  const byBytes = new Map<string, CustodyArm[]>()
  // One skeleton read per arm: each 2xx skeleton's senders and each (persona, skeleton)'s distinct requests. These are
  // necessary conditions of the differential (a template no other sender's 2xx carries, received on >= 2 distinct
  // requests), so only a real candidate pays for the full transcript judgement.
  const skeletonOf = new Map<string, string>()
  const senders = new Map<string, Set<string | null>>()
  const requests = new Map<string, Set<string>>()
  for (const a of arms) {
    const k = requestBytes(a)
    if (k.kind === 'bytes') byBytes.set(k.key, [...(byBytes.get(k.key) ?? []), a])
    const sk = isHttp2xx(a.fact.status) ? sealedViewTemplate(view, a.ref) : null
    if (sk === null) continue
    skeletonOf.set(a.fact.exchangeId, sk)
    const who = personaOf(a.fact)
    senders.set(sk, (senders.get(sk) ?? new Set()).add(who))
    const rk = JSON.stringify([who, sk])
    requests.set(
      rk,
      (requests.get(rk) ?? new Set()).add(k.kind === 'bytes' ? k.key : a.fact.exchangeId),
    )
  }
  const candidate = (sk: string, mine: string): boolean =>
    senders.get(sk)?.size === 1 && (requests.get(JSON.stringify([mine, sk]))?.size ?? 0) >= 2
  // Template identity: a (persona, skeleton) is a proven refusal template once ONE of its receipts is proven against a
  // distinct persona's served exact-bytes mirror (one judgement per replay persona: the differential reads every
  // receipt of the skeleton itself, so every receipt carries the proven template).
  const provenMemo = new Map<string, boolean>()
  const proven = (mine: string, sk: string): boolean => {
    const key = JSON.stringify([mine, sk])
    const hit = provenMemo.get(key)
    if (hit !== undefined) return hit
    const tried = new Set<string>()
    let out = false
    for (const a of arms) {
      if (out) break
      if (personaOf(a.fact) !== mine || skeletonOf.get(a.fact.exchangeId) !== sk) continue
      const k = requestBytes(a)
      for (const r of k.kind === 'bytes' ? (byBytes.get(k.key) ?? []) : []) {
        const high = personaOf(r.fact)
        if (high === null || high === mine || tried.has(high) || !served(r)) continue
        tried.add(high)
        if (reading(a, r, null).kind === 'soft_denied') {
          out = true
          break
        }
      }
    }
    provenMemo.set(key, out)
    return out
  }
  const templated = (a: CustodyArm): boolean => {
    const sk = skeletonOf.get(a.fact.exchangeId),
      mine = personaOf(a.fact)
    return sk !== undefined && mine !== null && candidate(sk, mine) && proven(mine, sk)
  }
  // The template bounded by one probe, read on its first receipt the superior's persona mirrors (search prefilter).
  const beforeMemo = new Map<string, boolean>()
  const before = (denied: CustodyArm, replay: CustodyArm, probe: CustodyArm): boolean => {
    const [mine, high] = [personaOf(denied.fact), personaOf(replay.fact)]
    const sk = skeletonOf.get(denied.fact.exchangeId)
    if (mine === null || high === null || sk === undefined) return false
    const key = JSON.stringify([mine, sk, high, probe.fact.exchangeId])
    const hit = beforeMemo.get(key)
    if (hit !== undefined) return hit
    let out = false
    for (const a of arms) {
      if (personaOf(a.fact) !== mine || skeletonOf.get(a.fact.exchangeId) !== sk) continue
      const k = requestBytes(a)
      const r = (k.kind === 'bytes' ? (byBytes.get(k.key) ?? []) : []).find(
        x => personaOf(x.fact) === high && served(x),
      )
      if (r === undefined) continue
      out = reading(a, r, probe).kind === 'soft_denied'
      break
    }
    beforeMemo.set(key, out)
    return out
  }
  return { reading, templated, before }
}

/** One sealed transcript around the probe: the port, the complete ledger and the probe's own arm. */
interface SealedTranscript extends SealedRoleOrder {
  readonly ledger: readonly CustodyArm[]
  readonly probe: CustodyArm
  readonly actor: string
  readonly creates: CreateReading
}

/**
 * Seals `exchanges` around `probe`, once per {@link CreateReading} that reads the transcript differently, `credited`
 * first (`null`: an anonymous probe, or any exchange the seal refuses).
 */
function sealTranscript(
  exchanges: readonly FactExchange[],
  probe: FactExchange,
): readonly [SealedTranscript, ...SealedTranscript[]] | null {
  const actor = probe.canonicalActor
  if (actor === null || probe.isAnonymous) return null
  const p = projectFactEvidence(exchanges, sealLiveEvidenceView)
  if (p === null) return null
  const arms = p.facts.map(f => p.arm(f))
  if (arms.some(a => a === null)) return null
  const ledger = arms as readonly CustodyArm[]
  const probeArm = ledger.find(a => a.fact.exchangeId === probe.exchangeId)
  if (!probeArm) return null
  const rows = ledger.map(a => subjectRow(p.view, a))
  const under = (creates: CreateReading): SealedTranscript => ({
    ...sealPort(p.view, ledger, rows, creates),
    ledger,
    probe: probeArm,
    actor,
    creates,
  })
  const sights = rows.map(r => r.sight)
  const credited = under('credited')
  return createReadingsDiffer(p.view, sights) ? [credited, under('answered')] : [credited]
}

const armsOf = (t: SealedTranscript, persona: string): readonly CustodyArm[] =>
  t.ledger.filter(a => a.fact.canonicalActor === persona)

/**
 * Whether the transcript discharges an `equal_tier_peer` witness between the probe's actor and `holder`, with both
 * personas' own-object arms on the probe's exact operation.
 */
function equalTierPeer(t: SealedTranscript, holder: string): boolean {
  const { port, sameOperation } = t
  const own = (mine: readonly CustodyArm[]) =>
    mine.filter(
      a => admitted(port, a) && sameOperation(a, t.probe) && port.objectId(a).kind === 'bound',
    )
  const denied = (mine: readonly CustodyArm[]) =>
    mine.filter(a => port.forbidden(a) && port.objectId(a).kind === 'bound')
  const actorArms = armsOf(t, t.actor)
  const [actorOwn, actorDenied] = [own(actorArms), denied(actorArms)]
  if (actorOwn.length === 0 || actorDenied.length === 0 || holder === t.actor) return false
  const peerArms = armsOf(t, holder)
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
  return false
}

type DominanceKind = Extract<
  RoleOrderWitnessKind,
  'global_capability_dominance' | 'scoped_capability_dominance'
>

/** Served on the wire AND never a soft refusal template (the judge's own `admitted`). */
const admitted = (port: RoleOrderPort<CustodyArm>, a: CustodyArm): boolean =>
  port.served(a) && !port.softTemplated(a)

/**
 * The covering superior mirror of one actor arm (search only; the judge re-checks the span): a non-write mirror first,
 * else the latest mirror the host orders after the actor's arm (a superior write mirror only ever closes the witness
 * span, so one sent before the actor's arm never stands in for a later one), else the first.
 */
function coverageMirror(
  t: SealedTranscript,
  actor: CustodyArm,
  mirrors: readonly CustodyArm[],
): CustodyArm | undefined {
  const writes = new Set(t.port.writes)
  return (
    mirrors.find(s => !writes.has(s.fact.exchangeId)) ??
    mirrors.findLast(s => t.view.order(actor.ref, s.ref) === 'before') ??
    mirrors[0]
  )
}

/** Each persona arm whose request bytes the seal read whole, keyed by those bytes (an unreadable arm is never a mirror). */
function byRequest(port: RoleOrderPort<CustodyArm>, arms: readonly CustodyArm[]) {
  const out = new Map<string, CustodyArm[]>()
  for (const a of arms) {
    const k = port.requestBytes(a)
    if (k.kind === 'bytes') out.set(k.key, [...(out.get(k.key) ?? []), a])
  }
  return (a: CustodyArm): readonly CustodyArm[] => {
    const k = port.requestBytes(a)
    return k.kind === 'bytes' ? (out.get(k.key) ?? []) : []
  }
}

/**
 * Whether some `global_capability_dominance` or `scoped_capability_dominance` witness discharges `superior` over
 * `inferior` with one of `probes` (served `inferior` arms) as its probe. `separating` admits the separating pair
 * (superior served, inferior denied on one exact request: a wire `403`, or a soft-200 refusal template). Every candidate
 * is judged by `judgeRoleOrderWitness`; the search only proposes arms, so an unmet obligation leaves the order
 * undischarged.
 */
function capabilityDominance(
  t: SealedTranscript,
  superior: string,
  inferior: string,
  probes: readonly CustodyArm[],
  separating: (superiorServed: CustodyArm, inferiorDenied: CustodyArm) => boolean,
): DominanceKind | null {
  const { port } = t
  const [sup, inf] = [armsOf(t, superior), armsOf(t, inferior)]
  const mirrors = byRequest(port, sup)
  const pairs: {
    readonly superiorServed: CustodyArm
    readonly actorDenied: CustodyArm
    readonly actorDeniedBasis: ActorDeniedBasis
  }[] = []
  const denials = inf.flatMap((a): (readonly [CustodyArm, ActorDeniedBasis])[] =>
    port.forbidden(a)
      ? [[a, 'wire_403'] as const]
      : port.softTemplated(a)
        ? [[a, 'soft_200'] as const]
        : [],
  )
  for (const [actorDenied, actorDeniedBasis] of denials)
    for (const superiorServed of mirrors(actorDenied))
      if (admitted(port, superiorServed) && separating(superiorServed, actorDenied))
        pairs.push({ superiorServed, actorDenied, actorDeniedBasis })
  if (pairs.length === 0) return null
  // Global: every inferior arm it was not forbidden on, mirrored by the superior (served wherever it was served).
  const coverage: CoveragePair<CustodyArm>[] = []
  for (const a of inf.filter(x => !port.forbidden(x))) {
    const m = mirrors(a).filter(s => !port.forbidden(s))
    const pick = coverageMirror(t, a, port.served(a) ? m.filter(s => admitted(port, s)) : m)
    if (pick === undefined) break
    coverage.push({ actor: a, superior: pick })
  }
  /** A soft pair is proposed only where its template is provable before the probe (the judge re-proves it). */
  const pairsFor = (probe: CustodyArm) =>
    pairs.filter(
      x =>
        x.actorDeniedBasis === 'wire_403' || t.softBefore(x.actorDenied, x.superiorServed, probe),
    )
  if (coverage.length === inf.filter(x => !port.forbidden(x)).length)
    for (const probe of probes)
      for (const pair of pairsFor(probe)) {
        const witness = { kind: 'global_capability_dominance', probe, coverage, ...pair } as const
        if (judgeRoleOrderWitness(port, witness).ok) return witness.kind
      }
  for (const probe of probes) {
    const scope = port.objectId(probe)
    if (scope.kind !== 'bound') continue
    const onScope = (a: CustodyArm): boolean => {
      const o = port.objectId(a)
      return (
        o.kind === 'bound' &&
        o.id === scope.id &&
        o.minter.fact.exchangeId === scope.minter.fact.exchangeId
      )
    }
    for (const superiorProbe of mirrors(probe).filter(s => admitted(port, s)))
      for (const pair of pairsFor(probe).filter(x => onScope(x.actorDenied))) {
        const witness = {
          kind: 'scoped_capability_dominance',
          probe,
          superiorProbe,
          ...pair,
        } as const
        if (judgeRoleOrderWitness(port, witness).ok) return witness.kind
      }
  }
  return null
}

/** Whether `holder` is wire-proved NOT above the actor: an equal-tier peer, or dominated by the actor in any order. */
function refutes(t: SealedTranscript, holder: string): boolean {
  if (equalTierPeer(t, holder)) return true
  const served = armsOf(t, holder).filter(t.port.served)
  return capabilityDominance(t, t.actor, holder, served, () => true) !== null
}

/**
 * Whether a refutation of `holder` that the wire holds would be readable. An arm whose request header plane custody
 * never recorded withholds the credit, instead of silencing the veto, when:
 *   - the actor or `holder` sent it: it may be the own read, the third-object denial or the coverage mirror a
 *     refutation needs;
 *   - no attested persona sent it: its missing headers prove no anonymity, so either of them may be the sender;
 *   - its address surface does not decode without them (a body of undeclared media type), whoever sent it: first sight
 *     then places no value shown from there on, so an object of the peer witness may read `unbound`.
 */
const refutationReadable = (t: SealedTranscript, holder: string): boolean =>
  t.ledger.every((a, at) => {
    if (a.fact.hasRecordedRequestPlane) return true
    const who = a.fact.canonicalActor
    if (who === null || who === t.actor || who === holder) return false
    return extractRequestAddressSurface(t.rows[at]!.sight.request).kind !== 'undecidable'
  })

/**
 * WRU-K2b: the wire role order of the probe's actor against the holders of a required role, judged ONLY from sealed
 * `RoleOrderWitness` arms (never a role name):
 *   - `refuted`: some holder is wire-proved NOT above the actor: an `equal_tier_peer` witness on the probe's operation,
 *     or a global / scoped capability dominance of the actor over that holder (any order: veto polarity);
 *   - `dominated`: some holder discharges a global or scoped capability dominance over the actor, with the probe as
 *     the witness probe and the separating pair surely BEFORE the probe in host order (the probe's own state change
 *     never orders its sender) on a request bound to one object a third attested persona minted inside the transcript
 *     (an owner-only action on either persona's object separates by ownership, never by role, and an `unbound` reading
 *     may be an object minted off-transcript: both fail closed) with no other write between that mint and either arm
 *     (a per-object grant separates by grant, never by role), and no holder refutes;
 *   - `silent`: no witness either way, an anonymous probe, a transcript the seal refuses, or an unrefuted order whose
 *     refutation an unrecorded request header plane may hide ({@link refutationReadable}).
 * Refutation always wins (two holders the wire orders both ways are ambiguous: fail closed, never `dominated`).
 */
export type WireRoleOrder = 'dominated' | 'refuted' | 'silent'
export function sealWireRoleOrderDominance(
  exchanges: readonly FactExchange[],
  probe: FactExchange,
  holders: readonly string[],
): WireRoleOrder {
  const readings = sealTranscript(exchanges, probe)
  if (readings === null) return 'silent'
  const others = [...new Set(holders)].filter(h => h !== readings[0].actor)
  if (others.some(h => readings.some(t => refutes(t, h)))) return 'refuted'
  if (!others.every(h => refutationReadable(readings[0], h))) return 'silent'
  return others.some(h => readings.every(t => dominates(t, h))) ? 'dominated' : 'silent'
}

/** Whether `holder` discharges a dominance over the actor on the probe, separated on a third persona's object. */
function dominates(t: SealedTranscript, holder: string): boolean {
  const before = (a: CustodyArm): boolean => t.view.order(a.ref, t.probe.ref) === 'before'
  // An object either persona of the pair minted may separate by ownership, never by role, and an `unbound` reading
  // never proves the request object-free (an object minted outside the transcript reads `no_minted_subject`): only a
  // request bound to an object a third attested persona minted inside the transcript orders (fail closed).
  // A write between the object's mint and the arm may be a per-object grant (a share to the superior separates by
  // grant, never by role): every other write must land surely before the mint or surely after the arm.
  const byId = new Map(t.ledger.map(a => [a.fact.exchangeId, a] as const))
  const untouched = (a: CustodyArm, mint: CustodyArm): boolean =>
    t.port.writes.every(w => {
      const x = byId.get(w)
      if (x === undefined) return false
      if (w === a.fact.exchangeId || w === mint.fact.exchangeId) return true
      return t.view.order(x.ref, mint.ref) === 'before' || t.view.order(x.ref, a.ref) === 'after'
    })
  const thirdParty = (a: CustodyArm, superior: string): boolean => {
    const o = t.port.objectId(a)
    if (o.kind !== 'bound') return false
    const minter = o.minter.fact.canonicalActor
    return minter !== null && minter !== superior && minter !== t.actor && untouched(a, o.minter)
  }
  const separating = (s: CustodyArm, d: CustodyArm) =>
    before(s) && before(d) && thirdParty(s, holder) && thirdParty(d, holder)
  return capabilityDominance(t, holder, t.actor, [t.probe], separating) !== null
}

/**
 * KU-2: the wire-minted object one sealed request addresses (`unbound`: no attested object, fail closed): the strict
 * request subject, else (strict reading ambiguous) the CE-01 create mint of its one path value, whose served echoes to
 * a requester that already named it never make the mint multi-principal.
 */
export type WireDominanceObject =
  | {
      readonly kind: 'bound'
      readonly id: string
      /** Host exchange id of the minting response, and its sender's attested persona (`null`: anonymous). */
      readonly mint: string
      readonly minter: string | null
      /** The request address with the object's own slots blanked and the method dropped (one resource router). */
      readonly address: string
    }
  | { readonly kind: 'unbound' }

/**
 * KU-2: the sealed readings `wire_role_dominance` (`../wire-role-dominance-premise.ts`) judges, keyed by host exchange
 * id over ONE sealed transcript around the probe (an id the seal never admitted reads as unproven everywhere).
 */
export interface SealedWireDominance {
  /** The probe's host-attested persona. */
  readonly actor: string
  /**
   * Whether `superiorServed` / `actorDenied` (a wire `403`, never a soft refusal) discharge a `global_capability_dominance`
   * witness of `superiorServed`'s persona over the actor with the probe as its probe, and no `equal_tier_peer` witness
   * or reverse dominance of the actor over that persona refutes it (nor may an unrecorded header plane hide one).
   */
  readonly globalDominance: (superiorServed: string, actorDenied: string) => boolean
  /** Whether the host orders `a` surely before `b`. */
  readonly before: (a: string, b: string) => boolean
  /** A wire `403` (never a `401`, never a soft refusal). */
  readonly forbidden: (id: string) => boolean
  /** A credited substantive `2xx` that is never a proven soft refusal template. */
  readonly served: (id: string) => boolean
  /** Exact method, target and verbatim request body as one key (`null`: unreadable). */
  readonly requestBytes: (id: string) => string | null
  readonly object: (id: string) => WireDominanceObject
  /**
   * Whether some path value of `id`'s request sits at an exact response slot anywhere in the transcript (a wire object,
   * never a singleton literal), or some `CreateReading` binds the request to an object (an unknown id or an unreadable
   * plane reads as shown: fail closed).
   */
  readonly pathObjectShown: (id: string) => boolean
  /** Host exchange ids of every recorded write. */
  readonly writes: readonly string[]
  /** The JSON-RPC 2.0 `(method, params)` calls `id`'s sealed raw request carries (an unknown id: `unreadable`). */
  readonly rpcCalls: (id: string) => JsonRpcCallReading
  /**
   * The call identities of `id` when it is a served JSON-RPC batch whose reply serves EVERY call (one `result` per call,
   * ids one to one); `null` for a mixed, partial, extra or null-result reply, a single call or any other request.
   */
  readonly rpcBatchServed: (id: string) => readonly string[] | null
  /** Whether `id` is a `2xx` whose sealed raw reply refuses every JSON-RPC call with a clean typed (structured-code) denial. */
  readonly rpcBodyRefused: (id: string) => boolean
}

const UNBOUND: WireDominanceObject = Object.freeze({ kind: 'unbound' })
const UNREADABLE_CALLS: JsonRpcCallReading = Object.freeze({ kind: 'unreadable' })

/**
 * `operation` (the `[METHOD, address]` JSON key `request-subject-ids.ts` serializes) with the arm's own method prefix
 * dropped, by exact text (never re-decoded): `null` when the key does not open with that method (fail closed).
 */
function methodFreeAddress(operation: string, method: string): string | null {
  const head = `${JSON.stringify([method.toUpperCase()]).slice(0, -1)},`
  return operation.startsWith(head) && operation.endsWith(']')
    ? operation.slice(head.length, -1)
    : null
}

/** KU-2: seals `exchanges` around `probe` for `wire_role_dominance` (`null`: an anonymous probe or a refused seal). */
export function sealWireDominanceTranscript(
  exchanges: readonly FactExchange[],
  probe: FactExchange,
): SealedWireDominance | null {
  const readings = sealTranscript(exchanges, probe)
  if (readings === null) return null
  const [t] = readings
  const { port } = t
  const byId = new Map(t.ledger.map(a => [a.fact.exchangeId, a] as const))
  const arm = (id: string): CustodyArm | null => byId.get(id) ?? null
  const globalDominance = (servedId: string, deniedId: string): boolean => {
    const [sup, den] = [arm(servedId), arm(deniedId)]
    const superior = sup === null ? null : personaOf(sup.fact)
    if (sup === null || den === null || superior === null || superior === t.actor) return false
    if (personaOf(den.fact) !== t.actor || !port.forbidden(den)) return false
    if (!refutationReadable(t, superior) || readings.some(r => refutes(r, superior))) return false
    const exact = (s: CustodyArm, d: CustodyArm) => s === sup && d === den
    return readings.every(
      r =>
        capabilityDominance(r, superior, r.actor, [r.probe], exact) ===
        'global_capability_dominance',
    )
  }
  const { rows } = t
  const pathSlots = (at: number) => {
    const surface = extractRequestAddressSurface(rows[at]!.sight.request)
    return surface.kind === 'undecidable'
      ? null
      : surface.slots.filter(x => x.carrier.plane === 'path' && x.valueType !== 'json_literal')
  }
  const bound = (a: CustodyArm, id: string, mint: CustodyArm, op: string | null) => {
    const address = op === null ? null : methodFreeAddress(op, a.fact.method)
    return address === null
      ? UNBOUND
      : ({
          kind: 'bound',
          id,
          mint: mint.fact.exchangeId,
          minter: personaOf(mint.fact),
          address,
        } as const)
  }
  // CE-01 create mint (the strict subject's fallback): the one path value a create minted, a requester's echo of it
  // never a second principal (`firstCreateMint`); every other first sight or a second minted path value: unbound.
  const createMint = (a: CustodyArm, creates: CreateReading): WireDominanceObject => {
    const at = t.ledger.indexOf(a)
    const slots = pathSlots(at)
    if (slots === null) return UNBOUND
    const prior = rows.slice(0, at).map(r => r.sight)
    const minted = new Map<string, CustodyArm>()
    for (const value of new Set(slots.map(x => x.folded))) {
      const p = firstCreateMint(
        t.view,
        value,
        prior,
        rows[at]!.sight.principal ?? `anonymous:${a.fact.exchangeId}`,
        creates,
      )
      if (p.kind === 'value_collision') return UNBOUND
      if (p.kind === 'unplaceable' && p.why !== 'unslotted') return UNBOUND
      if (p.kind !== 'server_minted' && p.kind !== 'observer_owns_mint') continue
      const mint = t.ledger.find(x => x.ref === p.at)
      if (mint === undefined) return UNBOUND
      minted.set(value, mint)
    }
    const [sole, ...more] = [...minted]
    const handle = sole === undefined ? null : victimPrivateObjectHandle(sole[0])
    if (sole === undefined || more.length > 0 || handle?.kind !== 'victim_private') return UNBOUND
    const positions = slots.flatMap(x =>
      x.carrier.plane === 'path' && x.folded === sole[0]
        ? [JSON.stringify(['path', x.carrier.index])]
        : [],
    )
    return bound(a, handle.id, sole[1], operationAt(rows[at]!, positions))
  }
  const objectUnder = (r: SealedTranscript, a: CustodyArm): WireDominanceObject => {
    const s = r.port.objectId(a)
    if (s.kind !== 'bound') return createMint(a, r.creates)
    const op = r.port.operation(a)
    return bound(a, s.id, s.minter, op.kind === 'key' ? op.key : null)
  }
  const object = (id: string): WireDominanceObject => {
    const a = arm(id)
    if (a === null) return UNBOUND
    const [first, ...rest] = readings.map(r => objectUnder(r, a))
    const agreed = (o: WireDominanceObject): boolean =>
      first?.kind === 'bound' && o.kind === 'bound' && o.id === first.id && o.mint === first.mint
    return first !== undefined && rest.every(agreed) ? first : UNBOUND
  }
  const pathObjectShown = (id: string): boolean => {
    const a = arm(id)
    const slots = a === null ? null : pathSlots(t.ledger.indexOf(a))
    if (a === null || slots === null) return true
    if (readings.some(r => objectUnder(r, a).kind === 'bound')) return true
    const ledger = rows.map(r => r.sight)
    return slots.some(x => shownAtExactSlot(t.view, x.folded, ledger))
  }
  const rpcCalls = (id: string): JsonRpcCallReading => {
    const a = arm(id)
    const text = a === null ? null : rawText(t.view, a, 'request')
    return text === null ? UNREADABLE_CALLS : readJsonRpcCalls(text)
  }
  const rpcBatchServed = (id: string): readonly string[] | null => {
    const a = arm(id)
    const calls = rpcCalls(id)
    if (a === null || calls.kind !== 'batch' || !admitted(port, a)) return null
    const reply = rawText(t.view, a, 'response')
    return reply !== null && jsonRpcBatchAllServed(calls, reply) ? calls.identities : null
  }
  const rpcBodyRefused = (id: string): boolean => {
    const a = arm(id)
    const reply = a === null ? null : rawText(t.view, a, 'response')
    return (
      a !== null &&
      reply !== null &&
      isHttp2xx(a.fact.status) &&
      jsonRpcAllAuthRefused(rpcCalls(id), reply)
    )
  }
  return {
    actor: t.actor,
    globalDominance,
    rpcCalls,
    rpcBatchServed,
    rpcBodyRefused,
    before: (a, b) => {
      const [x, y] = [arm(a), arm(b)]
      return x !== null && y !== null && t.view.order(x.ref, y.ref) === 'before'
    },
    forbidden: id => {
      const a = arm(id)
      return a !== null && port.forbidden(a)
    },
    served: id => {
      const a = arm(id)
      return a !== null && admitted(port, a)
    },
    requestBytes: id => {
      const a = arm(id)
      const k = a === null ? null : port.requestBytes(a)
      return k !== null && k.kind === 'bytes' ? k.key : null
    },
    object,
    pathObjectShown,
    writes: port.writes,
  }
}
