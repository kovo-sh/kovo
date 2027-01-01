/**
 * A refusal the run already recorded beside a live effect: the probe's own actor was answered `403` / `404` on a read that
 * another signed-in persona was served, and that read names the object the probe disclosed, a container of it, or an entry
 * of its answer. It only words the author's hint (`liveIntakeHintOf`): no verdict or review reads it, and the kernel judges
 * whatever round the author sends next.
 *
 * Everything is read off the capsule's own facts (the round, and the run's earlier exchanges beside it). Nothing is sent.
 */
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { erasedRoute } from '../../core/url/route-shape.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { isSessionUnattested } from '../../kernel/fact-graph/types.ts'
import { foldStatus, outcomeIsNotFound, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import {
  namesSameObject,
  namesSameResource,
  requestObjectOf,
  requestsAgree,
  type RequestObject,
} from './denial-object-binding.ts'
import { sameUniverse, stateUniverseOf } from './fork-universe-scope.ts'
import { personaProbeOf } from './sibling-facts.ts'
import { responseLeavesOf, statusMayHaveLanded } from './wire-answer.ts'
import { decodedRequestOf, isAnonymousKisFact } from './wire-request.ts'

/** One read refused to the probe's actor and served to another persona, as the wire recorded both. */
export interface RecordedRefusal {
  readonly refusedExchangeId: string
  readonly actor: string
  readonly status: number
  readonly method: string
  /** The path and query as sent: a caller masks it before anyone reads it (`shownIntakeOf`). */
  readonly path: string
  readonly servedTo: string
  readonly servedStatus: number
}

/** A refused read that bears on the probe, and the same read as another persona was served it. */
interface EligibleRefusal {
  readonly refused: KisFact
  readonly served: KisFact
  readonly servedTo: string
}

/** A signed-in read answered `403` / `404`. A hop whose session the broker doubts refuses nobody. */
function isRefusedRead(f: KisFact): boolean {
  const outcome = foldStatus(f.status)
  return (
    (outcome.kind === 'forbidden' || outcomeIsNotFound(outcome)) &&
    isSafeMethod(f.method) &&
    decodedRequestOf(f).isReadOperation &&
    !isSessionUnattested(f)
  )
}

const pathnameOf = (f: KisFact): string => f.path.split('?', 1)[0] ?? ''

/** The request target with its whole query, wherever the fact keeps it. */
function targetOf(f: KisFact): string {
  const pairs = kisQueryPairsOf(f)
  if (f.path.includes('?') || pairs.length === 0) return f.path
  return `${f.path}?${new URLSearchParams(pairs.map(([k, v]) => [k, v]))}`
}

const isSameRequest = (a: KisFact, b: KisFact): boolean =>
  a.origin === b.origin && a.method === b.method && targetOf(a) === targetOf(b)

const routeOf = (f: KisFact): string =>
  normalizeRouteTemplate(pathnameOf(f), { literalDigitBearingWords: true })

const objectOf = (f: KisFact): RequestObject => requestObjectOf(routeOf(f), targetOf(f))

/** Every id the request's own object is named by, folded as answer leaves are. */
const idsOf = (o: RequestObject): string[] =>
  o.objectKeys.flatMap(k => [...(o.bindings.get(k) ?? [])]).map(v => v.toLowerCase())

const leavesOf = (f: KisFact): ReadonlyMap<string, string> => {
  const read = responseLeavesOf(f)
  return read.kind === 'json' || read.kind === 'markup' ? read.leaves : new Map()
}

/** The names under which an answer states `id` (`.items#3.id` and `.id` are one name). */
const namesStating = (f: KisFact, id: string): Set<string> =>
  new Set(
    [...leavesOf(f)].flatMap(([path, value]) =>
      value === id && path.includes('.') ? [path.slice(path.lastIndexOf('.'))] : [],
    ),
  )

/** The read addresses one record (`/items/42`), not a collection or a page (`/items`, `/items?workspace=3`). */
const isEntryRead = (f: KisFact): boolean => erasedRoute(routeOf(f)).endsWith('/{id}')

const isUnder = (inner: KisFact, outer: KisFact): boolean =>
  pathnameOf(inner).startsWith(`${pathnameOf(outer)}/`)

/**
 * The refusal closest to the disclosed record: one of an entry before one of a collection, and of two nested ones the
 * inner (`/workspaces/3/items/42` before `/workspaces/3`). Recorded order decides the rest.
 */
function closestOf(eligible: readonly EligibleRefusal[]): EligibleRefusal | null {
  const entries = eligible.filter(e => isEntryRead(e.refused))
  const pool = entries.length > 0 ? entries : eligible
  return pool.find(e => !pool.some(other => isUnder(other.refused, e.refused))) ?? null
}

const landed = (f: KisFact): boolean =>
  !decodedRequestOf(f).isReadOperation && statusMayHaveLanded(f.status)

/** Reads the recorded refusal closest to the disclosed record ({@link closestOf}); `null`: the run recorded none that bears on the probe. */
export function recordedRefusalOf(snapshot: KernelInputSnapshotV1): RecordedRefusal | null {
  const probe = personaProbeOf(snapshot)
  if (probe === null) return null
  const { facts } = snapshot
  const refusals = facts.filter(isRefusedRead).filter(
    f =>
      f.actorPersona === probe.actorPersona &&
      f.origin === probe.origin &&
      !isAnonymousKisFact(snapshot, f) &&
      // The probed address itself, refused earlier: what changed there is a grant, not a policy of a sibling read.
      pathnameOf(f) !== pathnameOf(probe),
  )
  if (refusals.length === 0) return null

  const prior = new Set(snapshot.claims.priorRunGrants ?? [])
  /** Both on one state and one `seq` axis: the round counts its own, the run's earlier exchanges theirs. */
  const isComparable = (a: KisFact, b: KisFact): boolean =>
    sameUniverse(stateUniverseOf(a), stateUniverseOf(b)) &&
    prior.has(a.exchangeId) === prior.has(b.exchangeId)
  /** No write landed between the two answers: a `404` before the object was created, or after its deletion, is no policy. */
  const isSettledBetween = (a: KisFact, b: KisFact): boolean => {
    if (a.seq === null || b.seq === null) return false
    const [from, to] = [Math.min(a.seq, b.seq), Math.max(a.seq, b.seq)]
    return !facts.some(
      w => isComparable(w, a) && (w.seq === null || (w.seq > from && w.seq < to)) && landed(w),
    )
  }
  /** An id one universe's own write issued names nothing, or another object, on the next one. */
  const isIssuedOn = (at: KisFact, id: string): boolean =>
    facts.some(
      w =>
        sameUniverse(stateUniverseOf(w), stateUniverseOf(at)) &&
        landed(w) &&
        [...leavesOf(w).values()].includes(id),
    )
  const sharesState = (f: KisFact, o: RequestObject): boolean =>
    sameUniverse(stateUniverseOf(f), stateUniverseOf(probe)) ||
    !idsOf(o).some(id => isIssuedOn(f, id) || isIssuedOn(probe, id))

  const probed = objectOf(probe)
  const foreignMints = snapshot.canaries
    .filter(c => c.value !== '' && c.ownerPersona !== probe.actorPersona)
    .map(c => c.value.toLowerCase())
  const showsMint = (f: KisFact, mint: string): boolean =>
    [...leavesOf(f).values()].some(v => v.toLowerCase().includes(mint))
  /** The refused read is of what the probe disclosed. `served` is the same read as its owner was answered. */
  const bearsOnProbe = (f: KisFact, o: RequestObject, served: KisFact): boolean => {
    if (o.bindings.size === 0) return false
    if (foreignMints.some(m => showsMint(probe, m) && showsMint(served, m))) return true
    if (namesSameObject(probed, o) || namesSameObject(o, probed)) return true
    // An entry of the probe's answer: both answers state the addressed id under one name, on routes of one resource.
    if (o.innermost === null || !requestsAgree(probed, o)) return false
    if (!namesSameResource(routeOf(probe), routeOf(f))) return false
    return idsOf(o).every(id => {
      const named = namesStating(served, id)
      return [...namesStating(probe, id)].some(name => named.has(name))
    })
  }

  const eligibleOf = (refused: KisFact): EligibleRefusal[] => {
    const same = facts.filter(
      s => isSameRequest(s, refused) && outcomeIsOk(foldStatus(s.status)) && s !== refused,
    )
    // Served to the actor too, at any time: the refusal was a passing one.
    if (same.some(s => s.actorPersona === probe.actorPersona)) return []
    const object = objectOf(refused)
    if (!sharesState(refused, object)) return []
    for (const served of same) {
      const { actorPersona: servedTo } = served
      if (servedTo === null || isAnonymousKisFact(snapshot, served)) continue
      if (!isComparable(refused, served) || !isSettledBetween(refused, served)) continue
      if (bearsOnProbe(refused, object, served)) return [{ refused, served, servedTo }]
    }
    return []
  }

  const closest = closestOf(refusals.flatMap(eligibleOf))
  if (closest === null) return null
  const { refused, served, servedTo } = closest
  return {
    refusedExchangeId: refused.exchangeId,
    actor: probe.actorPersona,
    status: refused.status,
    method: refused.method,
    path: targetOf(refused),
    servedTo,
    servedStatus: served.status,
  }
}
