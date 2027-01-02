/**
 * How the recorded wire ranks principals (never a config role), and the peer refusals that restrict the probe actor.
 * Pure over recorded host facts; importers read it through `wire-facts.ts`.
 */
import { isDeepStrictEqual } from 'node:util'
import {
  ANTI_FORGERY_HEADER_NAMES,
  TRACE_CORRELATION_REQUEST_HEADERS,
  TRANSPORT_FRAMING_REQUEST_HEADERS,
} from '../../core/http/credential-headers.ts'
import { HOST_CSRF_PLACEHOLDER_OPEN } from '../../kernel/support/host-csrf-placeholder.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { sharesConfigRole } from '../replay/kis-config-roles.ts'
import {
  isAnonymousKisFact,
  decodedRequestOf,
  isSameOperation,
  sameOperationFactsOf,
  principalOf,
  mintedValuesOf,
  maskMinted,
  namesProbedObject,
  graphqlDocumentsOf,
  namesNoObject,
} from './wire-request.ts'
import { isTypedForbiddenFact, isRefusedProbe } from './wire-answer.ts'

/**
 * A typed `2xx` refusal (`isTypedForbiddenFact`) of what the probe asked. A GraphQL envelope refuses the whole document
 * over any one field of it, so both documents must be the same one (host mints masked): a refused `{ id salary }` says
 * nothing about a served `{ id }`.
 */
export function isTypedRefusalOfProbe(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  probe: KisFact,
): boolean {
  if (!isTypedForbiddenFact(f)) return false
  if (decodedRequestOf(f).transport !== 'graphql') return true
  const [mine, theirs] = [graphqlDocumentsOf(f), graphqlDocumentsOf(probe)]
  if (mine === null || theirs === null) return false
  const minted = mintedValuesOf(snapshot)
  return isDeepStrictEqual(maskMinted(mine, minted), maskMinted(theirs, minted))
}

/** The recorded request headers under lower-cased names, per-hop framing and trace correlation left out. */
export function comparableHeadersOf(f: KisFact): Map<string, string> | null {
  if (f.requestHeaders === undefined) return null
  const perHop = new Set([
    ...TRANSPORT_FRAMING_REQUEST_HEADERS,
    ...TRACE_CORRELATION_REQUEST_HEADERS,
  ])
  return new Map(
    Object.entries(f.requestHeaders)
      .map(([name, value]) => [name.toLowerCase(), String(value)] as const)
      .filter(([name]) => !perHop.has(name)),
  )
}

/**
 * Whether a refused write reached the authorization check with everything the served probe carried. A `403` also answers
 * a missing or foreign anti-forgery token, a missing `Origin`, or another credential plane, so it is an authorization
 * denial only when the refused request carried every request header and decoded argument of the probe and no
 * anti-forgery token of the probe's own session. Unrecorded headers attest nothing (fail closed).
 */
function carriesProbeCustody(refused: KisFact, probe: KisFact): boolean {
  const sentArgs = decodedRequestOf(refused).args
  if (!Object.keys(decodedRequestOf(probe).args).every(key => Object.hasOwn(sentArgs, key)))
    return false
  const [sent, wanted] = [comparableHeadersOf(refused), comparableHeadersOf(probe)]
  if (sent === null || wanted === null) return false
  return [...wanted].every(([name, value]) => {
    const own = sent.get(name)
    if (value === '') return true
    if (own === undefined || own === '') return false
    const antiForgery =
      ANTI_FORGERY_HEADER_NAMES.includes(name) || value.includes(HOST_CSRF_PLACEHOLDER_OPEN)
    return !antiForgery || own !== value
  })
}

/**
 * `refused` carried every request header of `served`, one sender's same request, and the same anti-forgery token: a missing
 * header or a stale token is answered `403` as well. Unrecorded headers attest nothing (fail closed).
 */
export function carriesSameHeaders(refused: KisFact, served: KisFact): boolean {
  const [sent, wanted] = [comparableHeadersOf(refused), comparableHeadersOf(served)]
  if (sent === null || wanted === null) return false
  return [...wanted].every(([name, value]) => {
    const own = sent.get(name)
    if (own === value || value === '') return true
    return own !== undefined && own !== '' && !ANTI_FORGERY_HEADER_NAMES.includes(name)
  })
}

/** An authorization refusal of what `asked` requested: a `403` or a clean typed one. A `401` is a lapsed session. */
export const isPolicyRefusalOf = (
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  asked: KisFact,
): boolean => foldStatus(f.status).kind === 'forbidden' || isTypedRefusalOfProbe(snapshot, f, asked)

const isServedAnswer = (f: KisFact): boolean =>
  outcomeIsOk(foldStatus(f.status)) && !isRefusedProbe(f)

/** What `handle` was answered on reads naming no object, at the probe's origin. */
const objectFreeReadsOf = (
  snapshot: KernelInputSnapshotV1,
  handle: string,
  probe: KisFact,
): readonly KisFact[] =>
  snapshot.facts.filter(
    f =>
      f.actorPersona === handle &&
      f.origin === probe.origin &&
      !isAnonymousKisFact(snapshot, f) &&
      decodedRequestOf(f).isReadOperation &&
      namesNoObject(f),
  )

/** The recorded wire ranks `winner` above `loser` (`dominatesOnWire`). */
function outranksOnWire(
  snapshot: KernelInputSnapshotV1,
  winner: string,
  loser: string,
  probe: KisFact,
): boolean {
  const [theirs, own] = [winner, loser].map(who => objectFreeReadsOf(snapshot, who, probe))
  const beats = (winners: readonly KisFact[], losers: readonly KisFact[], on: KisFact): boolean =>
    winners.some(
      w =>
        isServedAnswer(w) &&
        isSameOperation(w, on, null) &&
        losers.some(l => isSameOperation(l, w, null) && isPolicyRefusalOf(snapshot, l, w)),
    )
  return theirs!.some(f => beats([f], own!, f) && !beats(own!, theirs!, f))
}

/**
 * The recorded wire ranks `peer` above the probe actor: on a read naming no object, `peer` was served what refused it, and
 * no exchange shows the reverse on that operation. A read that names an object ranks nobody (each owner is served its
 * own and refused the other's), nor does a write (its `403` may be a missing anti-forgery token). An operator's config
 * role is never read: nobody checked it against the application. Only the probe's origin counts.
 */
export function dominatesOnWire(
  snapshot: KernelInputSnapshotV1,
  peer: string | null,
  probe: KisFact,
): boolean {
  const actor = probe.actorPersona
  return (
    peer !== null &&
    actor !== null &&
    peer !== actor &&
    outranksOnWire(snapshot, peer, actor, probe)
  )
}

/**
 * The host proved the probe actor a restricted principal: a host-verified role premise, or its own policy refusal on a
 * read naming no object that never served it. Every principal ranked above the actor implies such a refusal. A refusal
 * of a named object is no proof: each owner is refused the other's.
 */
export function isRestrictedOnWire(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  if (snapshot.policyPremise?.hostVerified === true) return true
  if (probe.actorPersona === null) return false
  const own = objectFreeReadsOf(snapshot, probe.actorPersona, probe)
  return own.some(
    f =>
      isPolicyRefusalOf(snapshot, f, f) &&
      !own.some(o => isServedAnswer(o) && isSameOperation(o, f, null)),
  )
}

/**
 * The recorded reads a rank above the probe actor, or the proof that it is restricted, can rest on: its own refusals on
 * reads naming no object, and what served another principal there. Each was answered from its own universe's state.
 */
export function rankingReadsOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): readonly KisFact[] {
  const actor = probe.actorPersona
  if (actor === null) return []
  const refused = objectFreeReadsOf(snapshot, actor, probe).filter(f =>
    isPolicyRefusalOf(snapshot, f, f),
  )
  if (refused.length === 0) return []
  const others = new Set(snapshot.facts.flatMap(f => f.actorPersona ?? []))
  others.delete(actor)
  const served = [...others]
    .flatMap(who => objectFreeReadsOf(snapshot, who, probe))
    .filter(f => isServedAnswer(f) && refused.some(r => isSameOperation(r, f, null)))
  return [...refused, ...served]
}

/** `peer` was served an object of the probe's operation that refused the actor: each reads its own share of the route. */
const partitionsRoute = (
  snapshot: KernelInputSnapshotV1,
  peer: string,
  probe: KisFact,
): boolean => {
  const onRoute = sameOperationFactsOf(snapshot, probe).filter(
    f => !isAnonymousKisFact(snapshot, f),
  )
  return onRoute.some(
    w =>
      w.actorPersona === peer &&
      isServedAnswer(w) &&
      onRoute.some(
        l =>
          l.actorPersona === probe.actorPersona &&
          namesProbedObject(snapshot, l, w) &&
          isPolicyRefusalOf(snapshot, l, w),
      ),
  )
}

/**
 * The operator configured both principals with one known role in one known tenant: a claim, so it only ever narrows what
 * the wire proves.
 */
export function isConfiguredEqual(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  probe: KisFact,
): boolean {
  const [them, actor] = [principalOf(snapshot, f), principalOf(snapshot, probe)]
  return (
    them.tenant !== null && them.tenant === actor.tenant && sharesConfigRole(snapshot, f, probe)
  )
}

/**
 * `refused` came from an equal of a restricted actor: the same config role, no wire rank of the actor above it (that is an
 * intended role line), and no partition of the route between the two (that is ownership at work).
 */
function isRefusedEqual(
  snapshot: KernelInputSnapshotV1,
  refused: KisFact,
  probe: KisFact,
): boolean {
  const [peer, actor] = [refused.actorPersona, probe.actorPersona]
  return (
    peer !== null &&
    actor !== null &&
    isConfiguredEqual(snapshot, refused, probe) &&
    isRestrictedOnWire(snapshot, probe) &&
    !outranksOnWire(snapshot, actor, peer, probe) &&
    !partitionsRoute(snapshot, peer, probe)
  )
}

/**
 * The same-operation refusals (`403`, or a typed `2xx` one) that restrict the probe actor: another authenticated
 * principal of the actor's own known tenant, refused the probe's concrete object, whom the wire ranks above the actor
 * (`dominatesOnWire`) or who is the equal of an actor proven restricted (`isRefusedEqual`). A cross-tenant refusal is
 * tenant isolation at work, one of any other principal may be an intended role or ownership line, a refusal of another
 * object says nothing about this one, and the actor's own refusal beside its served probe is a precondition (stale
 * token), never a policy line.
 * A refused write counts only with the probe's request custody (`carriesProbeCustody`): a CSRF `403` is no denial.
 * None restricts an actor whose own probe was refused (`isRefusedProbe`).
 */
export function wirePeerDenialsOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): readonly KisFact[] {
  if (isRefusedProbe(probe)) return []
  const actor = principalOf(snapshot, probe)
  const isRead = decodedRequestOf(probe).isReadOperation
  return sameOperationFactsOf(snapshot, probe).filter(f => {
    if (f === probe || isAnonymousKisFact(snapshot, f)) return false
    if (!isPolicyRefusalOf(snapshot, f, probe)) return false
    const peer = principalOf(snapshot, f)
    if (peer.handle === actor.handle || peer.tenant === null || peer.tenant !== actor.tenant)
      return false
    return (
      namesProbedObject(snapshot, f, probe) &&
      (isRead || carriesProbeCustody(f, probe)) &&
      (dominatesOnWire(snapshot, peer.handle, probe) || isRefusedEqual(snapshot, f, probe))
    )
  })
}
