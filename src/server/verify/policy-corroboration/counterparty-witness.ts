/**
 * The positive host witness a served read without a host mint needs before it is a Tier 2 `disclosure`. An endpoint that
 * ignores a foreign selector (`?user=<other>`) answers `200` with the caller's own rows, and a per-request timestamp makes
 * that body differ from every baseline: neither leaves nor a difference show another principal's data. Pure over the
 * sealed facts; any doubt is `null` (no witness).
 *
 *   - `same_object_served`: another principal was served the very same request with the same leaves, but for those the
 *     host attests as per-request (`isPerRequestLeaf`). Either it is of another known tenant (whether that record is meant
 *     to be shared is the reviewer's question; where a non-path argument rides along, a selector the route may ignore,
 *     the actor's own baseline must lack some of the leaves, or two empty exports match; without a baseline the body
 *     must be the record the path id names, `servesPathRecord`), or the request names no object at all and the route
 *     draws a role line: a same-tenant principal the wire ranks above the actor (`dominatesOnWire`) was served it and
 *     another was refused;
 *   - `counterparty_written_value`: the probe shows a value another principal wrote, which the actor never sent, which its
 *     own later read of the same operation does not show, and which no write on the actor's side (its own, a same-tenant
 *     or an anonymous one) since that read sent itself or may have produced as a server default (`statesField`);
 *   - `same_object_refused`: a same-tenant peer the wire ranks above the actor, or an equal of an actor proven
 *     restricted, was refused that very object, so the route does read the selector and restricts it
 *     (`wirePeerDenialsOf`);
 *   - `admin_equals_member_identical_body`: a tenant with no third role to refuse. The request names no object, an
 *     anonymous caller was refused it (`401` / `403`), and the one other same-tenant principal that ever sent it, whom
 *     the wire ranks above the actor, was served the very same leaves. A route that answers each caller with its own
 *     rows shows two bodies, so it never gets here.
 *
 * What ran on a lab fork the probe is attested off shows nothing about the state the probe read: it neither witnesses the
 * probe nor changed the actor's view. What such an exchange shows the actor already knew still counts against novelty.
 */
import { isDeepStrictEqual } from 'node:util'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { foldStatus, outcomeIsClientRejection, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
  type ScalarLeaf,
} from '../coding-prove/support/json-leaves.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { ranOnForeignFork } from './fork-universe-scope.ts'
import { surelyBefore } from './state-pollution.ts'
import {
  claimReferencedIds,
  decodedRequestOf,
  dominatesOnWire,
  emptyJsonRootOf,
  isAnonymousKisFact,
  isPolicyRefusalOf,
  isRefusedProbe,
  isSameOperation,
  namesNoObject,
  namesProbedObject,
  principalOf,
  requestTextOf,
  responseLeavesOf,
  wirePeerDenialsOf,
} from './wire-facts.ts'

export type CounterpartyWitness =
  | 'same_object_served'
  | 'counterparty_written_value'
  | 'same_object_refused'
  | 'admin_equals_member_identical_body'

type Leaves = ReadonlyMap<string, string>

/** The leaves of a whole served body (none for `[]`, `{"items":[]}`); `null`: cut, undecodable, a root `null`, not served. */
function wholeLeavesOf(f: KisFact): Leaves | null {
  if (!outcomeIsOk(foldStatus(f.status)) || carriesBrokerCutMark(f.responseHeaders)) return null
  const projected = responseLeavesOf(f)
  if (projected.kind === 'json' || projected.kind === 'markup') return projected.leaves
  return emptyJsonRootOf(f) === 'container' ? new Map() : null
}

const isWordChar = (c: string | undefined): boolean =>
  c !== undefined && (c.toLowerCase() !== c.toUpperCase() || (c >= '0' && c <= '9'))

/** `text` holds `value` as a whole token run: `ann` is in `ann,4800`, never in `annual`. */
function holdsToken(text: string, value: string): boolean {
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1))
    if (!isWordChar(text[at - 1]) && !isWordChar(text[at + value.length])) return true
  return false
}
const leavesHold = (leaves: Leaves, value: string): boolean =>
  [...leaves.values()].some(text => holdsToken(text, value))

const hasLetter = (text: string): boolean => text.toLowerCase() !== text.toUpperCase()

/** The JSON value holds an empty array or object at any depth: a list that may be empty for whoever asks. */
const holdsEmptyCollection = (json: unknown): boolean => {
  if (json === null || typeof json !== 'object') return false
  const members = Object.values(json)
  return members.length === 0 || members.some(holdsEmptyCollection)
}

/** The last id-shaped path segment of a request (`42` in `/orgs/7/records/42`), folded like a response leaf. */
function pathIdOf(f: KisFact): string | undefined {
  const segments = f.path.split('?')[0]!.split('/').filter(Boolean)
  const slot = decodedRequestOf(f).argSlots.findLast(({ location }) => location === 'path')
  return segments.find((_, i) => slot?.name === `path[${i}]`)?.toLowerCase()
}

/** The instant a leaf states as a date with a time of day, or `null`: a bare number or a dated label is no clock. */
export function clockOf(text: string | undefined): number | null {
  if (text === undefined) return null
  const at = text.indexOf(':')
  const isDigit = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '9'
  if (at < 1 || !isDigit(text[at - 1]) || !isDigit(text[at + 1])) return null
  const instant = Date.parse(text.toUpperCase())
  return Number.isNaN(instant) ? null : instant
}

/** The scalars a request sent; none past the leaf depth ceiling. */
function sentLeavesOf(f: KisFact): readonly ScalarLeaf[] {
  try {
    return scalarLeaves(decodedRequestOf(f).args)
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return []
    throw err
  }
}

interface WrittenString {
  readonly path: ScalarLeaf[0]
  readonly text: string
}

/** The strings a request wrote. A value with no letter (a count, a date) may recur in any generated body. */
const writtenStringsOf = (f: KisFact): readonly WrittenString[] =>
  sentLeavesOf(f).flatMap(([path, value]) => {
    if (typeof value !== 'string') return []
    const text = value.trim().split(/\s+/).join(' ').toLowerCase()
    return hasLetter(text) && text !== 'true' && text !== 'false' ? [{ path, text }] : []
  })

/** The record a field path belongs to, array positions left out: every row of a batch is the same record shape. */
const recordShapeOf = (path: ScalarLeaf[0]): string =>
  JSON.stringify(path.slice(0, -1).filter(segment => !Number.isInteger(Number(segment))))

/**
 * Every record of that shape a write sent states the field at `path` itself, as text. A field it left out (or blank) is
 * one the server may have filled with a default, which can equal what another principal wrote there.
 */
function statesField(write: KisFact, path: ScalarLeaf[0]): boolean {
  const shape = recordShapeOf(path)
  const stated = new Map<string, boolean>()
  for (const [sentPath, value] of sentLeavesOf(write)) {
    if (recordShapeOf(sentPath) !== shape) continue
    const record = JSON.stringify(sentPath.slice(0, -1))
    const states =
      sentPath.at(-1) === path.at(-1) && typeof value === 'string' && value.trim() !== ''
    stated.set(record, states || stated.get(record) === true)
  }
  return stated.size > 0 && [...stated.values()].every(Boolean)
}

/** A state change that may have landed: only a `4xx` answer says it did not. */
const mayHaveWritten = (f: KisFact): boolean =>
  !decodedRequestOf(f).isReadOperation && !outcomeIsClientRejection(foldStatus(f.status))

const isSameRequest = (a: KisFact, b: KisFact): boolean =>
  a.method === b.method &&
  a.path === b.path &&
  isDeepStrictEqual(a.query ?? {}, b.query ?? {}) &&
  isDeepStrictEqual(a.queryPairs, b.queryPairs) &&
  isDeepStrictEqual(a.requestBody, b.requestBody)

/** The witness that the leaves the probe was served are another principal's, or `null`. */
export function counterpartyWitnessOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): CounterpartyWitness | null {
  const leaves = wholeLeavesOf(probe)
  if (leaves === null || isRefusedProbe(probe) || isAnonymousKisFact(snapshot, probe)) return null
  if (wirePeerDenialsOf(snapshot, probe).length > 0) return 'same_object_refused'

  const recorded = snapshot.facts.filter(f => f !== probe && f.origin === probe.origin)
  const facts = recorded.filter(f => !ranOnForeignFork(f, [probe]))
  const own = facts.filter(f => f.actorPersona === probe.actorPersona)
  const others = facts.filter(
    f => f.actorPersona !== probe.actorPersona && !isAnonymousKisFact(snapshot, f),
  )
  // The actor's own reads of this operation, on anything but the probed object, whatever fork answered them.
  const everOwn = recorded.filter(f => f.actorPersona === probe.actorPersona)
  const everBaselines = everOwn.flatMap(fact => {
    const isBaseline =
      outcomeIsOk(foldStatus(fact.status)) &&
      decodedRequestOf(fact).isReadOperation &&
      isSameOperation(fact, probe, snapshot.opId) &&
      !namesProbedObject(snapshot, fact, probe)
    return isBaseline ? [{ fact, leaves: wholeLeavesOf(fact) }] : []
  })
  // An unreadable baseline may hold anything, the probed values included.
  if (everBaselines.some(b => b.leaves === null)) return null
  const baselines = everBaselines.filter(b => own.includes(b.fact))

  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const inRound = (f: KisFact): boolean => !runWide.has(f.exchangeId)
  const precedes = (a: KisFact, b: KisFact): boolean => surelyBefore(a, b, inRound(a) && inRound(b))
  const mayFallBetween = (w: KisFact, a: KisFact, b: KisFact): boolean =>
    !(precedes(w, a) && precedes(w, b)) && !(precedes(a, w) && precedes(b, w))

  const actor = principalOf(snapshot, probe)
  // The writes the actor's own view may show: its own, any anonymous one (a public intake may land in any tenant), and
  // those of anyone not known to be of another tenant.
  const actorSideWrites = facts.filter(f => {
    if (!mayHaveWritten(f)) return false
    if (own.includes(f) || isAnonymousKisFact(snapshot, f)) return true
    const { tenant } = principalOf(snapshot, f)
    return tenant === null || actor.tenant === null || tenant === actor.tenant
  })
  const request = requestTextOf(probe)
  const sentByActor = everOwn.map(requestTextOf)
  const isNovel = (value: string): boolean =>
    !request.includes(value) &&
    !everBaselines.some(b => b.leaves !== null && leavesHold(b.leaves, value))
  const wasSentByActor = (value: string): boolean => sentByActor.some(text => text.includes(value))

  /**
   * The host attests that the leaf at `path` belongs to the request, not to the object: one principal's repeated request
   * showed another value with no write in between, or it is a clock that ran on in host order through the other
   * principal's read, an actor baseline (its view unchanged since) and the probe.
   */
  const isPerRequestLeaf = (path: string, theirs: KisFact, theirValue: string): boolean => {
    const repeats = [probe, ...facts].filter(f => namesProbedObject(snapshot, f, probe))
    const moved = repeats.some((a, i) =>
      repeats.slice(i + 1).some(b => {
        if (a.actorPersona !== b.actorPersona || !isSameRequest(a, b)) return false
        const [was, now] = [wholeLeavesOf(a)?.get(path), wholeLeavesOf(b)?.get(path)]
        if (was === undefined || now === undefined || was === now) return false
        return !facts.some(w => mayHaveWritten(w) && mayFallBetween(w, a, b))
      }),
    )
    if (moved) return true
    const at = clockOf(leaves.get(path))
    const runsOn = (f: KisFact, value: string | undefined): boolean => {
      const then = clockOf(value)
      if (at === null || then === null) return false
      return (precedes(f, probe) && then <= at) || (precedes(probe, f) && at <= then)
    }
    return (
      runsOn(theirs, theirValue) &&
      baselines.some(
        b =>
          runsOn(b.fact, b.leaves?.get(path)) &&
          !actorSideWrites.some(w => mayFallBetween(w, b.fact, probe)),
      )
    )
  }

  const ignorableSelector = decodedRequestOf(probe).argSlots.some(slot => slot.location !== 'path')
  /**
   * The body is the record the path id names, whatever filter or format rides along: it states that id beside a novel
   * text. An id-shaped segment alone may be a period or a report number, under which each caller gets its own, possibly
   * empty, view: a body with an empty collection, or with nothing but counts, flags and clocks, is no such record.
   */
  const servesPathRecord = (): boolean => {
    const pathId = pathIdOf(probe)
    const values = [...leaves.values()]
    const isText = (v: string): boolean =>
      hasLetter(v) && v !== 'true' && v !== 'false' && clockOf(v) === null
    return (
      pathId !== undefined &&
      values.includes(pathId) &&
      values.some(v => isText(v) && isNovel(v)) &&
      !holdsEmptyCollection(probe.responseJson ?? tryParseJson(probe.responseBody))
    )
  }
  // Another principal's `403` or typed `2xx` refusal of a request that names no object: the operation is restricted by role.
  const drawsRoleLine =
    namesNoObject(probe) &&
    others.some(
      f =>
        isPolicyRefusalOf(snapshot, f, probe) &&
        isSameOperation(f, probe, snapshot.opId) &&
        actor.tenant !== null &&
        principalOf(snapshot, f).tenant === actor.tenant &&
        namesProbedObject(snapshot, f, probe),
    )
  /** `f` was served the probe's leaves, but for the per-request ones, and one of them is no clock, count or own input. */
  const showsProbedData = (f: KisFact, isPeer: boolean): boolean => {
    if (!decodedRequestOf(f).isReadOperation || !namesProbedObject(snapshot, f, probe)) return false
    const served = wholeLeavesOf(f)
    if (served === null || served.size !== leaves.size) return false
    const differing = [...leaves].filter(([path, value]) => served.get(path) !== value)
    const isSameObject = differing.every(([path]) => {
      const theirValue = served.get(path)
      return theirValue !== undefined && isPerRequestLeaf(path, f, theirValue)
    })
    if (!isSameObject) return false
    // Two answers of one second share their clock, and two empty ones their counts: neither is anyone's data.
    return [...leaves].some(
      ([path, value]) =>
        served.get(path) === value &&
        isNovel(value) &&
        clockOf(value) === null &&
        ((!isPeer && differing.length === 0) || hasLetter(value)) &&
        (!isPeer || !wasSentByActor(value)),
    )
  }
  const sameObjectServed = others.some(f => {
    const them = principalOf(snapshot, f)
    if (actor.tenant === null || them.tenant === null) return false
    const isPeer = them.tenant === actor.tenant
    if (isPeer && !(drawsRoleLine && dominatesOnWire(snapshot, them.handle, probe))) return false
    if (!isPeer && ignorableSelector && baselines.length === 0 && !servesPathRecord()) return false
    return showsProbedData(f, isPeer)
  })
  if (sameObjectServed) return 'same_object_served'

  const written = others.some(
    w =>
      outcomeIsOk(foldStatus(w.status)) &&
      !decodedRequestOf(w).isReadOperation &&
      precedes(w, probe) &&
      writtenStringsOf(w).some(
        ({ path, text }) =>
          leavesHold(leaves, text) &&
          isNovel(text) &&
          !wasSentByActor(text) &&
          // Only a baseline read after the write could have shown the value, and only until the actor's view changed.
          baselines.some(
            b =>
              precedes(w, b.fact) &&
              actorSideWrites.every(
                i =>
                  !mayFallBetween(i, b.fact, probe) ||
                  (statesField(i, path) && !requestTextOf(i).includes(text)),
              ),
          ),
      ),
  )
  if (written) return 'counterparty_written_value'

  if (!namesNoObject(probe) || !decodedRequestOf(probe).isReadOperation) return null
  const asksTheSame = (f: KisFact): boolean =>
    isSameOperation(f, probe, snapshot.opId) && namesProbedObject(snapshot, f, probe)
  const withheldFromAnonymous = facts.some(f => {
    const { kind } = foldStatus(f.status)
    const isRefused = kind === 'unauthenticated' || kind === 'forbidden'
    return isRefused && isAnonymousKisFact(snapshot, f) && asksTheSame(f)
  })
  if (!withheldFromAnonymous) return null
  // Anyone not known to be of another tenant may be a third role, on any fork: its answer would say who may read this.
  const askedInTenant = recorded.filter(f => {
    if (f.actorPersona === probe.actorPersona || isAnonymousKisFact(snapshot, f)) return false
    const { tenant } = principalOf(snapshot, f)
    return (tenant === null || tenant === actor.tenant) && asksTheSame(f)
  })
  if (new Set(askedInTenant.map(f => f.actorPersona)).size !== 1) return null
  const adminEqualsMember = others.some(f => {
    const them = principalOf(snapshot, f)
    return (
      actor.tenant !== null &&
      them.tenant === actor.tenant &&
      dominatesOnWire(snapshot, them.handle, probe) &&
      showsProbedData(f, true)
    )
  })
  return adminEqualsMember ? 'admin_equals_member_identical_body' : null
}
