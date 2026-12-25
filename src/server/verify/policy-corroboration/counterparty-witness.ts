/**
 * The positive host witness a served read without a host mint needs before it is a Tier 2 `disclosure`. An endpoint that
 * ignores a foreign selector (`?user=<other>`) answers `200` with the caller's own rows, and a per-request timestamp makes
 * that body differ from every baseline: neither leaves nor a difference show another principal's data. Pure over the
 * sealed facts; any doubt is `null` (no witness).
 *
 *   - `same_object_served`: another principal was served the very same request with the same leaves, but for those the
 *     host attests as per-request (`isPerRequestLeaf`). Either it is of another known tenant (whether that record is meant
 *     to be shared is the reviewer's question; where an argument names the object, a selector the route may ignore, the
 *     actor's own baseline must lack some of the leaves, or two empty exports match), or the request names no object at
 *     all and the route draws a role line: a higher-ranked same-tenant principal was served it and another was refused;
 *   - `counterparty_written_value`: the probe shows a value another principal wrote, which the actor never sent, which its
 *     own later read of the same operation does not show, and which no write on the actor's side (its own, a same-tenant
 *     or an anonymous one) since that read sent itself or may have produced as a server default (`statesField`); a
 *     write that names no field of that record and whose strings the probe does not show touched another record;
 *   - `same_object_refused`: a same-tenant peer of equal or higher rank was refused that very object, so the route does
 *     read the selector and restricts it (`restrictingPeerDenials`).
 */
import { isDeepStrictEqual } from 'node:util'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  type ScalarLeaf,
} from '../coding-prove/support/json-leaves.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { surelyBefore } from './state-pollution.ts'
import {
  claimReferencedIds,
  decodedRequestOf,
  emptyJsonRootOf,
  isAnonymousKisFact,
  isSameOperation,
  isServedStatus,
  namesProbedObject,
  principalOf,
  rankRelationOf,
  requestTextOf,
  responseLeavesOf,
  restrictingPeerDenials,
} from './wire-facts.ts'

export type CounterpartyWitness =
  | 'same_object_served'
  | 'counterparty_written_value'
  | 'same_object_refused'

type Leaves = ReadonlyMap<string, string>

/** The leaves of a whole served body (none for `[]`, `{"items":[]}`); `null`: cut, undecodable, a root `null`, not served. */
function wholeLeavesOf(f: KisFact): Leaves | null {
  if (!isServedStatus(f.status) || carriesBrokerCutMark(f.responseHeaders)) return null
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

/** The instant a leaf states as a date with a time of day, or `null`: a bare number or a dated label is no clock. */
function clockOf(text: string | undefined): number | null {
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

const fieldNamesOf = (f: KisFact): ReadonlySet<string> =>
  new Set(sentLeavesOf(f).flatMap(([path]) => (path.length > 0 ? [path.at(-1)!] : [])))

/**
 * The write `i` may have put a row into what the probe shows: it names a field of the record `w` wrote, the probe shows
 * a string it sent, or it sent no string at all (nothing to tell it apart by). One that sent strings, none shown and no
 * field of that record (a login, a preference), cannot have defaulted a field it does not know.
 */
function mayTouchRecord(i: KisFact, w: KisFact, shown: Leaves): boolean {
  const strings = writtenStringsOf(i)
  if (strings.length === 0 || strings.some(({ text }) => leavesHold(shown, text))) return true
  const fields = fieldNamesOf(w)
  return [...fieldNamesOf(i)].some(name => fields.has(name))
}

/** A state change that may have landed: only a `4xx` answer says it did not. */
const mayHaveWritten = (f: KisFact): boolean =>
  !decodedRequestOf(f).isReadOperation && (f.status < 400 || f.status > 499)

const isSameRequest = (a: KisFact, b: KisFact): boolean =>
  a.method === b.method &&
  a.path === b.path &&
  isDeepStrictEqual(a.query ?? {}, b.query ?? {}) &&
  isDeepStrictEqual(a.requestBody, b.requestBody)

/** The witness that the leaves the probe was served are another principal's, or `null`. */
export function counterpartyWitnessOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): CounterpartyWitness | null {
  const leaves = wholeLeavesOf(probe)
  if (leaves === null || isAnonymousKisFact(snapshot, probe)) return null
  if (restrictingPeerDenials(snapshot, probe).length > 0) return 'same_object_refused'

  const facts = snapshot.facts.filter(f => f !== probe && f.origin === probe.origin)
  const own = facts.filter(f => f.actorPersona === probe.actorPersona)
  const others = facts.filter(
    f => f.actorPersona !== probe.actorPersona && !isAnonymousKisFact(snapshot, f),
  )
  // The actor's own reads of this operation, on anything but the probed object.
  const baselines = own.flatMap(fact => {
    const isBaseline =
      isServedStatus(fact.status) &&
      decodedRequestOf(fact).isReadOperation &&
      isSameOperation(fact, probe, snapshot.opId) &&
      !namesProbedObject(snapshot, fact, probe)
    return isBaseline ? [{ fact, leaves: wholeLeavesOf(fact) }] : []
  })
  // An unreadable baseline may hold anything, the probed values included.
  if (baselines.some(b => b.leaves === null)) return null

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
  const sentByActor = own.map(requestTextOf)
  const isNovel = (value: string): boolean =>
    !request.includes(value) &&
    !baselines.some(b => b.leaves !== null && leavesHold(b.leaves, value))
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

  const { argSlots } = decodedRequestOf(probe)
  const ignorableSelector = argSlots.some(slot => slot.location !== 'path')
  // A lower role's `403` on a request that names no object: the route itself is restricted by role.
  const drawsRoleLine =
    argSlots.length === 0 &&
    others.some(
      f =>
        f.status === 403 &&
        actor.tenant !== null &&
        principalOf(snapshot, f).tenant === actor.tenant &&
        namesProbedObject(snapshot, f, probe),
    )
  const sameObjectServed = others.some(f => {
    const them = principalOf(snapshot, f)
    if (actor.tenant === null || them.tenant === null) return false
    const isPeer = them.tenant === actor.tenant
    if (isPeer && !(drawsRoleLine && rankRelationOf(them.role, actor.role) === 'higher'))
      return false
    if (!isPeer && ignorableSelector && baselines.length === 0) return false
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
  })
  if (sameObjectServed) return 'same_object_served'

  const written = others.some(
    w =>
      isServedStatus(w.status) &&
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
                  !mayTouchRecord(i, w, leaves) ||
                  (statesField(i, path) && !requestTextOf(i).includes(text)),
              ),
          ),
      ),
  )
  return written ? 'counterparty_written_value' : null
}
