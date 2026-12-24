/**
 * The positive host witness a served read without a host mint needs before it is a Tier 2 `disclosure`. An endpoint that
 * ignores a foreign selector (`?user=<other>`) answers `200` with the caller's own rows, and a per-request timestamp makes
 * that body differ from every baseline: neither leaves nor a difference show another principal's data. Pure over the
 * sealed facts; any doubt is `null` (no witness).
 *
 *   - `same_object_served`: a principal of another known tenant was served the very same request with the very same
 *     leaves (whether that record is meant to be shared is the reviewer's question). Where an argument names the object
 *     (a selector the route may ignore), the actor's own baseline must lack some of them, or two empty exports match;
 *   - `counterparty_written_value`: the probe shows a value another principal wrote, which the actor never sent and
 *     which its own later read of the same operation does not show;
 *   - `same_object_refused`: a same-tenant peer of equal or higher rank was refused that very object, so the route does
 *     read the selector and restricts it (`restrictingPeerDenials`).
 */
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { parseJsonSafe } from '../../protocol/slot-codec-framings.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
} from '../coding-prove/support/json-leaves.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { surelyBefore } from './state-pollution.ts'
import {
  claimReferencedIds,
  decodedRequestOf,
  isAnonymousKisFact,
  isSameOperation,
  isServedStatus,
  namesProbedObject,
  principalOf,
  requestTextOf,
  responseLeavesOf,
  restrictingPeerDenials,
} from './wire-facts.ts'

export type CounterpartyWitness =
  | 'same_object_served'
  | 'counterparty_written_value'
  | 'same_object_refused'

type Leaves = ReadonlyMap<string, string>

/** The leaves of a whole served body; `null` when it is cut, undecodable or was not served. */
function wholeLeavesOf(f: KisFact): Leaves | null {
  if (!isServedStatus(f.status) || carriesBrokerCutMark(f.responseHeaders)) return null
  const projected = responseLeavesOf(f)
  return projected.kind === 'json' || projected.kind === 'markup' ? projected.leaves : null
}

/**
 * A baseline's leaves. A complete JSON body holding no scalar (`[]`, `{"items":[]}`) is a readable empty state that
 * shows the actor nothing, not an unreadable body; a cut, binary, blank or non-JSON body stays `null`.
 */
function baselineLeavesOf(f: KisFact): Leaves | null {
  const whole = wholeLeavesOf(f)
  if (whole !== null || !isServedStatus(f.status) || carriesBrokerCutMark(f.responseHeaders))
    return whole
  if (f.responseBinary !== undefined || responseLeavesOf(f).kind !== 'undecodable') return null
  const parsed = f.responseJson === undefined ? parseJsonSafe(f.responseBody) : null
  const json = parsed === null ? f.responseJson : parsed.ok ? parsed.value : undefined
  if (json === null || typeof json !== 'object') return null
  try {
    return scalarLeaves(json).length === 0 ? new Map() : null
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return null
    throw err
  }
}

const equalLeaves = (a: Leaves, b: Leaves): boolean =>
  a.size === b.size && [...a].every(([path, value]) => b.get(path) === value)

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

/** The strings a request wrote. A value with no letter (a count, a date) may recur in any generated body. */
function writtenStringsOf(f: KisFact): readonly string[] {
  try {
    return scalarLeaves(decodedRequestOf(f).args).flatMap(([, value]) => {
      if (typeof value !== 'string') return []
      const text = value.trim().split(/\s+/).join(' ').toLowerCase()
      return text !== text.toUpperCase() && text !== 'true' && text !== 'false' ? [text] : []
    })
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return []
    throw err
  }
}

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
  const baselines = own.filter(
    f =>
      isServedStatus(f.status) &&
      decodedRequestOf(f).isReadOperation &&
      isSameOperation(f, probe, snapshot.opId) &&
      !namesProbedObject(snapshot, f, probe),
  )
  const baselineLeaves = baselines.map(baselineLeavesOf)
  // An unreadable baseline may hold anything, the probed values included.
  if (baselineLeaves.includes(null)) return null
  const shownToActor = (value: string): boolean =>
    baselineLeaves.some(b => b !== null && leavesHold(b, value))

  const tenant = principalOf(snapshot, probe).tenant
  const { argSlots } = decodedRequestOf(probe)
  const ignorableSelector = argSlots.some(slot => slot.location !== 'path')
  const request = requestTextOf(probe)
  const isNovel = (value: string): boolean => !request.includes(value) && !shownToActor(value)
  const sameObjectServed = others.some(f => {
    const theirs = principalOf(snapshot, f).tenant
    if (tenant === null || theirs === null || theirs === tenant) return false
    if (!decodedRequestOf(f).isReadOperation || !namesProbedObject(snapshot, f, probe)) return false
    const served = wholeLeavesOf(f)
    return served !== null && equalLeaves(served, leaves)
  })
  if (
    sameObjectServed &&
    (!ignorableSelector || baselines.length > 0) &&
    [...leaves.values()].some(isNovel)
  )
    return 'same_object_served'

  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const inRound = (f: KisFact): boolean => !runWide.has(f.exchangeId)
  const sentByActor = own.map(requestTextOf)
  const written = others.some(
    w =>
      isServedStatus(w.status) &&
      !decodedRequestOf(w).isReadOperation &&
      // Only a baseline read after the write could have shown the value.
      baselines.some(b => surelyBefore(w, b, inRound(w) && inRound(b))) &&
      writtenStringsOf(w).some(
        value =>
          leavesHold(leaves, value) &&
          isNovel(value) &&
          !sentByActor.some(text => text.includes(value)),
      ),
  )
  return written ? 'counterparty_written_value' : null
}
