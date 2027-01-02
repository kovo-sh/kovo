/**
 * Anonymous REST refusals that still serve the probe's record (VETO polarity, pure: zero I/O, zero clock, zero module
 * state).
 *
 * `200 { success: false, error: 'UNAUTHORIZED', x: { .. } }` alone cannot say whether `x` is response metadata or the
 * record, and no member name decides it. The probe's own answer does: a scalar beside the error that the probe was served too,
 * member name and exact value, is record data the anonymous caller already had. Metadata of this one reply (a request id,
 * a timestamp) repeats nothing. Any one repeated scalar counts, and a body that cannot be read whole repeats (fail closed).
 *
 * One repeat is not the record: the path the anonymous caller itself requested. Any other repeated scalar stands (fail
 * closed), even constant metadata: no other reply proves it is no record, as a 401 of a second page may leak the same one.
 */
import { ENVELOPE_SLOT_FOLD, isErrorMember } from '../../protocol/operation-ir.ts'
import { collectJsonLeavesBounded } from '../support/bounded-json-walk.ts'
import { sealedResponseJsonReadings } from '../support/principal-planes.ts'
import type { EvidenceFactGraph, FactExchange, PublicVetoFact } from './types.ts'

const leafKey = (key: string, value: string | number | boolean): string =>
  JSON.stringify([key, value])

/** Every scalar the probe was served with its nearest member name, over every sealed reading; `null`: not read whole. */
function servedLeaves(probe: FactExchange): ReadonlySet<string> | null {
  const sealed = sealedResponseJsonReadings(probe)
  if (sealed.kind === 'cut') return null
  const leaves = new Set<string>()
  for (const reading of sealed.readings) {
    const read = collectJsonLeavesBounded(reading)
    if (read.kind === 'exhausted') return null
    for (const { key, value } of read.value) leaves.add(leafKey(key, value))
  }
  return leaves
}

/**
 * What a reply holds beside its error members: every object and list, and each root scalar the envelope grammar does not
 * name (a record may be spread flat beside `success: false`; `status` / `path` / `message` describe the reply itself).
 */
const besideError = (json: unknown): object =>
  typeof json !== 'object' || json === null || Array.isArray(json)
    ? {}
    : Object.fromEntries(
        Object.entries(json).filter(
          ([k, v]) =>
            !isErrorMember(k) &&
            ((typeof v === 'object' && v !== null) || !ENVELOPE_SLOT_FOLD.has(k.toLowerCase())),
        ),
      )

/**
 * Whether some reading of `sighting` repeats, beside its error, a scalar the probe was served (`null`: none does). A reply
 * that cannot be read whole repeats, and its unseen rest may name any object (`linksTruncated`).
 */
function servedLeafRepeat(
  sighting: FactExchange,
  served: ReadonlySet<string> | null,
): Pick<PublicVetoFact, 'linksTruncated'> | null {
  const sealed = sealedResponseJsonReadings(sighting)
  if (sealed.kind === 'cut') return { linksTruncated: true }
  const walks = sealed.readings.map(reading => collectJsonLeavesBounded(besideError(reading)))
  if (walks.some(w => w.kind === 'exhausted')) return { linksTruncated: true }
  const requested = [sighting.pathAndQuery, sighting.pathAndQuery.split('?', 1)[0]]
  const repeats = walks.some(
    w =>
      w.kind === 'ok' &&
      w.value.some(
        ({ key, value }) =>
          served === null || (served.has(leafKey(key, value)) && !requested.some(p => p === value)),
      ),
  )
  return repeats ? { linksTruncated: false } : null
}

/**
 * The public sightings of `probe`'s record inside anonymous REST replies that read as bare refusals (`isBareRefusal`,
 * owned by `predicates.ts`), which the graph itself minted no veto for. Each is scoped like any other sighting, and no
 * scope orders one by its raw position: only the sealed view orders exchanges.
 */
export function declaredRefusalSightings(
  graph: EvidenceFactGraph,
  probe: FactExchange,
  isBareRefusal: (f: FactExchange) => boolean,
): readonly PublicVetoFact[] {
  const credentialPlane = graph.exchanges.some(f => f.hasAuthHeaders)
  const anonymous = (f: FactExchange): boolean =>
    f.canonicalActor === null || (f.isReadOperation && !f.hasAuthHeaders && credentialPlane)
  const refusals = graph.exchanges.filter(
    f => f !== probe && f.origin === probe.origin && anonymous(f) && isBareRefusal(f),
  )
  if (refusals.length === 0) return []
  const minted = new Set(graph.publicVetoes.map(v => v.exchangeId))
  const served = servedLeaves(probe)
  return refusals.flatMap(f => {
    const repeat = minted.has(f.exchangeId) ? null : servedLeafRepeat(f, served)
    return repeat === null ? [] : [{ ...f, ...repeat, isSubstantive: true }]
  })
}
