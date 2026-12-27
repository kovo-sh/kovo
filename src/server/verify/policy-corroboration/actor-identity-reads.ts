/**
 * Which recorded reads show who the application says the probe's actor is: a profile, a session bootstrap, a settings
 * document. Selected by structure and value alone, never by a route or a field name: a whole served read that names no
 * object (`isSelectorlessRead`) answering one document (a JSON record, never a listing, or any other text, e.g. a
 * server-rendered page), where either
 *   - it states one of the actor's attested identities (JSON: in a standalone record) and no other persona read it, or
 *   - another persona was answered a different document for the same request.
 * One read per request. A fork's state may have moved since it was copied, so the probe's own universe is preferred, then
 * the live target, then any other fork; within one, broker record order.
 */
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import { boundedContains } from '../../kernel/support/bounded-contains.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isJsonText } from '../replay/kis-wire-fidelity.ts'
import { sameUniverse, stateUniverseOf } from './fork-universe-scope.ts'
import {
  attestedIdentitiesOf,
  isSelectorlessRead,
  standaloneRecordsOf,
} from './prober-recipient.ts'

/** The whole request (it carries no query): one endpoint may multiplex many calls told apart by their body. */
const requestKeyOf = (f: KisFact): string =>
  JSON.stringify([f.method.toUpperCase(), f.path, f.requestBody ?? null])

const answerOf = (f: KisFact): string => f.responseBody ?? JSON.stringify(f.responseJson)

/** The whole answer as text when it is no JSON at all; `null` for JSON, an empty body and binary bytes. */
const plainTextOf = ({ responseBody, responseJson, responseBinary }: KisFact): string | null => {
  if (responseJson !== undefined || responseBinary !== undefined) return null
  if (responseBody === undefined || responseBody.trim() === '') return null
  // `parseJsonSafe` gives up on a document past its ceiling, which `isJsonText` still tells from plain text.
  const isJson = parseJsonSafe(responseBody).ok || isJsonText(responseBody)
  return isJson ? null : responseBody
}

const universeRankOf = (probe: KisFact, read: KisFact): number => {
  const universe = stateUniverseOf(read)
  if (sameUniverse(stateUniverseOf(probe), universe)) return 0
  return universe.kind === 'canonical' ? 1 : 2
}

/** The reads among `reads` (any persona's, in broker record order) that show `probe`'s actor to itself. */
export function actorIdentityReadsOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact & { readonly actorPersona: string },
  reads: readonly KisFact[],
): readonly KisFact[] {
  const origin = normalizeOrigin(probe.origin)
  const probed = requestKeyOf(probe)
  const documents = reads.filter(
    f =>
      normalizeOrigin(f.origin) === origin &&
      requestKeyOf(f) !== probed &&
      isSelectorlessRead(f) &&
      (standaloneRecordsOf(f).size > 0 || plainTextOf(f) !== null),
  )
  const attested = attestedIdentitiesOf(snapshot, probe.actorPersona)
  // In running text a bare number is a count or a price as much as an id, so only a distinctive identity names anyone.
  const distinctive = [...attested].filter(identity => !isNumericSegment(identity))
  const namesActor = (f: KisFact): boolean => {
    const text = plainTextOf(f)?.toLowerCase()
    return text === undefined
      ? [...standaloneRecordsOf(f).values()].some(record =>
          Object.values(record).some(value => attested.has(selfIdNorm(value))),
        )
      : distinctive.some(identity => boundedContains(text, identity))
  }
  const isPersonal = (own: KisFact): boolean => {
    const others = documents.filter(
      f => f.actorPersona !== own.actorPersona && requestKeyOf(f) === requestKeyOf(own),
    )
    const differing = others.filter(f => answerOf(f) !== answerOf(own))
    return differing.length > 0 || (others.length === 0 && namesActor(own))
  }
  const picked = new Map<string, KisFact>()
  const mine = documents
    .filter(f => f.actorPersona === probe.actorPersona)
    .toSorted((a, b) => universeRankOf(probe, a) - universeRankOf(probe, b))
  for (const read of mine) {
    const key = requestKeyOf(read)
    if (!picked.has(key) && isPersonal(read)) picked.set(key, read)
  }
  return [...picked.values()]
}
