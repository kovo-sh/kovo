/**
 * Which recorded reads show who the application says the probe's actor is: a profile, a session bootstrap, a settings
 * document. Selected by structure and value alone, never by a route or a field name: a whole served read that names no
 * object (`isSelectorlessRead`) answering one JSON document (never a listing), where either
 *   - a standalone record states one of the actor's attested identities and no other persona got the same answer, or
 *   - another persona was answered a different document for the same request.
 * One read per request. A fork's state may have moved since it was copied, so the probe's own universe is preferred, then
 * the live target, then any other fork; within one, broker record order.
 */
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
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
      standaloneRecordsOf(f).size > 0,
  )
  const attested = attestedIdentitiesOf(snapshot, probe.actorPersona)
  const namesActor = (f: KisFact): boolean =>
    [...standaloneRecordsOf(f).values()].some(record =>
      Object.values(record).some(value => attested.has(selfIdNorm(value))),
    )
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
