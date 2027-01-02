/** The confirming twin of the `r305_cf` / `r305_cg` visitor-link mutants (`scripts/lib/clean-twin-mutators-r305-c*`). */
import assert from 'node:assert/strict'
import { R305_CF_HOP_ID } from '../../scripts/lib/clean-twin-mutators-r305-cf-visitor-capability-read-cb14f72fc53c.mts'
import {
  type FuzzSubject,
  patchExchanges,
  subjectRoot,
  withRoot,
} from '../../scripts/lib/clean-twin-subject.mts'

/** The mutant whose actor is served another workspace id: its read is the last prepended hop but the owner's. */
export function actorServedAnotherId(mutated: FuzzSubject): FuzzSubject {
  const root = subjectRoot(mutated)
  const hops: string[] = []
  patchExchanges(root, ex => {
    const id = String(ex.exchangeId)
    if (id.startsWith(R305_CF_HOP_ID) && !hops.includes(id)) hops.push(id)
    return ex
  })
  const actorReads = hops.at(-2)
  assert.ok(actorReads)
  const responseBody = JSON.stringify({ workspace: 'wsp-2d84b7f05c9e1a36' })
  return withRoot(
    mutated,
    patchExchanges(root, ex => (ex.exchangeId === actorReads ? { ...ex, responseBody } : ex)),
  )
}
