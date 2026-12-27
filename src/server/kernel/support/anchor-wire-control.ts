/**
 * Whether the owner's anchor exchange itself opened the object (pure, fail closed): a lexical share, grant or public
 * audience value it sent or was served. The kernel's window and prior-run grant vetoes read the later exchanges.
 */
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { sealFactCustodyView } from './scoped-capability-lattice.ts'
import { isShareOrGrantFact } from './share-grant-visibility.ts'
import { ownsId, requestContainsLiteral } from './tenancy-visibility-helpers.ts'
import { withoutVolatileForeignRecords } from './tenancy-anchor-volatile-records.ts'

interface AnchorAudienceQuery {
  readonly graph: EvidenceFactGraph
  readonly anchor: FactExchange
  readonly victimTenant: string
  /** The bound object id (`null`: none; every scope the anchor names counts). */
  readonly victimId: string | null
  /** The owner's seed canary. */
  readonly canary: string
  readonly isShareOrGrantMutation: boolean | undefined
}

/** The anchor read less the records of unrelated objects it listed beside the owner's own. */
export function anchorPublicOrShared(q: AnchorAudienceQuery): boolean {
  const facts = [...new Map(q.graph.exchanges.map(f => [f.exchangeId, f])).values()]
  const custody = sealFactCustodyView(facts)
  const ports = { ownsId, requestContainsLiteral, custody }
  const own = withoutVolatileForeignRecords(
    q.anchor,
    q.graph.exchanges,
    q.victimId,
    q.canary,
    ports,
  )
  const { isShareOrGrantMutation, victimId, canary, victimTenant } = q
  return isShareOrGrantFact(own, isShareOrGrantMutation, true, victimId, null, canary, [
    victimTenant,
  ])
}
