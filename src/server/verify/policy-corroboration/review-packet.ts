/** The one name of a reviewer's brief: a stored verdict cites it, and the run timeline joins its records on it. */
import { createHash } from 'node:crypto'
import type { ReviewPacket } from '../../observability/post-loop-review.ts'
import type { OmittedExchangeCatalog } from './omitted-exchange-tools.ts'

export const sha256Of = (value: unknown): string =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex')

/** The exchanges a case file leaves out are named by the hash of their catalog: their bodies can be megabytes per lead. */
export const packetOf = ({
  omittedExchanges: _namedByHash,
  ...brief
}: { readonly leadId: string } & OmittedExchangeCatalog): ReviewPacket => ({
  packetSha256: sha256Of(brief),
  leadId: brief.leadId,
})
