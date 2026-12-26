/** The one name of a reviewer's brief: a stored verdict cites it, and the run timeline joins its records on it. */
import { createHash } from 'node:crypto'
import type { ReviewPacket } from '../../observability/post-loop-review.ts'

export const sha256Of = (value: unknown): string =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex')

export const packetOf = (brief: { readonly leadId: string }): ReviewPacket => ({
  packetSha256: sha256Of(brief),
  leadId: brief.leadId,
})
