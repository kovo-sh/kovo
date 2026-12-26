/** The `SwarmBoard` lead dedup key: two posts are one lead only when every part of it is equal. */
import { createHash } from 'node:crypto'
import type { LeadAuthorship } from '../../core/ports/kovo-scan-runtime.ts'
import type { LeadAnchor } from './swarm-board.ts'

/** sha256 of a lead text with whitespace runs folded. */
const leadTextHash = (text: string): string =>
  createHash('sha256').update(text.split(/\s+/).filter(Boolean).join(' ')).digest('hex')

/** The author kind is part of the key: a host note never swallows a worker's own lead as its duplicate. */
export function leadDedupKey(
  lead: LeadAnchor & {
    readonly authorship: LeadAuthorship
    readonly area: string
    readonly routePath: string | null
  },
  text: string,
): string {
  const { authorship, area, origin, route, routePath, oracle } = lead
  const anchor = [origin, route, routePath, oracle].map(part => part ?? '')
  return [authorship.kind, area, ...anchor, leadTextHash(text)].join('\u0000')
}
