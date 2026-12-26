/**
 * Where each lead of a post-loop review came from: the agent, and the rejected attempt or recorded request behind it.
 * For the team's run timeline only. No review pass takes this as an input, so no reviewer or fact checker can see it.
 */
import { ownWitnessRefOf, storedWitnessSnapshotIds } from '../../lead.ts'
import { posterOf, type LeadOrigin } from '../observability/post-loop-verdict-records.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { Store } from '../store.ts'

export function reviewLeadOriginsOf(
  storage: Pick<Store, 'client' | 'listBoardMessages'>,
  runId: string,
  leads: readonly StoredVerificationLead[],
  boardLeads: readonly { readonly id: string }[],
): readonly LeadOrigin[] {
  const sender = storage.client.prepare(
    'SELECT worker_id AS agent FROM broker_exchanges WHERE run_id = ? AND id = ?',
  )
  const senderOf = (exchangeId: string): string | null => {
    const agent = sender.get(runId, exchangeId)?.['agent']
    return typeof agent === 'string' ? agent : null
  }
  const stored = leads.map((lead): LeadOrigin => {
    const own = ownWitnessRefOf(lead)
    const [probeExchangeId = ''] = lead.exchangeIds // a stored lead lists its probe first
    const agent = senderOf(probeExchangeId)
    if (own.kind === 'explore')
      return {
        ...{ leadId: lead.id, agent },
        from: { kind: 'recorded_request', exchangeId: probeExchangeId },
      }
    const others = (storedWitnessSnapshotIds(lead.evidence) ?? []).filter(
      id => id !== own.kisSnapshotId,
    )
    return {
      ...{ leadId: lead.id, agent },
      from: { kind: 'rejected_attempts', kisSnapshotIds: [own.kisSnapshotId, ...others] },
    }
  })
  if (boardLeads.length === 0) return stored
  const posts = storage.listBoardMessages(runId, { limit: Number.MAX_SAFE_INTEGER })
  const bodies = new Map(posts.map(post => [post.id, post.body]))
  const posted = boardLeads.map(({ id }): LeadOrigin => ({
    ...{ leadId: id, agent: posterOf(bodies.get(id)), from: { kind: 'board_post' } },
  }))
  return [...stored, ...posted]
}
