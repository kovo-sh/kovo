/**
 * Where each lead of a post-loop review came from: the agent, and the rejected attempt or recorded request behind it.
 * For the team's run timeline only. No review pass takes this as an input, so no reviewer or fact checker can see it.
 */
import { ownWitnessRefOf, storedWitnessSnapshotIds } from '../../lead.ts'
import { assertNever } from '../../shared/run-status.ts'
import { senderOf } from '../core/ids/broker-assignment.ts'
import { agentNameOf, ROOT_AGENT_ID } from '../observability/loop-timeline.ts'
import { posterOf, type LeadOrigin } from '../observability/post-loop-verdict-records.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { StorePart } from '../store.ts'

export function reviewLeadOriginsOf(
  storage: StorePart<'client' | 'listBoardMessages'>,
  runId: string,
  leads: readonly StoredVerificationLead[],
  boardLeads: readonly { readonly id: string }[],
): readonly LeadOrigin[] {
  const request = storage.client.prepare(
    'SELECT worker_id, assignment_id FROM broker_exchanges WHERE run_id = ? AND id = ?',
  )
  const agentOf = (exchangeId: string): string | null => {
    const row = request.get(runId, exchangeId)
    const textOf = (value: unknown) => (typeof value === 'string' ? value : null)
    const sender = senderOf({
      workerId: textOf(row?.['worker_id']),
      assignmentId: textOf(row?.['assignment_id']),
    })
    switch (sender.kind) {
      case 'run_session':
        return agentNameOf(ROOT_AGENT_ID)
      case 'agent':
        return sender.agentId
      case 'not_recorded':
        return null
      default:
        return assertNever(sender, 'Sender')
    }
  }
  const stored = leads.map((lead): LeadOrigin => {
    const own = ownWitnessRefOf(lead)
    const [probeExchangeId = ''] = lead.exchangeIds // a stored lead lists its probe first
    const agent = agentOf(probeExchangeId)
    if (own === null)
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
