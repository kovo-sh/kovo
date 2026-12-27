/** How an agent's start, stop and restart read, in its chat and on their own pages. */
import type { AgentLifeStep, ChatStep, LoopStepPage } from '../../../../src/actions/run-timeline.ts'

type DetailOf<K extends AgentLifeStep['detail']['kind']> = Extract<
  AgentLifeStep['detail'],
  { kind: K }
>
type Started = DetailOf<'agent_started'>
type Stopped = DetailOf<'agent_stopped'>

export const startText = ({ startedBy }: Pick<Started, 'startedBy'>): string =>
  startedBy === 'root'
    ? 'The Root, with a spawn_worker call'
    : 'Kovo, which started one prover on each open lead'

export const leadsText = (leads: Stopped['unsettled']): string =>
  leads.map(({ seq, route }) => [`lead #${seq}`, route].filter(Boolean).join(' ')).join(', ') ||
  'none'

export const posterText = ({ postedBy }: NonNullable<Started['lead']>): string =>
  postedBy.agent?.name ?? postedBy.workerId

export const receiptsText = (confirmed: Stopped['confirmed']): string =>
  confirmed.map(({ oracle, receiptId }) => `${oracle} (receipt ${receiptId})`).join(', ') || 'none'

/** Null unless the agent died: what of. */
export const deathOf = ({ state }: Pick<LoopStepPage['row'], 'state'>): string | null =>
  state.kind === 'failed' ? state.error.message : null

export const RESTARTS: Record<
  Extract<ChatStep['detail'], { kind: 'context_restarted' }>['reason'],
  string
> = {
  context_overflow: 'The conversation got too long for the model.',
  empty_response_retries: 'The model kept replying with nothing.',
}
