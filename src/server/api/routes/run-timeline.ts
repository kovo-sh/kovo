/**
 * Team-only read API behind the run timeline page:
 *   GET /api/runs/$runId/timeline                    the phase tree; the continuous loop lists its agents only
 *   GET /api/runs/$runId/timeline/agents/$agentId    every turn of one agent
 *   GET /api/runs/$runId/timeline/turns/$turnId      every atomic step of one turn
 *   GET /api/runs/$runId/timeline/$stepId            one atomic step with its full detail
 *
 * Without the dev setting every request gets the same 404, before the run is looked up.
 */
import { id } from '../../../domain.ts'
import { loadRunPersonaKeyring } from '../../boundary/custody/vault.ts'
import { isRunTimelineEnabled } from '../../core/config/index.ts'
import { parseSessionId } from '../../core/ids/custody-ids.ts'
import { requireRedactionKeyring } from '../../core/result/stage-result.ts'
import {
  buildAgentTurns,
  buildLoopStepPage,
  buildTurnSteps,
  type LoopStepRow,
  type LoopTurnRow,
  type SavedTranscript,
  type SavedTurn,
  type TranscriptRef,
} from '../../observability/loop-timeline.ts'
import {
  buildRunTimeline,
  buildTimelineStepPage,
  RUN_TIMELINE_EVENT_KINDS,
} from '../../observability/run-timeline-tracer.ts'
import { redact, redactJsonValue, type NamedSecret } from '../../redact.ts'
import { createSessionQuery } from '../../session-query/index.ts'
import type { Store } from '../../store.ts'

export type { LoopSpan, LoopStepPage, LoopStepRow } from '../../observability/loop-timeline.ts'
export type { RunTimeline, TimelineStepPage } from '../../observability/run-timeline-tracer.ts'
export interface AgentTurns {
  readonly turns: readonly LoopTurnRow[]
}
export interface TurnSteps {
  readonly steps: readonly LoopStepRow[]
}

export type RunTimelineQuery =
  | { readonly kind: 'timeline'; readonly runId: string }
  | { readonly kind: 'agent'; readonly runId: string; readonly agentId: string }
  | { readonly kind: 'turn'; readonly runId: string; readonly turnId: string }
  | { readonly kind: 'step'; readonly runId: string; readonly stepId: string }

const HEADERS = { 'cache-control': 'no-store' }
const refuse = (status: 400 | 404, text: string) => new Response(text, { status, headers: HEADERS })

/** `openStore` runs only once the setting and the run ID have passed. */
export function runTimelineResponse(openStore: () => Store, query: RunTimelineQuery): Response {
  if (!isRunTimelineEnabled()) return refuse(404, 'Not found.')
  const { runId } = query
  if (!id.safeParse(runId).success) return refuse(400, 'Invalid run ID.')
  const store = openStore()
  let run: ReturnType<Store['run']>
  try {
    run = store.run(runId)
    store.getRunTenant(runId)
  } catch {
    return refuse(404, 'Run not found.') // same answer for a missing run and another tenant's run
  }
  const events = store.eventsOfKinds(runId, RUN_TIMELINE_EVENT_KINDS)
  const executing = run.status === 'running'
  const answer = (body: object | null, missing: string): Response =>
    body === null ? refuse(404, missing) : Response.json({ runId, ...body }, { headers: HEADERS })
  switch (query.kind) {
    case 'timeline':
      return answer(buildRunTimeline(events, executing), 'Run not found.')
    case 'agent': {
      const turns = buildAgentTurns(events, executing, query.agentId)
      return answer(turns && ({ turns } satisfies AgentTurns), 'Agent not found.')
    }
    case 'turn': {
      const steps = buildTurnSteps(events, executing, query.turnId)
      return answer(steps && ({ steps } satisfies TurnSteps), 'Turn not found.')
    }
    case 'step': {
      const page =
        buildTimelineStepPage(events, executing, query.stepId) ??
        buildLoopStepPage(events, executing, query.stepId, ref => readSavedTurn(store, run, ref))
      return answer(page, 'Step not found.')
    }
  }
}

const unavailable = (reason: string) => ({ kind: 'unavailable', reason }) as const

/** One model turn of the durable transcript, redacted again with the run's current keyring. */
function readSavedTurn(
  store: Store,
  run: { readonly id: string; readonly projectId: string },
  ref: TranscriptRef,
): SavedTranscript<SavedTurn> {
  const sessionId = parseSessionId(ref.file)
  if (sessionId === null) return unavailable('The record names no valid transcript.')
  let secrets: NamedSecret[]
  try {
    secrets = requireRedactionKeyring([loadRunPersonaKeyring(store, run)], 'run timeline')
  } catch {
    return unavailable('Withheld: the run’s secrets could not be loaded to redact it.')
  }
  let session
  try {
    const at = { branchId: ref.branch, branchTurn: ref.index }
    session = createSessionQuery(store.directory).turn(sessionId, at)
  } catch {
    return unavailable('The saved transcript could not be read.')
  }
  const turn = session.kind === 'read' ? session.turns[0] : undefined
  if (!turn)
    return unavailable(
      'This turn is not in the saved transcript. A running turn is saved when the next one starts.',
    )
  const clean = (text: string): string => redact(text, secrets)
  const argumentsOf = (value: unknown): string => {
    const redacted = redactJsonValue(value, secrets)
    return clean(typeof redacted === 'string' ? redacted : JSON.stringify(redacted, null, 2))
  }
  const saved: SavedTurn = {
    reasoning: clean(turn.thinking.join('\n')),
    reply: clean(turn.text.join('\n')),
    toolCalls: turn.toolCalls.map(({ id: callId, arguments: args, result }) => ({
      id: callId,
      arguments: argumentsOf(args),
      output: result.kind === 'returned' ? clean(result.text) : null,
    })),
  }
  return { kind: 'saved', value: saved }
}
