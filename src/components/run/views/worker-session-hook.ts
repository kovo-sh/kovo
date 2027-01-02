// Worker-session state for the worker inspector (split from `workflow-inspector.tsx`): the durable-session poller
// hook plus the per-worker derived rows (step, report messages, exchanges, facts, findings, Round-0 pipeline state).
import { useEffect, useMemo, useRef, useState } from 'react'
import { readWorkerSessionAction } from '../../../actions.ts'
import type { WorkerSessionData } from '../../../shared/worker-session.ts'
import { useRun, useRunModel } from '../data.tsx'
import { deriveRound0PipelineState, isRound0ThreatModelWorker } from '../format.ts'
import { planStepOf } from '../model.ts'
import type { Assignment } from '../model.ts'
import { createWorkerSessionPoller } from './worker-session-poll.ts'
import type { WorkerSessionPoller, WorkerSessionPollState } from './worker-session-poll.ts'

export type SessionState = WorkerSessionPollState<WorkerSessionData> & { retry: () => void }

/** Live transcript reads never cancel on SSE ticks; see `createWorkerSessionPoller`. */
export function useWorkerSession(runId: string, a: Assignment | undefined): SessionState {
  const [s, setS] = useState<WorkerSessionPollState<WorkerSessionData>>({
    last: null,
    loading: true,
  })
  const poller = useRef<WorkerSessionPoller | null>(null)
  useEffect(() => {
    const p = createWorkerSessionPoller(
      workerId => readWorkerSessionAction({ data: { runId, workerId } }),
      setS,
    )
    poller.current = p
    return () => {
      p.dispose()
      poller.current = null
    }
  }, [runId])
  const key = a ? { workerId: a.id, turnsUsed: a.turnsUsed, status: a.status } : undefined
  // re-read as a live worker takes turns
  useEffect(() => {
    if (key) poller.current?.request(key)
  }, [runId, key?.workerId, key?.turnsUsed, key?.status])
  return {
    ...s,
    retry: () => {
      if (key) poller.current?.request(key, true)
    },
  }
}

/** Everything the worker inspector reads for worker `id`; `missing` when the worker is not in this run's data. */
export function useWorkerInspectorData(id: string) {
  const { detail, events } = useRun()
  const model = useRunModel()
  const a = model.workerById.get(id)
  const session = useWorkerSession(detail.run.id, a)
  const round0 = useMemo(
    () =>
      a && isRound0ThreatModelWorker(a)
        ? deriveRound0PipelineState({ assignment: a, detail, events })
        : null,
    [a, detail, events],
  )
  if (!a) return { kind: 'missing', detail } as const
  return {
    kind: 'found',
    detail,
    model,
    a,
    session,
    round0,
    step: planStepOf(model, a),
    msgs: detail.messages.filter(m => m.threadId === a.id),
    exs: (model.exchangesByWorker.get(a.id) ?? [])
      .slice()
      .sort((x, y) => x.createdAt - y.createdAt),
    facts: model.factsByWorker.get(a.id) ?? [],
    fs: model.workerFindings.get(a.id) ?? [],
    nTurns: session.last ? session.last.data.turns.length : null,
    nArts: session.last?.data.artifacts.length ?? 0,
    reqCount: round0 ? round0.counts.requests : a.requestsUsed,
  } as const
}
