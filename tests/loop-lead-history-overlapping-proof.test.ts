/**
 * Run timeline, continuous loop: a lead's later history follows when the lead moved, not when the step that moved it
 * started. The recorder, board, `watchLeads` and reader are real; the clock and the proof's verdict are scripted.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { recordBoardConfirmation } from '../src/server/engine/coding-swarm/host-confirmation-boarding.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { watchLeads } from '../src/server/engine/coding-swarm/worker-call-facts.ts'
import type { LeadMove } from '../src/server/observability/loop-call-facts.ts'
import { LoopReader } from '../src/server/observability/loop-timeline-reader.ts'
import { openLoopTimeline } from '../src/server/observability/loop-timeline.ts'
import type { RunTimelineEvent } from '../src/server/observability/step-record.ts'
import { confirmedOracleRefs } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { operationKey } from './helpers/branded-seams.ts'

const OK = { exitCode: 0, text: '' }
const ROUTE = 'GET /api/items/:id'
const unread = () => ({ kind: 'unavailable', reason: 'none' }) as const

/** One proof runs from 1000 to 1500; the lead is posted by another call at `postedAt`. */
async function historyWith(postedAt: number) {
  const events: RunTimelineEvent[] = []
  const at = { now: 1_000 }
  const sink = {
    event: (_run: string, kind: string, _message: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail: structuredClone(detail) }),
  }
  const clock = { wallNow: () => at.now, monotonicNow: () => at.now }
  const root = openLoopTimeline(sink, 'run-1', 'file-1', clock).openAgent({
    ...{ kind: 'root', sessionId: 'root', signal: new AbortController().signal, scrub: String },
  })
  root.beginTurn(1)
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const post = () => {
    at.now = postedAt
    return root.tool({ id: 'post', function: { name: 'kovo_board' } }, async facts => {
      const anchor = { origin: null, route: operationKey(ROUTE), oracle: 'bola' }
      const { leads } = watchLeads(board, () =>
        board.postLead('root', 'src', 'check it', { kind: 'model_authored' }, anchor),
      )
      facts.describe(() => ({ kind: 'leads_board', leads }))
      return OK
    })
  }
  const verdict = Promise.withResolvers<void>()
  const prove = () => {
    at.now = 1_000
    return root.tool({ id: 'proof', function: { name: 'kovo_run' } }, async facts => {
      await verdict.promise
      const { leads } = watchLeads(board, () =>
        recordBoardConfirmation(
          board,
          { confirmedByOracle: {} },
          {
            ...{ kind: 'agentic', workerId: 'root', oracle: 'bola', receiptId: 'r1', origin: null },
            settles: confirmedOracleRefs('bola', []),
            operationKey: ROUTE,
            proof: { kind: 'worker_script', scriptSource: 'return 1' },
          },
          () => {},
        ),
      )
      facts.describe(() => ({
        ...{ kind: 'proof', proofId: 'p1', script: null, oracle: 'bola', mode: null },
        ...{ target: ROUTE, requests: { kind: 'recorded', round1: [], round2: [] }, leads },
      }))
      return OK
    })
  }
  if (postedAt < 1_000) await post()
  const proof = prove()
  if (postedAt >= 1_000) await post()
  at.now = 1_500
  verdict.resolve()
  await proof

  const loop = new LoopReader(events, false)
  const leadsBy = new Map<string, readonly (LeadMove & { later: readonly unknown[] })[]>()
  for (const id of loop.chat('root')!.turns.flatMap(({ stepIds }) => stepIds)) {
    const { detail } = loop.stepPage(id, unread)!
    if (detail.kind !== 'tool_called') continue
    const leads = detail.leads.map(({ later, ...move }) => ({
      ...move,
      later: later.map(({ kind, at }) => [kind, at]),
    }))
    leadsBy.set(detail.toolCallId, leads)
  }
  return leadsBy
}

for (const [name, postedAt] of [
  ['started before the lead was posted', 1_200],
  ['started after the lead was posted', 800],
] as const)
  test(`a lead's history holds its confirmation by a proof that ${name}`, async () => {
    const leads = await historyWith(postedAt)
    const [posted, ...others] = leads.get('post')!
    assert.deepEqual(others, [])
    assert.deepEqual([posted?.kind, posted?.later], ['posted', [['confirmed', 1_500]]])
    const [confirmed] = leads.get('proof')!
    assert.deepEqual([confirmed?.kind, confirmed?.later], ['confirmed', []], 'nothing came later')
  })
