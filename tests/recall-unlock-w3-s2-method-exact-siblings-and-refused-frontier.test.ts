/**
 * RECALL-UNLOCK W3-2 (Rung 1, hermetic, `$0`, < 5s):
 *
 *   (b) a `shared_recon_destructive_refused` refusal on `DELETE /api/items/{id}` is one open refused write (the Root's
 *       `refused_writes`, deduplicated) until an isolated prove round's host-sent hop is a `DELETE` on that shape;
 *       a `GET` on the shape or a `DELETE` on another shape never retires it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { ProofScriptTimelineExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  recordSharedReconRefusal,
  SeamBrokerRefusal,
} from '../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  RefusedWriteFrontier,
  refusedWriteLeadSink,
} from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const FORKABLE = { kind: 'fork_available' } as const

const hop = (method: string, wireRoute: string | null): ProofScriptTimelineExchange => ({
  exchangeId: `x-${method}-${wireRoute}`,
  persona: 'alice',
  method,
  path: wireRoute ?? '/api/items/h',
  wireRoute,
  status: 204,
})

describe('(b) refused writes stay open', () => {
  test('a refused DELETE stays open until an isolated round sends it', () => {
    const board = new SwarmBoard()
    const frontier = new RefusedWriteFrontier()
    const counters: string[] = []
    const caller = {
      kind: 'swarm_worker',
      workerId: 'w2',
      signal: new AbortController().signal,
      sessionEnd: new AbortController().signal,
      refusedWrites: refusedWriteLeadSink(board, frontier, 'w2', n => void counters.push(n)),
    } as const
    const refusal = new SeamBrokerRefusal(
      'BROKER_DENIED',
      'http://127.0.0.1:4013',
      'shared_recon_destructive_refused',
    )
    recordSharedReconRefusal(refusal, caller, 'DELETE', '/api/items/7', FORKABLE)
    recordSharedReconRefusal(refusal, caller, 'DELETE', '/api/items/8', FORKABLE)
    const open = () => frontier.rows()
    assert.deepEqual(open(), [
      {
        method: 'DELETE',
        pathTemplate: '/api/items/{id}',
        refusal: { kind: 'shared_recon_destructive' },
      },
    ])
    frontier.settleProveHops([
      hop('GET', '/api/items/:id'),
      hop('DELETE', '/api/other/:id'),
      hop('DELETE', null),
    ])
    assert.equal(open().length, 1, 'a GET, another shape or an unaligned hop never retires it')
    frontier.settleProveHops([hop('DELETE', '/api/items/:id')])
    assert.deepEqual(open(), [])
    recordSharedReconRefusal(refusal, caller, 'DELETE', '/api/items/9', FORKABLE)
    assert.deepEqual(open(), [], 'an op an isolated round already sent is never reopened')
  })
})
