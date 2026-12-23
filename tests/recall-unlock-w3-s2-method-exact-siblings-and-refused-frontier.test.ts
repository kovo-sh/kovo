/**
 * RECALL-UNLOCK W3-2 (Rung 1, hermetic, `$0`, < 5s):
 *
 *   (a) spec-less `observed_read_only_id_routes` are method-exact: a refused `PATCH /api/items/:id` (`403`) never
 *       silences the unsent `DELETE` on the same id shape; an update + delete sent, or a proved write, retire it;
 *   (b) a `shared_recon_destructive_refused` refusal on `DELETE /api/items/{id}` is a Tier-0 `refused_write` row in the
 *       Root's `tier0Open` (deduplicated) until an isolated prove round's host-sent hop is a `DELETE` on that shape;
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
import {
  UNTRACKED_COVERAGE_FACTS,
  withRefusedWriteFrontier,
} from '../src/server/engine/coding-swarm/root-coverage-frontier.ts'
import { observedReadOnlyIdRoutesOf } from '../src/server/engine/coding-swarm/route-write-siblings.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const FORKABLE = { kind: 'fork_available' } as const

const entry = (method: string, pathTemplate: string, status: number) => ({
  method,
  pathTemplate,
  sightings: new Map([[`alice ${status}`, { status }]]),
})

describe('(a) method-exact observed read-only id routes', () => {
  test('GET 200 + PATCH 403 keeps the unsent DELETE visible', () => {
    const gaps = observedReadOnlyIdRoutesOf(
      [entry('GET', '/api/items/:id', 200), entry('PATCH', '/api/items/:id', 403)],
      [],
    )
    assert.deepEqual(gaps, [{ kind: 'observed_read_only_id_route', op: 'GET /api/items/:id' }])
  })

  test('an update and a delete both sent retire the shape', () => {
    const routes = [
      entry('GET', '/api/items/:id', 200),
      entry('PUT', '/api/items/:id', 400),
      entry('DELETE', '/api/items/:id', 403),
    ]
    assert.deepEqual(observedReadOnlyIdRoutesOf(routes, []), [])
  })

  test('a proved write on the shape retires it; a DELETE alone does not', () => {
    const get = entry('GET', '/api/items/:id', 200)
    assert.deepEqual(observedReadOnlyIdRoutesOf([get], ['DELETE /api/items/:id']), [])
    assert.equal(
      observedReadOnlyIdRoutesOf([get, entry('DELETE', '/api/items/:id', 204)], []).length,
      1,
    )
  })
})

const hop = (method: string, wireRoute: string | null): ProofScriptTimelineExchange => ({
  exchangeId: `x-${method}-${wireRoute}`,
  persona: 'alice',
  method,
  path: wireRoute ?? '/api/items/h',
  wireRoute,
  status: 204,
})

describe('(b) refused writes are Tier-0 open obligations', () => {
  test('a refused DELETE stays in tier0Open until an isolated round sends it', () => {
    const board = new SwarmBoard(() => assert.fail('no truncation expected'))
    const frontier = new RefusedWriteFrontier()
    const counters: string[] = []
    const caller = {
      kind: 'swarm_worker',
      workerId: 'w2',
      signal: new AbortController().signal,
      lane: { kind: 'shared_fallback', reason: 'no_tenant_pair' },
      refusedWrites: refusedWriteLeadSink(board, frontier, 'w2', n => void counters.push(n)),
    } as const
    const refusal = new SeamBrokerRefusal(
      'BROKER_DENIED',
      'http://127.0.0.1:4013',
      'shared_recon_destructive_refused',
    )
    recordSharedReconRefusal(refusal, caller, 'DELETE', '/api/items/7', FORKABLE)
    recordSharedReconRefusal(refusal, caller, 'DELETE', '/api/items/8', FORKABLE)
    const facts = withRefusedWriteFrontier(UNTRACKED_COVERAGE_FACTS, frontier)
    const open = () => facts.openFrontier().tier0Open
    assert.equal(open().length, 1)
    assert.deepEqual(
      { ...open()[0]! },
      {
        key: 'refused_write:DELETE /api/items/{id}',
        parentKey: null,
        method: 'DELETE',
        pathTemplate: '/api/items/{id}',
        oracleFamily: 'refused_write',
        handlerRef: null,
        attempts: 0,
        outcome: 'open',
      },
    )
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
    assert.equal(facts.unprobedSinkLeadCount(), 0)
  })
})
