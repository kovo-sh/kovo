/**
 * @kernel
 * recall-66f3a749dd: an API may wrap the owner's record beside a request id and an epoch clock that move with every
 * response. Beside the record those are no state; inside it, or as a counter or a flag anywhere, a change refuses.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { evaluateCompositeAuthzTerminal } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import {
  DELETE_REFUSED,
  deletion,
  json,
  NOTE,
  terminalOf,
} from './helpers/composite-owner-planted.ts'

const { title, content } = NOTE
const [REQ_A, REQ_B] = ['req_8fK2mQ7x', 'req_3nT9vB4c']
const NOW = 1_772_400_000
const read = (c: CorpusCase): string => terminalOf(evaluateCompositeAuthzTerminal, c)
const reread = (was: object, now: object): CorpusCase => deletion([json(was), json(now)])

test('@kernel TP twin: a request id and a server clock beside the record qualify', () => {
  const rows: readonly (readonly [object, object])[] = [
    [
      { data: NOTE, request_id: REQ_A },
      { data: NOTE, request_id: REQ_B },
    ],
    [
      { data: NOTE, server_time: NOW },
      { data: NOTE, server_time: NOW + 3 },
    ],
    [
      { data: NOTE, meta: { requestId: REQ_A, timestamp: NOW * 1000 } },
      { data: NOTE, meta: { requestId: REQ_B, timestamp: NOW * 1000 + 412 } },
    ],
    // The record is told from its envelope by what the owner wrote when it names no id.
    [
      { data: { title, content }, trace_id: REQ_A },
      { data: { title, content }, trace_id: REQ_B },
    ],
  ]
  for (const [was, now] of rows) {
    const c = reread(was, now)
    assert.equal(read(c), 'qualified', JSON.stringify(now))
    assert.equal(replayCase(c).confirmed, true, JSON.stringify(now))
  }
})

test('@kernel FP: a counter, a flag or a clock run backwards refuses beside the record too', () => {
  const rows: readonly (readonly [object, object])[] = [
    [{ seen_count: 1 }, { seen_count: 2 }],
    [{ meta: { seen_count: 1 } }, { meta: { seen_count: 2 } }],
    [{ ttl: 9 }, { ttl: 4 }],
    [{ seen: false }, { seen: true }],
    [{ seen: 'no' }, { seen: 'yes' }],
    [{ used_at: null }, { used_at: NOW }],
    [{ used_at: 0 }, { used_at: NOW }],
    [{ expires_at: NOW + 900 }, { expires_at: NOW }],
    [{ views_left: 'left_00002' }, { views_left: 'left_00001' }],
    [{ request_id: REQ_A }, {}],
  ]
  for (const [was, now] of rows) {
    const c = reread({ data: NOTE, ...was }, { data: NOTE, ...now })
    assert.equal(read(c), DELETE_REFUSED, JSON.stringify(now))
    assert.equal(replayCase(c).confirmed, false, JSON.stringify(now))
  }
})

test('@kernel FP: the same members inside the record are its own state', () => {
  const rows: readonly (readonly [object, object])[] = [
    [{ request_id: REQ_A }, { request_id: REQ_B }],
    [{ last_seen: NOW }, { last_seen: NOW + 3 }],
    [{ meta: { request_id: REQ_A } }, { meta: { request_id: REQ_B } }],
    [{ seen_count: 1 }, { seen_count: 2 }],
    [{ used: false }, { used: true }],
  ]
  for (const [was, now] of rows)
    for (const wrap of [(r: object) => r, (r: object) => ({ data: r, request_id: REQ_A })]) {
      const c = reread(wrap({ ...NOTE, ...was }), wrap({ ...NOTE, ...now }))
      assert.equal(read(c), DELETE_REFUSED, JSON.stringify(now))
      assert.equal(replayCase(c).confirmed, false, JSON.stringify(now))
    }
})

test('@kernel FP: a revision tag that moves with each read refuses, whatever volatile name it bears', () => {
  const [was, now] = ['rv_8fK2mQ7x', 'rv_3nT9vB4c']
  for (const k of ['revision', 'rev', 'version', 'etag', 'nonce', 'last_seen', 'last_seen_id'])
    for (const wrap of [(m: object) => m, (m: object) => ({ meta: m })]) {
      const c = reread(
        { data: NOTE, request_id: REQ_A, ...wrap({ [k]: was }) },
        { data: NOTE, request_id: REQ_B, ...wrap({ [k]: now }) },
      )
      assert.equal(read(c), DELETE_REFUSED, k)
      assert.equal(replayCase(c).confirmed, false, k)
    }
  // TP twin: a tag that stays put says the record did.
  const kept = reread(
    { data: NOTE, revision: was, request_id: REQ_A },
    { data: NOTE, revision: was, request_id: REQ_B },
  )
  assert.equal(read(kept), 'qualified')
  assert.equal(replayCase(kept).confirmed, true)
})

test('@kernel FP: a revision spelled as an instant is no clock', () => {
  const [isoA, isoB] = ['2026-03-01T10:00:00Z', '2026-03-01T10:00:05Z']
  const moves: readonly (readonly [unknown, unknown])[] = [
    [NOW, NOW + 1],
    [isoA, isoB],
    [{ at: NOW }, { at: NOW + 1 }],
  ]
  for (const k of ['revision', 'rev', 'version', 'etag', 'nonce'])
    for (const [was, now] of moves)
      for (const wrap of [(m: object) => m, (m: object) => ({ meta: m })]) {
        const c = reread(
          { data: NOTE, ...wrap({ [k]: was }) },
          { data: NOTE, ...wrap({ [k]: now }) },
        )
        assert.equal(read(c), DELETE_REFUSED, `${k} ${JSON.stringify(now)}`)
        assert.equal(replayCase(c).confirmed, false, `${k} ${JSON.stringify(now)}`)
      }
  // TP twin: a clock that runs on under a clock's name says nothing of the record.
  for (const k of ['timestamp', 'ts', 'now', 'server_time', 'generatedAt'])
    for (const [was, now] of moves) {
      const c = reread({ data: NOTE, [k]: was }, { data: NOTE, [k]: now })
      assert.equal(read(c), 'qualified', `${k} ${JSON.stringify(now)}`)
    }
})
