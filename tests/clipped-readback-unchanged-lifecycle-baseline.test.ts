// @kernel @fixes recall-7f37c2f7ba
/**
 * A clipped readback whose lifecycle state past the JSON walk ceiling is the one its pre-probe baseline already held, at
 * the same path of the same records, says nothing about the probe. Every other state past the ceiling stays unread.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { intermediateLifecycleState } from '../src/server/kernel/oracles/family-2.ts'
import { KERNEL_JSON_WALK_MAX_NODES } from '../src/server/kernel/support/bounded-json-walk.ts'
import { isUnverifiedTargetProbeStub } from '../src/server/proof-receipt.ts'

type Json = Record<string, unknown>
const LONG = Array.from({ length: KERNEL_JSON_WALK_MAX_NODES + 1 }, () => 'k')
const ROUTE = '/api/v1/workspace/settings/publish'
const target = { origin: 'http://127.0.0.1:4410', method: 'POST', pathAndQuery: ROUTE }
const entry = (id: string, seq: number, arm: string, method: string, body: string) => {
  let json: unknown
  try {
    json = JSON.parse(body)
  } catch {
    json = undefined
  }
  return {
    ...{ exchangeId: id, seq, origin: target.origin, timestampMs: 1000 * seq },
    step: {
      ...{ id, arm, method, route: ROUTE, pathAndQuery: ROUTE, status: 200, json, body },
      ...{ requestHeaders: {}, responseHeaders: { 'content-type': 'application/json' } },
      actor: { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer' },
    },
  }
}
/** The readback adds a leaf ahead of the ceiling: the round has a real delta, so only the lifecycle reading decides. */
const page = (tail: Json, added: Json = {}): string =>
  JSON.stringify({ tenantId: 'org_b', name: 'Q roadmap', ...added, ids: LONG, ...tail })
const ADDED = { headline: 'Kestrel-5512' }
/** Whether the probe is still an unverified stub after a readback of `after`, against the raw baseline body `before`. */
const stubRaw = (before: string | null, after: string): boolean =>
  isUnverifiedTargetProbeStub(
    { vulnClass: 'cross_tenant_write', target } as never,
    [
      ...(before === null ? [] : [entry('pre', 1, 'control', 'GET', before)]),
      entry('prb', 2, 'probe', 'POST', JSON.stringify({ ok: true })),
      entry('rb', 3, 'control', 'GET', after),
    ] as never,
  )
const stub = (before: Json | null, after: Json): boolean =>
  stubRaw(before && page(before), page(after, ADDED))
const read = (before: unknown, after: unknown): string | null =>
  intermediateLifecycleState(after, 200, new Map(), before).state

const UNCHANGED: [string, Json][] = [
  ['pending', { sync: { status: 'pending' } }],
  ['idle', { sync: { status: 'idle' } }],
  ['numeric state', { sync: { status: 3 } }],
  ['pending flag', { review: { requiresApproval: true } }],
  ['record with its own id', { approvals: [{ id: 'a1', status: 'pending' }] }],
  ['nested records', { teams: [{ id: 't1', jobs: [{ _id: 'j1', state: 'queued' }] }] }],
  ['id-less element, wholly unchanged', { jobs: [{ kind: 'sync', status: 'pending' }] }],
]

test('TP: a state past the ceiling that the baseline already held at the same path clears the stub', () => {
  for (const [name, tail] of UNCHANGED) {
    assert.equal(stub(tail, tail), false, name)
    assert.equal(stub({ ...tail, title: 'old' }, { ...tail, title: 'new' }), false, `${name}, edit`)
  }
  const withTitle = (title: string): Json => ({
    approvals: [{ id: 'a1', title, status: 'pending' }],
  })
  assert.equal(stub(withTitle('old'), withTitle('new')), false, 'same record, other field changed')
})

test('FP: the same state with no baseline cited stays a stub', () => {
  for (const [name, tail] of UNCHANGED) {
    assert.equal(stub(null, tail), true, name)
    assert.equal(read(undefined, { ids: LONG, ...tail }), 'unread', name)
  }
})

const CHANGED: [string, Json, Json][] = [
  ['idle -> pending', { sync: { status: 'idle' } }, { sync: { status: 'pending' } }],
  ['idle -> on_hold', { sync: { status: 'idle' } }, { sync: { status: 'on_hold' } }],
  ['type changed', { sync: { status: '3' } }, { sync: { status: 3 } }],
  ['absent -> pending', { sync: {} }, { sync: { status: 'pending' } }],
  [
    'shifted to a sibling path',
    { sync: { status: 'pending' }, transfer: { status: 'idle' } },
    { sync: { status: 'idle' }, transfer: { status: 'pending' } },
  ],
  [
    'ring-buffer eviction',
    { approvals: [{ id: 'a1', status: 'pending' }] },
    { approvals: [{ id: 'a2', status: 'pending' }] },
  ],
  [
    'prepend',
    { approvals: [{ id: 'a1', status: 'pending' }] },
    {
      approvals: [
        { id: 'a2', status: 'pending' },
        { id: 'a1', status: 'pending' },
      ],
    },
  ],
  [
    'append',
    { approvals: [{ id: 'a1', status: 'pending' }] },
    {
      approvals: [
        { id: 'a1', status: 'pending' },
        { id: 'a2', status: 'pending' },
      ],
    },
  ],
  [
    'id-less element changed',
    { approvals: [{ title: 'first', status: 'pending' }] },
    { approvals: [{ title: 'second', status: 'pending' }] },
  ],
  [
    'id-less element changed below the state holder',
    { approvals: [{ request: { status: 'pending' }, by: { name: 'x' } }] },
    { approvals: [{ request: { status: 'pending' }, by: { name: 'y' } }] },
  ],
  [
    'a scope id is not the element id',
    { approvals: [{ tenantId: 'org_b', title: 'first', status: 'pending' }] },
    { approvals: [{ tenantId: 'org_b', title: 'second', status: 'pending' }] },
  ],
  [
    'a reference is not the element id',
    { lines: [{ itemId: 'i1', title: 'first', status: 'pending' }] },
    { lines: [{ itemId: 'i1', title: 'second', status: 'pending' }] },
  ],
  [
    'id-less holder changed under any name',
    { current: { number: 'A-1', status: 'pending' } },
    { current: { number: 'A-2', status: 'pending' } },
  ],
  [
    'id-less page holds the state itself and changed',
    { title: 'first', status: 'pending' },
    { title: 'second', status: 'pending' },
  ],
  [
    'renamed record around an unchanged holder',
    { current: { guid: 'c1', approval: { status: 'pending' } } },
    { current: { guid: 'c2', approval: { status: 'pending' } } },
  ],
  [
    'a null id is no id',
    { approvals: [{ id: null, title: 'first', status: 'pending' }] },
    { approvals: [{ id: null, title: 'second', status: 'pending' }] },
  ],
  [
    'enclosing record changed',
    { current: { id: 'c1', approval: { status: 'pending' } } },
    { current: { id: 'c2', approval: { status: 'pending' } } },
  ],
  ...['approvalId', 'approvalID', 'approval_id', 'Uuid', 'ref', 'guid', 'slug', '_id'].map(
    (k): [string, Json, Json] => [
      `enclosing record changed by ${k}`,
      { current: { [k]: 'c1', status: 'pending' } },
      { current: { [k]: 'c2', status: 'pending' } },
    ],
  ),
  [
    'enclosing record id appeared',
    { current: { status: 'pending' } },
    { current: { id: 'c2', status: 'pending' } },
  ],
  ['array -> object', { jobs: [{ status: 'pending' }] }, { jobs: { 0: { status: 'pending' } } }],
  ['object at a state key', { status: { a: 'pending' } }, { status: { a: 'pending' } }],
  ['array at a state key', { status: ['pending'] }, { status: ['pending'] }],
  ['object at a flag key', { requiresApproval: { by: 'x' } }, { requiresApproval: { by: 'x' } }],
]

test('control: the same readback with no lifecycle member at all is no stub', () => {
  assert.equal(stub({ sync: {} }, { sync: {} }), false)
  assert.equal(stub(null, { sync: {} }), false)
})

test('FP: a state the baseline does not hold for the same record at the same path stays a stub', () => {
  for (const [name, before, after] of CHANGED) {
    assert.equal(stub(before, after), true, name)
    assert.equal(read({ ids: LONG, ...before }, { ids: LONG, ...after }), 'unread', name)
  }
})

test('FP: an unread baseline never clears the state', () => {
  const tail = { sync: { status: 'pending' } }
  const before = page(tail),
    after = page(tail, ADDED)
  assert.equal(stubRaw(before, after), false)
  assert.equal(stubRaw(before.slice(0, -1), after), true, 'cut body')
  assert.equal(stubRaw(`${before.slice(0, -1)},"name":"Q roadmap"}`, after), true, 'repeated key')
})

test('nesting past the depth bound and a cycle are unread, never an overflow', () => {
  const nest = (): unknown => {
    let deep: unknown = { note: 'k' }
    for (let i = 0; i < 100_000; i += 1) deep = { child: deep }
    return deep
  }
  assert.equal(read(nest(), nest()), 'unread')
  assert.equal(read({ ids: LONG, jobs: [nest()] }, { ids: LONG, jobs: [nest()] }), 'unread')
  const cycle: Json = { ids: LONG }
  cycle.self = cycle
  assert.equal(read(cycle, cycle), 'unread')
})

test('a clipped create answer has no baseline: its pinned rounds still reject', () => {
  const corpus: CorpusCase[] = loadCorpus(resolve(import.meta.dirname, '..'))
  const pins = corpus.filter(c => /^r305-clipped-(?:pending-create|unlisted-state)-/.test(c.id))
  assert.equal(pins.length, 2)
  for (const c of pins) assert.equal(replayCase(c).confirmed, false, c.id)
})
