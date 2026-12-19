// @kernel @fixes QA-A1A78DA5D-HOST-SPAN-ORDER-RETIRE
/**
 * QA a1a78da5d n5 + n6: kernel completion-order straddles. Completion `seq` plus one point clock stamp orders `a` before
 * `b` even when `b` was sent while `a` was still in flight (`a.sent < b.sent < a.done < b.done`). Host order is host-span
 * causal order (`host-order.ts`): `a.done < b.sent`, fail closed on an overlapping, touching, malformed or one-sided span.
 *  - n5 `isPreCreationNonexistenceControl` (family-4) over `hostBefore` (family-3): a 404 control sent while the creation
 *    was still in flight is a pre-creation nonexistence control, never a post-creation clean denial.
 *  - n6 `hasFreshReadbackDelta` (composite-terminal-2): a readback sent while the mutation was in flight is never a fresh
 *    post-mutation readback.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { hostBefore, type GuardChronoEntry } from '../src/server/kernel/oracles/family-3.ts'
import { isPreCreationNonexistenceControl } from '../src/server/kernel/oracles/family-4.ts'
import {
  hasFreshReadbackDelta,
  transcriptHostAfter,
} from '../src/server/kernel/receipts/composite-terminal-2.ts'
import type { Entry } from '../src/server/kernel/receipts/composite-terminal-1.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const NOTE = 'n_7Kq2'
type Span = readonly [number, number] | 'none' | 'sent_only'

function entry(
  id: string,
  seq: number,
  span: Span,
  step: { arm: string; method: string; path: string; status: number; json?: unknown },
): GuardChronoEntry & Entry {
  const clock =
    span === 'none'
      ? {}
      : span === 'sent_only'
        ? { startedAt: 25 }
        : { startedAt: span[0], endedAt: span[1] }
  const startedAt = span === 'none' ? 10 * seq : span === 'sent_only' ? 25 : span[0]
  return {
    exchangeId: id,
    seq,
    timestampMs: startedAt,
    origin: ORIGIN,
    cleanSession: true,
    ...clock,
    step: {
      arm: step.arm,
      method: step.method,
      route: step.path,
      pathAndQuery: step.path,
      status: step.status,
      actor: { handle: 'member_a', role: 'member', tenant: 'org_a' },
      ...(step.json === undefined ? {} : { json: step.json, body: JSON.stringify(step.json) }),
    },
  } as unknown as GuardChronoEntry & Entry
}

const create = (span: Span) =>
  entry('ex-create', 1, span, {
    arm: 'probe',
    method: 'POST',
    path: '/api/notes',
    status: 201,
    json: { id: NOTE, title: 'canary' },
  })
const control404 = (span: Span) =>
  entry('ex-ctrl', 2, span, {
    arm: 'control',
    method: 'GET',
    path: `/api/notes/${NOTE}`,
    status: 404,
  })

describe('QA a1a78da5d n5: family-3 hostBefore is host-span causal order', () => {
  test('a straddle (b sent while a in flight, completion order a < b) never orders', () => {
    const a = create([10, 30]),
      b = control404([20, 40])
    assert.equal(hostBefore([a, b])(a, b), false)
    assert.equal(hostBefore([a, b])(b, a), false)
  })
  test('a touching span (a.done === b.sent) and a one-sided span fail closed', () => {
    const a = create([10, 30])
    assert.equal(hostBefore([a, control404([30, 40])])(a, control404([30, 40])), false)
    const half = control404('sent_only')
    assert.equal(hostBefore([a, half])(a, half), false)
    const untimed = control404('none')
    assert.equal(hostBefore([a, untimed])(a, untimed), false)
  })
  test('clean twin: disjoint spans and a wholly untimed sequenced pair still order', () => {
    const a = create([10, 30]),
      b = control404([31, 40])
    assert.equal(hostBefore([a, b])(a, b), true)
    assert.equal(hostBefore([a, b])(b, a), false)
    const ua = create('none'),
      ub = control404('none')
    assert.equal(hostBefore([ua, ub])(ua, ub), true)
  })
})

describe('QA a1a78da5d n5: isPreCreationNonexistenceControl never credits a straddling 404', () => {
  test('a 404 control sent while the creation was in flight is pre-creation nonexistence', () => {
    const ctrl = control404([20, 40])
    assert.equal(isPreCreationNonexistenceControl(ctrl, NOTE, [create([10, 30]), ctrl]), true)
  })
  test('a creation span against an unstamped control fails closed (pre-creation)', () => {
    const ctrl = control404('sent_only')
    assert.equal(isPreCreationNonexistenceControl(ctrl, NOTE, [create([10, 30]), ctrl]), true)
  })
  test('clean twin: a 404 control sent after the creation completed is a post-creation denial', () => {
    const ctrl = control404([31, 40])
    assert.equal(isPreCreationNonexistenceControl(ctrl, NOTE, [create([10, 30]), ctrl]), false)
  })
})

describe('QA a1a78da5d n6: hasFreshReadbackDelta requires the readback sent after the mutation completed', () => {
  const mutation = (span: Span) =>
    entry('ex-mut', 1, span, {
      arm: 'probe',
      method: 'PATCH',
      path: `/api/notes/${NOTE}`,
      status: 200,
      json: { id: NOTE, title: 'canary-2' },
    })
  const readback = (span: Span) =>
    entry('ex-rb', 2, span, {
      arm: 'probe',
      method: 'GET',
      path: `/api/notes/${NOTE}`,
      status: 200,
      json: { id: NOTE, title: 'canary-2' },
    })
  const fresh = (m: Entry, rb: Entry): boolean => {
    const entriesById = new Map<string, Entry>([
      [m.exchangeId, m],
      [rb.exchangeId, rb],
    ])
    return hasFreshReadbackDelta(rb, m, {
      entriesById,
      hasEntryBody: () => true,
      isStubEntry: () => false,
      after: transcriptHostAfter(entriesById.values()),
    })
  }
  test('a readback sent while the mutation was in flight is never fresh', () => {
    assert.equal(fresh(mutation([10, 30]), readback([20, 40])), false)
  })
  test('a touching or one-sided readback span fails closed', () => {
    assert.equal(fresh(mutation([10, 30]), readback([30, 40])), false)
    assert.equal(fresh(mutation([10, 30]), readback('sent_only')), false)
    assert.equal(fresh(mutation([10, 30]), readback('none')), false)
  })
  test('clean twin: a readback sent after the mutation completed is fresh', () => {
    assert.equal(fresh(mutation([10, 30]), readback([31, 40])), true)
    assert.equal(fresh(mutation('none'), readback('none')), true)
  })
})
