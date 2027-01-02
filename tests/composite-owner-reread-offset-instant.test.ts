/**
 * @kernel
 * recall-bd3a8f4f65: an owner's rereads may carry a clock with its own offset, whose date is not the UTC date. Only a
 * clock that runs on is excused: a `used_at` that appears, or a counter, shows that reading used the note up.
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

/** The owner's two rereads before another tenant's member deletes the note. */
const reread = (was: object, now: object): CorpusCase => {
  const c = deletion([json({ ...NOTE, ...was }), json({ ...NOTE, ...now })])
  const personas = c.personas.map(p =>
    p.handle === 'user_b' ? { ...p, tenant: 'tenant_b', roleLabel: 'member (tenant_b)' } : p,
  )
  return { ...c, personas }
}
const read = (c: CorpusCase): string => terminalOf(evaluateCompositeAuthzTerminal, c)

test('@kernel TP twin: a clock that runs on qualifies in any zone, across midnight too', () => {
  for (const [was, now] of [
    ['2026-03-01T21:30:00-05:00', '2026-03-01T21:31:00-05:00'],
    ['2026-03-01T23:59:30-05:00', '2026-03-02T00:00:10-05:00'],
    ['2026-03-02T03:00:00+09:00', '2026-03-02T03:00:05+09:00'],
    ['2026-03-01T21:30:00.120-0500', '2026-03-01T21:30:00.480-0500'],
    ['2026-03-01T21:30:00Z', '2026-03-01T21:31:00Z'],
    // Local noon: the local date is the UTC date.
    ['2026-03-01T12:00:00-05:00', '2026-03-01T12:01:00-05:00'],
    ['2026-03-01T12:00:00+09:00', '2026-03-01T12:01:00+09:00'],
  ]) {
    const c = reread({ updated_at: was }, { updated_at: now })
    assert.equal(read(c), 'qualified', now)
    assert.equal(replayCase(c).confirmed, true, now)
  }
})

test('@kernel FP: a mark or a counter the read left behind refuses, beside an offset clock', () => {
  const [was, now] = ['2026-03-01T21:30:00-05:00', '2026-03-01T21:31:00-05:00']
  const rows: readonly (readonly [object, object])[] = [
    [{ used_at: null }, { used_at: now }],
    [{}, { used_at: now }],
    [
      { updated_at: was, seen_count: 1 },
      { updated_at: now, seen_count: 2 },
    ],
    // A lifetime cut short: the later clock is the earlier instant, though its text sorts after.
    [{ expires_at: '2026-03-01T21:30:00-05:00' }, { expires_at: '2026-03-01T22:00:00+01:00' }],
    [{ checked_at: '2026-02-30T21:30:00-05:00' }, { checked_at: '2026-02-30T21:31:00-05:00' }],
    [{ expires_at: '2026-03-01 (2 left)' }, { expires_at: '2026-03-02 (1 left)' }],
  ]
  for (const [a, b] of rows) {
    const c = reread(a, b)
    assert.equal(read(c), DELETE_REFUSED, JSON.stringify(b))
    assert.equal(replayCase(c).confirmed, false, JSON.stringify(b))
  }
})
