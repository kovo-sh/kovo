/**
 * @kernel
 * recall-9a4ceff5a8: an owner's reread may serve the object without its own id, as a record or as a page or file. It
 * must still show what the owner wrote, twice and in one state: one read, or a changed one, may have used the object up.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { evaluateCompositeAuthzTerminal } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import {
  DELETE_REFUSED,
  deletion,
  exOf,
  json,
  NOTE,
  patched,
  terminalOf,
} from './helpers/composite-owner-planted.ts'
import type { Ex } from './helpers/composite-owner-planted.ts'

const { title, content } = NOTE
const text = (mediaType: string, body: string): Partial<Ex> => ({
  mediaType,
  responseHeaders: { 'content-type': mediaType },
  body,
})
const SHAPES: readonly (readonly [string, Partial<Ex>, Partial<Ex>])[] = [
  ['a bare record', json({ title, content }), json({ title, content: null })],
  ['a wrapped record', json({ data: { title, content } }), json({ data: { used: true } })],
  ['a page', text('text/html', `<h1>${title}</h1><p>${content}</p>`), text('text/html', '<h1/>')],
  ['a text file', text('text/plain', content), text('text/plain', `${content} (viewed)`)],
]
const read = (c: CorpusCase): string => terminalOf(evaluateCompositeAuthzTerminal, c)

for (const [name, served, changed] of SHAPES) {
  test(`@kernel TP twin: two alike owner reads of ${name} without its id qualify the DELETE`, () => {
    const c = deletion([served, served])
    assert.equal(read(c), 'qualified')
    assert.equal(replayCase(c).confirmed, true)
  })

  test(`@kernel ${name} under each denied control: read twice qualifies, read once refuses`, () => {
    const own = String(exOf(deletion([served]), 'hop2_prb').pathAndQuery)
    const sibling = `${own.slice(0, -1)}${own.endsWith('7') ? '3' : '7'}`
    const refusal = { status: 403, body: '{"error":"forbidden"}' }
    const anonymous = { persona: null, status: 401, body: '{"error":"unauthorized"}' }
    const controls: readonly (readonly [string, Partial<Ex>])[] = [
      ['sibling 403', { persona: 'user_b', pathAndQuery: sibling, ...refusal }],
      ['own 403', { persona: 'user_b', pathAndQuery: own, ...refusal }],
    ]
    const chainOf = (reads: readonly Partial<Ex>[], control: Partial<Ex>): CorpusCase => {
      const c = patched(deletion(reads), 'hop2_ctl', control)
      const personas = c.personas.map(p =>
        p.handle === 'user_b' ? { ...p, tenant: 'tenant_b', roleLabel: 'member (tenant_b)' } : p,
      )
      return { ...c, personas }
    }
    // FP-18: an anonymous refusal never speaks for the prober, across tenants either.
    const unproven = chainOf([served, served], { ...anonymous, pathAndQuery: own })
    assert.equal(read(unproven), 'not_claimed:owner_planted_missing_denied_control')
    assert.equal(replayCase(unproven).confirmed, false)
    for (const [label, control] of controls) {
      const twice = chainOf([served, served], control)
      assert.equal(read(twice), 'qualified', label)
      assert.equal(replayCase(twice).confirmed, true, label)
      for (const reads of [[served], [served, changed]]) {
        const c = chainOf(reads, control)
        assert.equal(read(c), DELETE_REFUSED, label)
        assert.equal(replayCase(c).confirmed, false, label)
      }
    }
  })

  test(`@kernel FP: ${name} read once, changed by the read or cut refuses`, () => {
    const cut = {
      ...served,
      responseHeaders: { ...served.responseHeaders, 'x-kovo-truncated': '1' },
    }
    const gone = { status: 410, body: '{"error":"gone"}' }
    for (const reads of [[served], [served, changed], [served, gone]]) {
      const c = deletion(reads)
      assert.equal(read(c), DELETE_REFUSED)
      assert.equal(replayCase(c).confirmed, false)
    }
    // The host's own cut mark leaves the whole chain unread, or that read: never a proof.
    assert.notEqual(read(deletion([cut, cut])), 'qualified')
    assert.equal(replayCase(deletion([cut, cut])).confirmed, false)
  })
}

test('@kernel FP: two alike answers that show nothing of the object are no reading of it', () => {
  for (const stub of [
    json({ items: [] }),
    json({ state: 'used' }),
    text('text/html', '<div id="app"></div>'),
    text('text/plain', 'This note is no longer available'),
  ]) {
    const c = deletion([stub, stub])
    assert.equal(read(c), DELETE_REFUSED)
    assert.equal(replayCase(c).confirmed, false)
  }
})

test('@kernel FP: a page still served after the DELETE is no removal', () => {
  const page = text('text/plain', content)
  const c = deletion([page, page])
  const still = { ...c.exchanges.find(e => e.id === 'hop2_rb_pre0')!, id: 'hop2_still' }
  const after = c.exchanges.flatMap(e => (e.id === 'hop2_prb' ? [e, still] : [e]))
  assert.equal(read({ ...c, exchanges: after }), DELETE_REFUSED)
  assert.equal(replayCase({ ...c, exchanges: after }).confirmed, false)
})
