/**
 * BH70 (kernel lane): a same-route pre-terminal baseline delta alone never binds a post-mutation readback to the
 * terminal: an unrelated or ancestor route's delta (a nonce-bearing page, a self-profile an upstream hop changed, a
 * service index) never lifts the stub / own-tenant gates; reads of the terminal's object bind through object binding.
 * Outside cross-tenant classes an aggregate quantity read (every changed leaf numeric, the economic balance witness its
 * own oracle verifies) still binds.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { selectVerifiedPostMutationReadback } from '../src/server/kernel/invariants/state-witness.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const entry = (
  exchangeId: string,
  timestampMs: number,
  pathAndQuery: string,
  body: string,
  s: Partial<HydratableEntry['step']> = {},
): HydratableEntry => ({
  exchangeId,
  timestampMs,
  origin: 'http://app.test',
  step: {
    arm: 'control',
    status: 200,
    method: 'GET',
    pathAndQuery,
    body,
    requestHeaders: {},
    actor: { handle: 'mallory', role: 'member', tenant: 'org_a' },
    ...s,
  },
})
const term = entry('term', 100, '/api/v1/orgs/org_b/projects/prj_58213', '{"ok":true}', {
  arm: 'probe',
  method: 'PATCH',
})
const select = (pre: HydratableEntry, rb: HydratableEntry, cross: boolean, t = term) =>
  selectVerifiedPostMutationReadback(
    [rb.exchangeId],
    t,
    new Map([t, pre, rb].map(e => [e.exchangeId, e] as const)),
    cross,
    () => false,
    () => true,
    () => false,
  ).postMutRb?.exchangeId ?? null
const pair = (path: string, before: string, after: string): [HydratableEntry, HydratableEntry] => [
  entry('pre', 50, path, before),
  entry('rb', 200, path, after, { evidenceRole: 'post_chain_readback' }),
]

test('@kernel BH70 a nonce-bearing page delta is no witness that the terminal object changed', () => {
  const html = (n: string) =>
    `<html><body><form><input name="csrf" value="${n}"></form></body></html>`
  for (const cross of [true, false])
    assert.equal(select(...pair('/dashboard', html('n0a81'), html('n9f27')), cross), null)
})

test('@kernel BH70 a self-profile delta an upstream hop caused never binds a cross-tenant terminal', () => {
  assert.equal(select(...pair('/api/profile', '{"plan":"free"}', '{"plan":"pro"}'), true), null)
  assert.equal(select(...pair('/api/profile', '{"plan":"free"}', '{"plan":"pro"}'), false), null)
  assert.equal(select(...pair('/api/profile', '{"seats":1}', '{"seats":2}'), true), null)
})

test('@kernel BH70 an ancestor route delta (index, scope collection) never binds the terminal', () => {
  for (const path of ['/api', '/api/v1', '/api/v1/orgs/org_b/projects'])
    for (const cross of [true, false])
      assert.equal(select(...pair(path, '{"msg":"a"}', '{"msg":"b"}'), cross), null, path)
})

test('@kernel BH70 clean twins: a terminal-object read and an aggregate balance delta still bind', () => {
  const obj = '/api/v1/orgs/org_b/projects/prj_58213'
  assert.equal(
    select(...pair(obj, '{"id":"prj_58213","v":"a"}', '{"id":"prj_58213","v":"b"}'), true),
    'rb',
  )
  const bal = (n: number) => `{"tenant":"org_a","balanceCents":${n}}`
  // H3-B: the balance binds only as a number the terminal addressed (here its ack returned it); a no-op ack never does.
  const xfer = (ack: string) =>
    entry('term', 100, '/v1/transfers', ack, { arm: 'probe', method: 'POST' })
  const ok = xfer('{"ok":true,"balanceCents":1500}')
  assert.equal(select(...pair('/v1/balance', bal(1000), bal(1500)), false, ok), 'rb')
  assert.equal(
    select(...pair('/v1/balance', bal(1000), bal(1500)), false, xfer('{"ok":true}')),
    null,
  )
})
