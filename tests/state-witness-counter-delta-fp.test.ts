/**
 * H3-B (R3-05 kernel lane): a numeric-only aggregate readback delta binds a non-cross-tenant terminal only when every
 * moved number is one the terminal addressed on the wire (its request wrote the key, or its response returned the
 * readback's value under it) and no two aligned pre-terminal baselines already disagree on it. A self-incrementing
 * counter on a profile read never witnesses a 2xx no-op terminal.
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
    actor: { handle: 'mallory', role: 'member', tenant: 'org_a' },
    ...s,
  },
})
const terminal = (path: string, requestJson: string, body = '{"ok":true}') =>
  entry('term', 100, path, body, { arm: 'probe', method: 'POST', requestJson })
const select = (term: HydratableEntry, ...reads: HydratableEntry[]) =>
  selectVerifiedPostMutationReadback(
    ['rb'],
    term,
    new Map([term, ...reads].map(e => [e.exchangeId, e] as const)),
    false,
    () => false,
    () => true,
    () => false,
  ).postMutRb?.exchangeId ?? null
const profile = (n: number) => `{"name":"a","view_count":${n}}`
const read = (id: string, ts: number, path: string, body: string) =>
  entry(id, ts, path, body, id === 'rb' ? { evidenceRole: 'post_chain_readback' } : {})

test('@kernel H3-B a counter that moved past a 2xx no-op terminal never binds the readback', () => {
  const noop = terminal('/api/preferences', '{"theme":"dark"}')
  assert.equal(
    select(
      noop,
      read('pre', 50, '/api/profile', profile(2)),
      read('rb', 200, '/api/profile', profile(3)),
    ),
    null,
  )
  // The ack echoing the pre-terminal counter value is no witness of the moved number either.
  const echo = terminal('/api/preferences', '{"theme":"dark"}', profile(2))
  assert.equal(
    select(
      echo,
      read('pre', 50, '/api/profile', profile(2)),
      read('rb', 200, '/api/profile', profile(3)),
    ),
    null,
  )
})

test('@kernel H3-B a counter two pre-terminal baselines already disagree on never binds', () => {
  const credit = terminal('/api/credits', '{"view_count":1}')
  assert.equal(
    select(
      credit,
      read('pre1', 40, '/api/profile', profile(1)),
      read('pre2', 60, '/api/profile', profile(2)),
      read('rb', 200, '/api/profile', profile(3)),
    ),
    null,
  )
})

test('@kernel H3-B clean twins: a terminal that writes or returns the quantity still binds', () => {
  const bal = (n: number) => `{"tenant":"org_a","balanceCents":${n}}`
  const pre = read('pre', 50, '/v1/balance', bal(1000)),
    rb = read('rb', 200, '/v1/balance', bal(1500))
  assert.equal(select(terminal('/v1/topups', '{"balanceCents":500}'), pre, rb), 'rb')
  assert.equal(
    select(
      terminal('/v1/transfers', '{"to":"acct_9"}', '{"ok":true,"balanceCents":1500}'),
      pre,
      rb,
    ),
    'rb',
  )
  // Two stable baselines on the written key still bind.
  assert.equal(
    select(
      terminal('/v1/topups', '{"balanceCents":500}'),
      pre,
      read('pre2', 60, '/v1/balance', bal(1000)),
      rb,
    ),
    'rb',
  )
})

test('@kernel H3-B a moved number binds through its own record only when the terminal named that record', () => {
  const wallet = (a: number, b: number) =>
    `{"accounts":[{"id":"acc_1","balance":${a}},{"id":"acc_2","balance":${b}}]}`
  const pre = read('pre', 50, '/v1/wallet', wallet(100, 0)),
    rb = read('rb', 200, '/v1/wallet', wallet(0, 100))
  const xfer = (from: string, to: string, note = '') =>
    terminal('/v1/transfers', `{"fromAccount":"${from}","toAccount":"${to}","memo":"${note}"}`)
  assert.equal(select(xfer('acc_1', 'acc_2'), pre, rb), 'rb')
  // A transfer naming only one moved record (or other records) never owns the other moved number.
  assert.equal(select(xfer('acc_1', 'acc_9'), pre, rb), null)
  assert.equal(select(xfer('acc_7', 'acc_9'), pre, rb), null)
})

test('@kernel H3-B a number moved by exactly a request amount binds; another magnitude never does', () => {
  const bal = (n: number) => `{"balanceCents":${n}}`
  const pre = read('pre', 50, '/v1/balance', bal(1000)),
    rb = read('rb', 200, '/v1/balance', bal(1500))
  assert.equal(select(terminal('/v1/withdraw', '{"amountCents":-500}'), pre, rb), 'rb')
  assert.equal(select(terminal('/v1/withdraw', '{"amountCents":-400}'), pre, rb), null)
  assert.equal(select(terminal('/v1/withdraw', '{"amountCents":"0x1f4"}'), pre, rb), null)
  // A counter that moved by one never binds a terminal whose only numeric argument is another value.
  const noop = terminal('/api/preferences', '{"theme":"dark","fontSize":14}')
  assert.equal(
    select(
      noop,
      read('pre', 50, '/api/profile', profile(2)),
      read('rb', 200, '/api/profile', profile(3)),
    ),
    null,
  )
})
