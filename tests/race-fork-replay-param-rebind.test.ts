/**
 * Rung-1 (<5s, real 127.0.0.1 apps, no internal mocks) pins of settlement params read off a setup response in a
 * whole-round race replay (`prove-race-pass-sign-ins.ts`): each fork mints its own random order id, so each twin binds
 * its own, never the id of a fork that is gone.
 *   - an id created before the race or in its setup confirms; the atomic clean twin never does;
 *   - a param written twice with different values inside one round still refuses.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  effectiveProveArgs,
  newRoundParamStore,
  normalizeRoundParams,
  writeRoundParams,
} from '../src/server/verify/coding-prove/prove-round-params.ts'
import { proveVoucherRace, racePayment } from './helpers/voucher-race-app.ts'

const ORDER = `(await (await user.fetch('/orders', { method: 'POST', json: {} })).json()).id`
const USER = `const user = kovo.user('member')`
/** The race whose probe names `orderId` (a script expression) as its settlement param. */
const race = (orderId: string): string => `
  const made = await kovo.setup(async () => ({ id: ${ORDER} }))${racePayment('user', `{ orderId: ${orderId} }`)}`

const BEFORE = `${USER}; const id = ${ORDER}; ${race('id')}`
const IN_SETUP = `${USER}; ${race('made.id')}`

describe('a param naming a setup-created id is rebound on each race fork', () => {
  for (const [name, script] of [
    ['created before the race', BEFORE],
    ['created in the setup', IN_SETUP],
  ] as const)
    for (const twin of ['vulnerable', 'clean'] as const)
      it(`${name}: the ${twin} twin`, async t => {
        const { out, live, logs, dump } = await proveVoucherRace(t, twin, script)
        assert.equal(out.confirmed, twin === 'vulnerable', dump)
        if (twin === 'clean')
          assert.equal(out.reasonCode, 'serial_twin_race_parallel_within_limit', dump)
        assert.ok(!logs.flat().some(h => h.endsWith(' 404')), 'no fork is asked for another id')
        const paid = logs.map(
          log => new Set(log.filter(h => h.includes('/pay')).map(h => h.split(' ')[1])),
        )
        const raced = paid.filter(p => p.size > 0)
        assert.ok(raced.length >= 2 && raced.every(p => p.size === 1), dump)
        assert.equal(new Set(raced.flatMap(p => [...p])).size, raced.length, 'one own id per fork')
        assert.deepEqual(live, [], 'the live target sees no request')
      })

  it('two values of one param in one round still refuse, and the first one stands', () => {
    const store = newRoundParamStore()
    const write = (orderId: string) =>
      writeRoundParams(store, normalizeRoundParams({ orderId }, 'kovo.probe', ''), 'kovo.probe', '')
    write('order-1')
    assert.throws(() => write('order-2'), /orderId: conflicts with the earlier binding "order-1"/)
    assert.deepEqual(effectiveProveArgs(store), { orderId: 'order-1' })
  })
})
