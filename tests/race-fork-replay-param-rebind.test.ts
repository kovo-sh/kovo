/**
 * Rung-1 (<5s, real 127.0.0.1 apps, no internal mocks) pins of settlement params read off a setup response in a
 * whole-round race replay (`prove-race-pass-sign-ins.ts`): each fork mints its own random order id, so each twin binds
 * its own, never the id of a fork that is gone.
 *   - an id bound before the race or in its setup confirms; the atomic clean twin never does;
 *   - a param bound twice to different values inside one run of the script still refuses.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { proveVoucherRace, racePayment } from './helpers/voucher-race-app.ts'

const ORDER = `(await (await user.fetch('/orders', { method: 'POST', json: {} })).json()).id`
const BIND = `kovo.bind({ params: { orderId: id } })`
const USER = `const user = kovo.user('member')`
const race = (bind: string): string => `
  await kovo.prove({ setup: async () => { const id = ${ORDER}; ${bind}; return { id } },${racePayment('user')} })`

const BEFORE = `${USER}; { const id = ${ORDER}; ${BIND} } ${race('')}`
const IN_SETUP = `${USER}; ${race(BIND)}`

describe('a param naming a setup-created id is rebound on each race fork', () => {
  for (const [name, script] of [
    ['bound before the race', BEFORE],
    ['bound in the setup', IN_SETUP],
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

  it('two values of one param in one run of the script still refuse', async t => {
    const twice = `${USER}; { const id = ${ORDER}; ${BIND} } { const id = ${ORDER}; ${BIND} } ${race('')}`
    const { out, dump } = await proveVoucherRace(t, 'vulnerable', twice)
    assert.equal(out.confirmed, false, dump)
    assert.match(dump, /conflicts with the earlier binding/)
  })
})
