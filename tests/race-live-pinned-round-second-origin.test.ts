/**
 * Rung-1 (<5s, real 127.0.0.1 apps, no internal mocks) pins of a race on a second approved origin of a forkable lab
 * (`prove-twin-race.ts` `runMetRace`): no fork serves that origin, so its twins run in order on the live service, each
 * on the order its own setup created there.
 *   - the check-then-act service confirms, the atomic one never does, and no fork is checked out;
 *   - a twin hop to the target itself is refused before it is sent: a forkable target never runs race twins live.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { listen, type Twin } from './helpers/coupon-fork-lab.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'
import { voucherApp, voucherLab } from './helpers/voucher-race-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

async function prove(
  t: TestContext,
  twin: Twin,
  oracle: string,
  scriptOf: (second: string) => string,
) {
  const lab = await voucherLab(t, twin)
  const service: string[] = []
  const second = await listen(t, voucherApp(twin, service))
  const personas = [{ handle: 'member', tenant: 't1', role: 'member', token: 'm-1' }]
  const { host, counters } = loopbackProveHost(t, lab.origin, personas, {
    forkUniverse: lab.forkUniverse,
    allowedOrigins: [lab.origin, second.origin],
    hopSpacing: 'distinct_ms',
  })
  const out = await host.runProofScript({ oracle, script: scriptOf(second.origin) })
  return { out, counters, service, lab, dump: JSON.stringify([out, service, lab.live], null, 1) }
}

/** Create on `at`, then race the payment on `payAt` (both an origin as a script expression). */
const race = (second: string, payAt = 'second'): string => `
  const second = '${second}'
  const user = kovo.user('member')
  await user.fetch(second + '/orders', { method: 'POST', json: {} })
  await kovo.setup(async () => (await (await user.fetch(second + '/orders', { method: 'POST', json: {} })).json()).id)
  await kovo.probe(
    id => kovo.sync([1, 2].map(() => () => user.fetch(${payAt} + '/orders/' + id + '/pay', { method: 'POST', json: {} }))),
    { observe: id => user.fetch(second + '/orders/' + id) },
  )`

describe('a race on a second origin of a forkable lab', () => {
  for (const oracle of ['universal', 'serial_twin_race'])
    for (const twin of ['vulnerable', 'clean'] as const)
      it(`${oracle}: the ${twin} service`, async t => {
        const { out, lab, service, dump } = await prove(t, twin, oracle, s => race(s))
        assert.equal(out.confirmed, twin === 'vulnerable', dump)
        if (twin === 'clean') assert.match(dump, /serial_twin_race_parallel_within_limit/)
        assert.ok(
          service.some(h => h.includes('/pay')),
          dump,
        )
        assert.equal(lab.logs.length, 0, 'no fork is checked out')
        assert.deepEqual(lab.live, [], 'the target itself is never reached')
      })

  it('an arm aimed at the target itself is refused unsent', async t => {
    const { out, counters, lab, dump } = await prove(t, 'vulnerable', 'serial_twin_race', s =>
      race(s, `''`),
    )
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'fork_unavailable', dump)
    assert.ok((counters.get('coding_prove.fork.race_twin_live_refused') ?? 0) > 0, dump)
    assert.deepEqual(lab.live, [], dump)
  })
})
