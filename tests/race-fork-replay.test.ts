/**
 * Rung-1 (<5s, real 127.0.0.1 apps, no internal mocks) pins of the whole-round race replay (`prove-twin-race.ts`
 * `runRaceTwinPasses`) beyond `economic_conservation`: a single-use coupon raced by a plain `kovo.sync` probe after
 * earlier requests, on a forkable lab.
 *   - It confirms through the universal route and as `protocol_state` (`serial_twin_race` reads the conserved number of
 *     twins on their own forks); the atomic clean twin never does.
 *   - A round pinned to the live target (it holds a mint only a live sensor witnesses) refuses the race before any arm
 *     is sent: a target proven forkable never runs race twins live.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { LabTapStatementLog } from '../src/server/runtime/lab/lab-tap-statement-log.ts'
import {
  couponApp,
  couponForkPort,
  listen,
  MEMBER,
  type Twin,
} from './helpers/coupon-fork-lab.ts'
import { boundForkUniverse } from './helpers/fork-db-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MET_RACE = `
  const create = () => kovo.http('member', 'POST /coupons', { json: {} }).then(r => r.json())
  const redeem = c => () => kovo.http('member', 'POST /redeem', { json: { code: c.code } })
  await create()
  await kovo.prove({
    setup: create,
    observe: c => kovo.http('member', '/coupon?code=' + c.code),
    probe: c => kovo.sync([redeem(c), redeem(c)]),
  })`

async function couponLab(t: TestContext, twin: Twin) {
  const live: string[] = []
  let host = ''
  const { origin } = await listen(
    t,
    couponApp(twin, () => host, live),
  )
  host = new URL(origin).host
  const { port, ledger } = couponForkPort(t, twin, () => host)
  return { origin, live, ledger, forkUniverse: boundForkUniverse(port) }
}

describe('a coupon race met mid-round replays on two fresh forks', () => {
  for (const [oracle, refusal] of [
    ['universal', 'burst_insufficient_successes'],
    ['protocol_state', 'serial_twin_race_parallel_within_limit'],
  ] as const)
    for (const twin of ['vulnerable', 'clean'] as const)
      it(`${oracle}: the ${twin} twin`, async t => {
        const lab = await couponLab(t, twin)
        const rt = await createSeamScanRuntime({
          target: lab.origin,
          personas: MEMBER,
          forkUniverse: lab.forkUniverse,
        })
        t.after(() => rt.dispose())
        const out = await rt.kernel.runProofScript({ oracle, script: MET_RACE })
        const dump = JSON.stringify(out)
        assert.equal(out.confirmed, twin === 'vulnerable', dump)
        if (twin === 'clean') assert.equal(out.reasonCode, refusal, dump)
        assert.ok((rt.counters()['coding_prove.fork.race_twin_replay'] ?? 0) > 0, dump)
        assert.ok(!lab.live.some(h => h.startsWith('POST')), 'the live target sees no write')
        assert.deepEqual(lab.ledger.disposed.toSorted(), lab.ledger.checkouts.toSorted())
      })
})

describe('a round pinned to the live target of a forkable lab', () => {
  it('refuses the race as fork_unavailable before any arm is sent', async t => {
    const lab = await couponLab(t, 'vulnerable')
    const log = new LabTapStatementLog('mysql', async () => ({ kind: 'drained' }))
    const personas = [{ handle: 'member', tenant: 't1', role: 'member', token: 'm-1' }]
    const { host, counters } = loopbackProveHost(t, lab.origin, personas, {
      forkUniverse: lab.forkUniverse,
      statementJournal: { kind: 'bound', journals: () => [{ kind: 'wire_tap', log }] },
    })
    const mint = `kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })`
    const out = await host.runProofScript({
      oracle: 'protocol_state',
      script: `${mint}\n${MET_RACE}`,
    })
    const dump = JSON.stringify(out)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'fork_unavailable', dump)
    assert.equal(counters.get('coding_prove.fork.race_twin_live_refused'), 1)
    assert.ok(lab.live.includes('POST /coupons'), 'the round ran live')
    assert.ok(!lab.live.includes('POST /redeem'), dump)
    assert.equal(lab.ledger.checkouts.length, 0)
  })
})
