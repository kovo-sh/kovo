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
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { egressUniverseOf } from '../src/server/core/ids/exchange-universe.ts'
import type { ForkNeed } from '../src/server/core/ports/fork-entropy.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import {
  labFsSentinelPortOf,
  type ProveForkUniverse,
  type ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  includesUniverse,
  originDispatchLedgerOf,
} from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { LabTapStatementLog } from '../src/server/runtime/lab/lab-tap-statement-log.ts'
import { couponApp, couponForkPort, listen, MEMBER, type Twin } from './helpers/coupon-fork-lab.ts'
import { boundForkUniverse } from './helpers/fork-db-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MET_RACE = `
  const create = () => kovo.user('member').fetch('/coupons', { method: 'POST', json: {} }).then(r => r.json())
  const redeem = c => () => kovo.user('member').fetch('/redeem', { method: 'POST', json: { code: c.code } })
  await create()
  await kovo.setup(create)
  await kovo.probe(c => kovo.sync([redeem(c), redeem(c)]), {
    observe: c => kovo.user('member').fetch('/coupon?code=' + c.code),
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
    ['serial_twin_race', 'serial_twin_race_parallel_within_limit'],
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

describe('a race whose twins each have a fork of their own', () => {
  for (const [name, isMarked] of [
    ['confirmed when nobody signs in', false],
    ['not confirmed after a sign-in that only the first twin had', true],
  ] as const)
    it(name, async t => {
      const lab = await couponLab(t, 'vulnerable')
      const rt = await createSeamScanRuntime({
        ...{ target: lab.origin, personas: MEMBER, forkUniverse: lab.forkUniverse },
      })
      t.after(() => rt.dispose())
      const factLog = rt.cell.seam.swarmRuntime?.factLog ?? assert.fail('the scan has a fact log')
      const dispatches = originDispatchLedgerOf(factLog)
      const isWrite = (f: HostExchangeFact, forkId: string) =>
        f.method === 'POST' && includesUniverse(dispatches.universesOf([f]), forkId)
      // Each round checks out a fork for its script, then one for each twin. The mark is set while the script waits.
      const signedIn = new Set<string>()
      const watch = setInterval(() => {
        for (const [i, forkId] of lab.ledger.checkouts.entries()) {
          if (!isMarked || i % 3 !== 1 || signedIn.has(forkId)) continue
          if (!factLog.orderedExchanges().some(f => isWrite(f, forkId))) continue
          signedIn.add(forkId)
          const owner = { kind: 'somebody_else' } as const
          const mark = dispatches.signIn(lab.origin, egressUniverseOf({ forkId }), owner)
          mark.admitted()
          mark.settle('answered')
        }
      }, 1)
      t.after(() => clearInterval(watch))
      const waits = 'await new Promise(done => setTimeout(done, 60))'
      const script = MET_RACE.replace('await create()\n', `await create()\n  ${waits}\n`)
      const out = await rt.kernel.runProofScript({ oracle: 'serial_twin_race', script })
      const dump = JSON.stringify(out)
      assert.equal(signedIn.size > 0, isMarked, dump)
      assert.equal(out.confirmed, !isMarked, dump)
      if (isMarked) assert.match(dump, /twins each have a fork of their own/)
    })
})

/** `bound`, answering a clone of one VM template wherever a clone may serve; `needs`: what each checkout asked for. */
function clonesWhereAllowed(bound: ReturnType<typeof boundForkUniverse>, sentinelRoot: string) {
  const needs: ForkNeed['kind'][] = []
  const fork: typeof bound.port.fork = async (signal, purpose, need) => {
    needs.push(need.kind)
    const out = await bound.port.fork(signal, purpose, need)
    if (out.kind !== 'forked') return out
    if (need.kind === 'independent_boot') {
      const hostDir = mkdtempSync(join(sentinelRoot, 'fork-'))
      return { ...out, fork: { ...out.fork, fsSentinel: { kind: 'private_write_dir', hostDir } } }
    }
    const { forkId } = out.fork
    const entropy = {
      ...{ kind: 'template_clone', templateId: 'template-a', cloneId: forkId },
      vmgenidUuid: `vmgenid-${forkId}`,
    } as const
    return { ...out, fork: { ...out.fork, entropy } as typeof out.fork }
  }
  return { needs, forkUniverse: { ...bound, port: { ...bound.port, fork } } }
}

describe('a race met mid-round on a clone of a VM template', () => {
  const CLONE = 'fresh_state'
  const BOOT = 'independent_boot'
  // Round 2 checks out its own fork and its two race twins, and never runs on a clone.
  const ROUND_2 = [BOOT, BOOT, BOOT]
  for (const [name, mint, round1] of [
    ['replays Round 1 on clones when fresh state is enough', '', [CLONE, CLONE, CLONE]],
    [
      // The clone cannot carry the mint: the round is run again on a boot, and its race twins boot too.
      'replays on independent boots once the round minted for a host-bound sensor',
      "kovo.mint('fsSentinel', { webRoot: '/app/public' })",
      [CLONE, BOOT, BOOT, BOOT],
    ],
  ] as const)
    it(name, async t => {
      const lab = await couponLab(t, 'vulnerable')
      const mount = mintLabFsSentinel({ baseDir: tmpdir() })
      t.after(() => removeLabFsSentinel(mount))
      const { needs, forkUniverse } = clonesWhereAllowed(lab.forkUniverse, mount.hostDir)
      const rt = await createSeamScanRuntime({
        ...{ target: lab.origin, personas: MEMBER, forkUniverse },
        fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') },
      })
      t.after(() => rt.dispose())
      const script = MET_RACE.replace('await create()\n', `await create()\n  ${mint}\n`)
      const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
      const dump = JSON.stringify({ needs, out })
      assert.equal(out.confirmed, true, dump)
      assert.deepEqual(needs, [...round1, ...ROUND_2], dump)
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
      oracle: 'serial_twin_race',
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
