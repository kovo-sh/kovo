/**
 * `serial_twin_race` settled tail when the script names `statePath`: a number elsewhere in the readback that differs on
 * every read (a server clock) must not veto a settled race, while a lagging number at `statePath` still does. Drives the
 * real seam, broker and loopback forks.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import {
  couponApp,
  forkUniverseOf,
  json,
  listen,
  MEMBER,
  RACE_TWINS,
  type Twin,
} from './helpers/coupon-fork-lab.ts'
import { boundForkUniverse, independentForks } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type App = ReturnType<typeof couponApp>
type Lag = 'settled' | 'lagging'

let clock = 1_700_000_000

/** The coupon app whose `/coupon` also serves a clock; `lagging`: the first read after a redeem serves the old balance. */
function clockedCouponApp(twin: Twin, lag: Lag, canonicalHost: () => string): App {
  const primary = couponApp(twin, canonicalHost, [])
  let stale = false
  return async (req, res, raw) => {
    if (req.url === '/redeem') stale = lag === 'lagging'
    if (req.method !== 'GET' || !req.url?.startsWith('/coupon?')) return primary(req, res, raw)
    const serverTime = ++clock
    if (stale) {
      stale = false
      return json(res, 200, { coupon: { balance: 100 }, serverTime })
    }
    let status = 200
    const clocked = {
      writeHead: (code: number) => void (status = code),
      end: (body: string) => json(res, status, { ...JSON.parse(body), serverTime }),
    }
    return primary(req, clocked as unknown as ServerResponse, raw)
  }
}

async function prove(t: TestContext, twin: Twin, lag: Lag, script = RACE_TWINS) {
  let canonical = ''
  const boot = () =>
    listen(
      t,
      clockedCouponApp(twin, lag, () => canonical),
    )
  const live = await boot()
  canonical = new URL(live.origin).host
  let forks = 0
  const rt = await createSeamScanRuntime({
    target: live.origin,
    personas: MEMBER,
    forkUniverse: boundForkUniverse({
      forkability: forkableAtS0,
      prewarm: async () => ({ kind: 'ready' }),
      fork: independentForks(async () => {
        const server = await boot()
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        return { kind: 'forked', fork: forkUniverseOf(forkId, server.origin, server.close) }
      }),
    }),
  })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'serial_twin_race', script })
}

describe('serial_twin_race: a per-read number outside the named statePath', () => {
  it('the vulnerable twin confirms', async t => {
    const out = await prove(t, 'vulnerable', 'settled')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('the clean twin reaches the kernel and rejects (0 FP)', async t => {
    const out = await prove(t, 'clean', 'settled')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'serial_twin_race_parallel_within_limit', JSON.stringify(out))
  })

  it('a lagging number at statePath still rejects as after_read_unsettled (0 FP)', async t => {
    const out = await prove(t, 'clean', 'lagging')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'after_read_unsettled', JSON.stringify(out))
  })

  it('a race that names no statePath still needs every number settled', async t => {
    const unnamed = RACE_TWINS.replace(", params: { statePath: '/coupon/balance' }", '')
    assert.notEqual(unnamed, RACE_TWINS)
    const out = await prove(t, 'vulnerable', 'settled', unnamed)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'after_read_unsettled', JSON.stringify(out))
  })
})
