/**
 * Settled tail of the `serial_twin_race` readbacks: a twin's `after` readback counts only when its re-read
 * (`ProveTwinRun.afterConfirm`, or a repeated script-tagged `afterRead`) serves exactly the same numbers. A lagging
 * replica or a transient value otherwise fakes the serial twin's delta, so the shaper refuses (`after_read_unsettled`)
 * and the host derives no state path from it. The last suite drives the real seam, broker and loopback forks.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  movedStatePathOf,
  shapeSerialTwinRace,
} from '../src/server/verify/coding-prove/prove-protocol-race-settlement.ts'
import type { ProveTwinRun } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import {
  couponApp,
  forkUniverseOf,
  json,
  listen,
  MEMBER,
  RACE_TWINS,
} from './helpers/coupon-fork-lab.ts'
import { boundForkUniverse, independentForks } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  balance,
  coupon,
  redeem,
  serialTwinRaceRound,
  type Hop,
} from './helpers/serial-twin-race-run.ts'

type Body = Readonly<Record<string, unknown>>
/** One twin's readback bodies (`afterConfirm: null` = the twin captured none). */
interface Reads {
  readonly before: Body
  readonly after: Body
  readonly afterConfirm: Body | null
}
const money = (before: number, after: number, afterConfirm: number | null): Reads => ({
  before: { balance: before },
  after: { balance: after },
  afterConfirm: afterConfirm === null ? null : { balance: afterConfirm },
})
/** A burst that moved the balance by two effects, settled. */
const BURST = money(100, 60, 60)

function twinHops(side: 'parallel' | 'serial', at: number, reads: Reads, tailTag?: string): Hop[] {
  const token = side === 'parallel' ? 'coupon-par' : 'coupon-ser'
  const read = (body: Body, offset: number, tag: string): Hop => ({
    ...balance(token, 0, at + offset, tag),
    body,
  })
  const { roleTag: _untagged, ...tail } = read(reads.afterConfirm ?? {}, 500, 'afterRead')
  return [
    coupon(at, side === 'parallel' ? 'h-par' : 'h-ser'),
    read(reads.before, 100, 'beforeRead'),
    ...[0, 1].map(i =>
      side === 'parallel'
        ? redeem(at + 200 + i, true, side)
        : redeem(at + 200 + i * 20, i === 0, side),
    ),
    read(reads.after, 400, 'afterRead'),
    ...(reads.afterConfirm === null ? [] : [tailTag ? { ...tail, roleTag: tailTag } : tail]),
  ]
}

/** A round of host-run `race` twins, its custody recorded as the host records it (the tail re-read is untagged). */
function hostTwins(serial: Reads, parallel: Reads = BURST) {
  const sides = [
    { role: 'parallel', reads: parallel, hops: twinHops('parallel', 1000, parallel) },
    { role: 'serial', reads: serial, hops: twinHops('serial', 2000, serial) },
  ] as const
  const { core, state } = serialTwinRaceRound(sides.flatMap(s => s.hops))
  let from = 0
  const runs = sides.map(({ role, reads, hops }): ProveTwinRun => {
    const ids = state.exchanges.slice(from, (from += hops.length)).map(e => e.exchangeId)
    return {
      role,
      universe: {
        kind: 'live_fresh_state',
        forkUnavailable: 'no_fork_universe',
        attestation: 'unproven',
      },
      setupFrom: ids[0]!,
      fresh: ids[0]!,
      setupChange: { kind: 'unread', reason: 'no_fork_universe' },
      readbacks: 'script',
      before: ids[1]!,
      prerequisite: null,
      arms: ids.slice(2, 4),
      after: ids[4]!,
      afterConfirm: reads.afterConfirm === null ? null : ids[5]!,
      releaseTick: null,
    }
  })
  state.proveCalls.push({
    probe: runs[0]!.arms[0]!,
    control: null,
    setup: null,
    witness: { kind: 'none' },
    twins: { kind: 'twins', of: 'race', runs },
  })
  return {
    path: movedStatePathOf(state),
    shaped: shapeSerialTwinRace(core, state, () => ['balance']),
  }
}

function assertUnsettled(shaped: ReturnType<typeof hostTwins>['shaped'], side: string): void {
  assert.equal(shaped.kind, 'after_read_unsettled', JSON.stringify(shaped))
  assert.ok('gap' in shaped && shaped.gap.includes(`the ${side} twin's`), JSON.stringify(shaped))
}

describe('host-run race twins: the serial after readback must match its settled tail', () => {
  const unsettled: ReadonlyArray<readonly [string, Reads]> = [
    ['a lagging replica (F4)', money(100, 100, 80)],
    ['a transient spike', money(100, 120, 100)],
    ['a tail that lost the number', { ...money(100, 80, 80), afterConfirm: {} }],
    [
      'a tail that gained a number',
      { ...money(100, 80, 80), afterConfirm: { balance: 80, pending: 1 } },
    ],
  ]
  for (const [name, serial] of unsettled)
    it(`${name} derives no path and never shapes`, () => {
      const { path, shaped } = hostTwins(serial)
      assert.deepEqual(path, [])
      assertUnsettled(shaped, 'serial')
    })

  it('a settled move names its path and shapes', () => {
    const { path, shaped } = hostTwins(money(100, 80, 80))
    assert.deepEqual(path, ['balance'])
    assert.equal(shaped.kind, 'shaped', JSON.stringify(shaped))
  })

  it('a non-numeric field that differs per read (a request id) keeps a settled move', () => {
    const { path, shaped } = hostTwins({
      before: { balance: 100, requestId: 'a' },
      after: { balance: 80, requestId: 'b' },
      afterConfirm: { balance: 80, requestId: 'c' },
    })
    assert.deepEqual(path, ['balance'])
    assert.equal(shaped.kind, 'shaped', JSON.stringify(shaped))
  })

  it('two numbers that moved alike name no path', () => {
    const moved = { balance: 80, available: 80 }
    const { path } = hostTwins({
      before: { balance: 100, available: 100 },
      after: moved,
      afterConfirm: moved,
    })
    assert.deepEqual(path, [])
  })

  it('an unsettled burst twin never shapes', () => {
    assertUnsettled(hostTwins(money(100, 80, 80), money(100, 60, 80)).shaped, 'parallel')
  })

  it('a twin with no tail re-read keeps its shape and path', () => {
    const { path, shaped } = hostTwins(money(100, 80, null), money(100, 60, null))
    assert.deepEqual(path, ['balance'])
    assert.equal(shaped.kind, 'shaped', JSON.stringify(shaped))
  })
})

describe('script-tagged race twins: a repeated afterRead is the settled tail', () => {
  const shape = (serial: Reads, retarget: Partial<Hop> = {}) => {
    const hops = [
      ...twinHops('parallel', 1000, BURST, 'afterRead'),
      ...twinHops('serial', 2000, serial, 'afterRead'),
    ]
    const { core, state } = serialTwinRaceRound([
      ...hops.slice(0, -1),
      { ...hops.at(-1)!, ...retarget },
    ])
    return shapeSerialTwinRace(core, state, () => ['balance'])
  }

  it('refuses a disagreeing repeat and shapes an agreeing one', () => {
    assertUnsettled(shape(money(100, 100, 80)), 'serial')
    assert.equal(shape(money(100, 80, 80)).kind, 'shaped')
  })

  it('an afterRead of another surface is no tail of this one', () => {
    const other = { path: '/orders', body: { orders: 3 } }
    assert.equal(shape(money(100, 80, 80), other).kind, 'shaped')
  })
})

/** The coupon app behind a read replica: after a redeem, `/coupon` serves its last snapshot once, then catches up. */
function laggingCouponApp(canonicalHost: () => string): ReturnType<typeof couponApp> {
  const primary = couponApp('clean', canonicalHost, [])
  let redeemed = false
  return async (req, res, raw) => {
    if (req.url === '/redeem') redeemed = true
    if (req.method === 'GET' && req.url?.startsWith('/coupon?') && redeemed) {
      redeemed = false
      return json(res, 200, { coupon: { balance: 100 } })
    }
    return primary(req, res, raw)
  }
}

describe('serial_twin_race through a real seam + broker (loopback forks)', () => {
  const prove = async (
    t: TestContext,
    app: (host: () => string) => ReturnType<typeof couponApp>,
  ) => {
    let canonical = ''
    const live = await listen(
      t,
      app(() => canonical),
    )
    canonical = new URL(live.origin).host
    let forks = 0
    const rt = await createSeamScanRuntime({
      target: live.origin,
      personas: MEMBER,
      forkUniverse: boundForkUniverse({
        forkability: forkableAtS0,
        prewarm: async () => ({ kind: 'ready' }),
        fork: independentForks(async () => {
          const server = await listen(
            t,
            app(() => canonical),
          )
          const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
          return { kind: 'forked', fork: forkUniverseOf(forkId, server.origin, server.close) }
        }),
      }),
    })
    t.after(() => rt.dispose())
    return rt.kernel.runProofScript({ oracle: 'serial_twin_race', script: RACE_TWINS })
  }

  it('the lagging-replica clean twin rejects as after_read_unsettled (0 FP)', async t => {
    const out = await prove(t, laggingCouponApp)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'after_read_unsettled', JSON.stringify(out))
  })

  it('the settled vulnerable twin still confirms', async t => {
    const out = await prove(t, host => couponApp('vulnerable', host, []))
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
