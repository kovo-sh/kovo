/**
 * Rung-1 (<5s) chaos guards for the proof round's ONE clock (`prove-realm-microtasks.ts`):
 *   (a) a post-`await` script loop (sync regex spin, `for (;;) await 0`) runs only inside a watchdog-bounded drain of
 *       the realm's own microtask queue: a real child process ends the round as `sandbox_timeout` and exits by itself
 *       while its host heartbeat keeps firing (before: the host event loop froze forever);
 *   (b) a round queued behind another worker's exclusive origin quiesce hold is not charged for the queue wait: its
 *       clock pauses (credit bounded by `ORIGIN_QUIESCE_WAIT_MAX_MS`), so it never fails as `sandbox_timeout`;
 *   (c) a hop in flight to the target pauses the clock the same way from its own `http_wait` bucket (credit bounded by
 *       `ORIGIN_QUIESCE_HOLD_MAX_MS`): a slow target completes, a stalled one still ends the round at that ceiling.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { describe, it, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { BrokerThrottled } from '../src/server/boundary/transport/broker-types.ts'
import {
  LAB_COLD_BOOT_DISCOVERY_MAX_MS,
  ORIGIN_QUIESCE_HOLD_MAX_MS,
  ORIGIN_QUIESCE_WAIT_MAX_MS,
} from '../src/server/run-safety-budgets.ts'
import { sendThroughThrottle } from '../src/server/verify/coding-prove/prove-hop-throttle.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/index.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
]
const ORIGIN = 'http://127.0.0.1:9'
const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))
const urlOf = (rel: string) => pathToFileURL(new URL(rel, import.meta.url).pathname).href

/** Post-await host-freezing loops (plus the bare microtask spin, bounded by the evaluation's own drain). */
const RUNAWAY_SCRIPTS = [
  `await kovo.http('alice', '/a'); const re = /a/; while (re.exec('a')) {}`,
  `await kovo.http('alice', '/a'); for (;;) await 0`,
  `for (;;) await 0`,
]

const CHILD = `
const { createCodingProveHost } = await import(${JSON.stringify(urlOf('../src/server/verify/coding-prove/index.ts'))})
const { attestedPersonas, proveHostTestPorts } = await import(${JSON.stringify(urlOf('./helpers/prove-host-test-ports.ts'))})
let beats = 0, maxGap = 0, last = Date.now()
const hb = setInterval(() => { const now = Date.now(); maxGap = Math.max(maxGap, now - last); last = now; beats++ }, 20)
const counters = {}
const host = createCodingProveHost({
  ...proveHostTestPorts(),
  runId: 'esa-runaway',
  targetOrigin: ${JSON.stringify(ORIGIN)},
  personas: attestedPersonas(${JSON.stringify(PERSONAS)}),
  onCounter: (name, delta = 1) => { counters[name] = (counters[name] ?? 0) + delta },
  send: async () => ({ status: 200, headers: { 'content-type': 'text/plain' }, body: 'a' }),
})
const out = []
for (const script of ${JSON.stringify(RUNAWAY_SCRIPTS)}) {
  const r = await host.runProofScript({ oracle: 'tenancy_canary', script, timeoutMs: 200 })
  out.push(r.reasonCode)
}
clearInterval(hb)
process.stdout.write(JSON.stringify({ out, beats, maxGap, counters }))
`

describe('proof realm microtask custody', () => {
  it('post-await runaway loops end as sandbox_timeout; the host process keeps turning and exits', () => {
    const env = { ...process.env }
    delete env['NODE_TEST_CONTEXT']
    // A frozen host event loop never exits on its own: the 4s budget SIGKILLs it (status null).
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', CHILD], {
      env,
      encoding: 'utf8',
      timeout: 4_000,
      killSignal: 'SIGKILL',
    })
    assert.equal(
      child.status,
      0,
      `child froze or crashed (${child.signal}): ${child.stderr.slice(-2000)}`,
    )
    const stdout = child.stdout
    const report = JSON.parse(stdout) as {
      out: string[]
      beats: number
      maxGap: number
      counters: Record<string, number>
    }
    assert.deepEqual(report.out, ['sandbox_timeout', 'sandbox_timeout', 'sandbox_timeout'])
    assert.ok(report.beats > 0, 'host heartbeat never fired')
    assert.ok(report.maxGap < 1_500, `host event loop stalled ${report.maxGap}ms`)
    assert.ok((report.counters['coding_prove.realm_microtasks_timeout'] ?? 0) >= 2)
  })

  it('the round clock expires once per phase and bounds straggler drains by the past deadline', async () => {
    const clock = new ProveRoundClock(liveHostRuntime)
    assert.equal(clock.drainTimeoutMs(), undefined, 'a never-armed realm is unbounded')
    const expired: string[] = []
    clock.arm(80, cause => expired.push(cause))
    assert.ok((clock.drainTimeoutMs() ?? 0) <= 80)
    clock.expireFromRealm()
    clock.expireFromRealm()
    assert.deepEqual(expired, ['realm_microtasks'], 'expiry fires at most once per phase')
    clock.arm(20, cause => expired.push(cause))
    await sleep(60)
    assert.deepEqual(expired, ['realm_microtasks', 'deadline'])
    assert.equal(clock.drainTimeoutMs(), 1, 'a past deadline bounds straggler drains to 1ms')
  })
})

describe('origin quiesce queue wait', () => {
  // A mid-script lease (an origin-bound non-window oracle's first hop) queues on a paused, credited round clock; a
  // quiesce-window round (tenancy) queues at round open, before its script clock is armed, so it never needs the credit.
  for (const [oracle, credited] of [
    ['query_differential', true],
    ['tenancy_canary', false],
  ] as const) {
    it(`pauses the round clock: a 400ms ${oracle} round queued 600ms behind a foreign hold does not time out`, async () => {
      const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun(
        `esa-quiesce-${oracle}`,
      )
      const counters: Record<string, number> = {}
      const hostOf = (worker: string, holdMs: number) =>
        createCodingProveHost({
          ...proveHostTestPorts(),
          runId: 'esa-quiesce',
          targetOrigin: ORIGIN,
          personas: attestedPersonas(PERSONAS),
          originQuiesce: barrierQuiescePort(barrier, worker),
          onCounter: (name, delta = 1) => {
            if (worker === 'worker-b') counters[name] = (counters[name] ?? 0) + delta
          },
          send: async () => {
            await sleep(holdMs)
            return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
          },
        })
      const holder = hostOf('worker-a', 600).runProofScript({
        oracle,
        script: `await kovo.http('alice', '/api/items/1')`,
        timeoutMs: 3_000,
      })
      await sleep(30)
      const started = Date.now()
      const queued = await hostOf('worker-b', 0).runProofScript({
        oracle,
        script: `await kovo.http('alice', '/api/items/1')`,
        timeoutMs: 400,
      })
      assert.notEqual(queued.reasonCode, 'sandbox_timeout', JSON.stringify(queued))
      assert.ok(
        Date.now() - started >= 400,
        `round B never queued behind A: ${JSON.stringify(counters)}`,
      )
      const credit = counters['coding_prove.quiesce.queue_wait_credited_ms'] ?? 0
      if (credited) assert.ok(credit >= 400, JSON.stringify(counters))
      else
        assert.equal(
          counters['coding_prove.quiesce.lease_at_round_open'],
          1,
          JSON.stringify(counters),
        )
      assert.notEqual((await holder).reasonCode, 'sandbox_timeout')
    })
  }

  it('credit is bounded per phase and only granted to a live phase', () => {
    const clock = new ProveRoundClock(liveHostRuntime)
    assert.deepEqual(clock.holdForQueueWait()(), { creditedMs: 0, uncreditedMs: 0 })
    clock.arm(1_000, () => assert.fail('must not expire'))
    const first = clock.holdForQueueWait()
    const second = clock.holdForQueueWait()
    assert.deepEqual(first(), { creditedMs: 0, uncreditedMs: 0 }, 'overlapping waits credit once')
    const credit = second()
    assert.equal(credit.uncreditedMs, 0)
    assert.ok(credit.creditedMs >= 0)
    clock.end()
  })
})

/** A prove host over a real loopback target: `/slow` answers after `slowMs`, `/stall` never does. */
async function loopbackHost(
  t: TestContext,
  slowMs: number,
  extra: Partial<CodingProveHostOptions> = {},
) {
  const stalled = Promise.withResolvers<void>()
  const stallClosed = Promise.withResolvers<void>()
  const { origin } = await listenDisposable(t, (req, res) => {
    if (req.url === '/stall') {
      res.once('close', () => stallClosed.resolve())
      return stalled.resolve()
    }
    setTimeout(() => res.end('{}'), req.url === '/slow' ? slowMs : 0)
  })
  const counters: Record<string, number> = {}
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'esa-http-wait',
    targetOrigin: origin,
    personas: attestedPersonas(PERSONAS),
    onCounter: (name, delta = 1) => {
      counters[name] = (counters[name] ?? 0) + delta
    },
    send: async (_persona, req, signal) => {
      const res = await fetch(req.url, { method: req.method, signal })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
    ...extra,
  })
  return { host, counters, stalled: stalled.promise, stallClosed: stallClosed.promise }
}

describe('in-flight target HTTP wait', () => {
  it('a target slower than the whole round budget never times the round out', async t => {
    const { host, counters } = await loopbackHost(t, 800)
    const script = `return (await kovo.http('alice', '/slow')).status`
    const explored = await host.runExploreScript({ script, timeoutMs: 400 })
    assert.equal(explored.ok, true, JSON.stringify(explored.error))
    assert.equal(explored.returnValue, 200)
    const credited = counters['coding_prove.http_wait_credited_ms'] ?? 0
    assert.ok(credited >= 700, JSON.stringify(counters))
    const proved = await host.runProofScript({ oracle: 'tenancy_canary', script, timeoutMs: 400 })
    assert.notEqual(proved.reasonCode, 'sandbox_timeout', JSON.stringify(proved))
  })

  it('a script hanging after its answered hop still times out on the round budget', async t => {
    const { host } = await loopbackHost(t, 0)
    const script = `await kovo.http('alice', '/ok'); await new Promise(() => {})`
    const out = await host.runProofScript({ oracle: 'tenancy_canary', script, timeoutMs: 200 })
    assert.equal(out.reasonCode, 'sandbox_timeout')
  })

  it('a stalled target ends the round exactly at budget + http_wait ceiling, its request aborted', async t => {
    const runtime = virtualHostRuntime()
    const { host, stalled, stallClosed } = await loopbackHost(t, 0, { runtime })
    let settled = false
    const round = host
      .runProofScript({
        oracle: 'tenancy_canary',
        script: `await kovo.http('alice', '/stall')`,
        timeoutMs: 80,
      })
      .finally(() => (settled = true))
    await stalled
    await runtime.advance(80 + ORIGIN_QUIESCE_HOLD_MAX_MS - 1)
    assert.equal(settled, false, 'the credit covers the wait up to its ceiling')
    await runtime.advance(1)
    assert.equal((await round).reasonCode, 'sandbox_timeout')
    await stallClosed
  })

  it('each kind of wait spends only its own bucket, summed over the phase', async () => {
    for (const [hold, ceilingMs] of [
      ['holdForHttpWait', ORIGIN_QUIESCE_HOLD_MAX_MS],
      ['holdForQueueWait', ORIGIN_QUIESCE_WAIT_MAX_MS],
      ['holdForForkWait', LAB_COLD_BOOT_DISCOVERY_MAX_MS],
    ] as const) {
      const runtime = virtualHostRuntime()
      const clock = new ProveRoundClock(runtime)
      const expired: string[] = []
      clock.arm(1_000, cause => expired.push(cause))
      const first = clock[hold]()
      await runtime.advance(ceilingMs - 10)
      assert.deepEqual(first(), { creditedMs: ceilingMs - 10, uncreditedMs: 0 }, hold)
      assert.equal(clock.drainTimeoutMs(), 1_000, hold)
      const second = clock[hold]()
      await runtime.advance(30)
      assert.deepEqual(second(), { creditedMs: 10, uncreditedMs: 20 }, hold)
      assert.equal(clock.drainTimeoutMs(), 980, hold)
      const other = hold === 'holdForQueueWait' ? 'holdForForkWait' : 'holdForQueueWait'
      const fresh = clock[other]()
      await runtime.advance(5_000)
      assert.deepEqual(
        fresh(),
        { creditedMs: 5_000, uncreditedMs: 0 },
        `${hold} left ${other} full`,
      )
      await runtime.advance(979)
      assert.deepEqual(expired, [], hold)
      await runtime.advance(1)
      assert.deepEqual(expired, ['deadline'], hold)
    }
  })

  it('a throttle sleep between two sends stays charged to the round', async () => {
    const runtime = virtualHostRuntime()
    const clock = new ProveRoundClock(runtime)
    clock.arm(5_000, () => assert.fail('must not expire'))
    const signal = new AbortController().signal
    let sends = 0
    const answered = sendThroughThrottle(
      testProveHostCore({ runtime }),
      clock,
      signal,
      async () => {
        await runtime.sleep(10_000, signal)
        if (++sends === 1) throw new BrokerThrottled(ORIGIN, 2_000, 'test cooldown')
        return 'answered'
      },
      wait => wait(),
    )
    await runtime.advance(22_000)
    assert.equal(await answered, 'answered')
    assert.equal(clock.drainTimeoutMs(), 3_000, 'only the 2s sleep was charged')
    clock.end()
  })
})
