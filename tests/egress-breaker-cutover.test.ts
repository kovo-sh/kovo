/**
 * C47-MWPI W1-S6 Rung-1 (<5s, in-process fake transport + fake clock): the engine/orchestration send seam runs on the
 * ONE `OriginBudgetBreaker` (the engine `HostTimeoutBreaker` is deleted), and SE-11 holds end to end:
 *   - a 30s intentional delay (timing dose) completes as proof of life: no quarantine, tallied tarpit-exempt;
 *   - a single hot-route 429 throttles only that route template, never the origin;
 *   - a tripped origin fails fast, then recovers cleanly through its half-open probe.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  BrokerThrottled,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  HostQuarantinedError,
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
  sendThroughHostBreaker,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://cutover.example.test'

function hooks() {
  const quarantined: Array<Record<string, string | number>> = []
  return {
    quarantined,
    hooks: {
      aborted: () => false,
      emitQuarantined: (_msg: string, detail: Record<string, string | number>) => {
        quarantined.push(detail)
      },
    },
  }
}

const timeoutErr = () => Object.assign(new Error('request timed out'), { name: 'TimeoutError' })

test('the engine host-timeout breaker module is deleted (one authoritative breaker)', () => {
  assert.equal(
    existsSync(join(import.meta.dirname, '../src/server/engine/host-timeout-breaker.ts')),
    false,
  )
})

test('SE-11: a 30s timing dose completes as proof of life and never quarantines the origin', async () => {
  let now = 1_000_000
  const breaker = new OriginBudgetBreaker(resolveHostTimeoutConfig({ now: () => now }, {}))
  const { quarantined, hooks: h } = hooks()
  for (let i = 0; i < 6; i += 1) {
    const out = await sendThroughHostBreaker(breaker, ORIGIN, h, async () => {
      now += 30_000
      return 'dose'
    })
    assert.equal(out, 'dose')
  }
  assert.equal(breaker.check(ORIGIN).quarantined, false)
  assert.deepEqual(quarantined, [])
  const [st] = breaker.originStats()
  assert.equal(st?.responses, 6)
  assert.equal(st?.consecutiveTimeouts, 0)
  assert.equal(breaker.counters()['broker.timing_dose_tarpit_exempt'], 6)
  assert.equal(breaker.snapshot()[0]?.slow, true, 'EWMA stays telemetry only')
})

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: false,
    canRead: o => o === origin,
    audit: () => undefined,
  }
}

test('SE-11: a single hot-route 429 throttles only that route template through the unified send seam', async () => {
  const hits: string[] = []
  const broker = new RequestBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async url => {
      hits.push(url.pathname)
      return url.pathname === '/hot'
        ? { status: 429, headers: { 'retry-after': '60' }, body: 'slow' }
        : { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
    },
  })
  const breaker = new OriginBudgetBreaker(resolveHostTimeoutConfig({}, {}))
  const { quarantined, hooks: h } = hooks()
  const send = (path: string) =>
    sendThroughHostBreaker(breaker, ORIGIN, h, () =>
      broker.executeHttp(
        { origin: ORIGIN, method: 'GET', pathAndQuery: path, runId: 'run-w1s6', timeoutMs: 2_000 },
        grantFor(ORIGIN),
        AbortSignal.timeout(2_500),
      ),
    )
  assert.equal((await send('/hot')).status, 429)
  await assert.rejects(send('/hot'), (err: unknown) => err instanceof BrokerThrottled)
  assert.equal((await send('/cold')).status, 200, 'sibling route keeps flowing')
  assert.deepEqual(hits, ['/hot', '/cold'], 'the cooling route never re-dials')
  assert.equal(breaker.check(ORIGIN).quarantined, false, 'a route 429 never quarantines the origin')
  assert.deepEqual(quarantined, [])
  assert.equal(breaker.counters()['broker.route_429_throttled'], 1)
  assert.equal(broker.getCircuitState(ORIGIN).open, false)
})

test('SE-11: a tripped origin fails fast, then the half-open probe recovers it cleanly', async () => {
  let now = 2_000_000
  const breaker = new OriginBudgetBreaker(
    resolveHostTimeoutConfig(
      { maxConsecutiveTimeouts: 2, quarantineCooldownMs: 1_000, now: () => now },
      {},
    ),
  )
  const { quarantined, hooks: h } = hooks()
  for (let i = 0; i < 2; i += 1)
    await assert.rejects(
      sendThroughHostBreaker(breaker, ORIGIN, h, () => Promise.reject(timeoutErr())),
    )
  assert.equal(quarantined.length, 1, 'host.quarantined fires once per trip')
  let dialed = 0
  await assert.rejects(
    sendThroughHostBreaker(breaker, ORIGIN, h, async () => (dialed += 1)),
    (err: unknown) => err instanceof HostQuarantinedError,
  )
  assert.equal(dialed, 0, 'quarantined origin fails fast with zero network')

  now += 1_000
  let release!: () => void
  const probe = sendThroughHostBreaker(
    breaker,
    ORIGIN,
    h,
    () => new Promise<string>(resolve => (release = () => resolve('alive'))),
  )
  assert.equal(
    breaker.admit(ORIGIN).quarantined,
    true,
    'concurrent callers fail fast during the probe',
  )
  release()
  assert.equal(await probe, 'alive')
  assert.equal(breaker.check(ORIGIN).quarantined, false)
  assert.equal(breaker.counters()['broker.origin_recoveries'], 1)
  assert.equal(quarantined.length, 1)
})

test('composeRun wires the unified breaker with the engine send-seam config', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-breaker-cutover-'))
  const storage = new Store(dir)
  const { run } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: ['https://app.example.test'],
    tier: 2,
  })
  t.after(async () => {
    await disposeRunScope(run.id)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const graph = composeRun(
    {
      storage,
      broker: new RequestBroker(),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
      hostTimeouts: { requestTimeoutMs: 1_500, maxConsecutiveTimeouts: 4 },
    },
    run,
  )
  assert.ok(graph.originBudgetBreaker instanceof OriginBudgetBreaker)
  assert.equal(graph.originBudgetBreaker.requestTimeoutMs, 1_500)
  assert.equal(graph.originBudgetBreaker.maxConsecutiveTimeouts, 4)
})
