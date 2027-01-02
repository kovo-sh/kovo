/**
 * Rung-1 (<5s, $0): the proof sandbox's sleep-free `kovo.settle` convergence poll, exercised in a REAL proof round
 * realm (`openRoundSandbox`) under an injected fake clock (`mock.timers` drives every settle wait: zero real sleeps).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { PROVE_SETTLE_POLL_INTERVAL_MS } from '../src/server/run-safety-budgets.ts'
import {
  compileProveScript,
  PROOF_ROUND_IO,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { settleFromRealm } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'https://app.settle-deferred.example'
type Send = (req: RuntimeHttpRequest) => { status: number; body: string }

/** One proof round over a fake target; `drive` runs a script body, ticking the fake clock until it settles. */
function round(t: TestContext, send: Send, opts: { oracle: string }) {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const counters: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'run-settle-deferred',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => ({
      headers: { 'content-type': 'application/json' },
      ...send(req),
    }),
    onCounter: name => counters.push(name),
  })
  const { state, vmContext } = openRoundSandbox(
    core,
    1,
    1,
    { args: {}, oracle: opts.oracle },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  state.clock.arm(600_000, () => {})
  t.after(() => state.clock.end())
  const drive = async (body: string): Promise<Record<string, unknown>> => {
    const { script } = compileProveScript(body, 'settle-deferred.js', false)
    const run = settleFromRealm(vmContext, script.runInContext(vmContext) as Promise<string>)
    let done = false
    void run.then(
      () => (done = true),
      () => (done = true),
    )
    for (let i = 0; !done && i < 5_000; i++) {
      await new Promise<void>(resolve => setImmediate(resolve))
      if (i % 4 === 3) t.mock.timers.tick(PROVE_SETTLE_POLL_INTERVAL_MS)
    }
    assert.ok(done, 'script settled under the fake clock')
    return JSON.parse(await run) as Record<string, unknown>
  }
  return { state, counters, drive }
}

/** A background job whose status read changes until it lands, then stays identical. */
function jobTarget(wire: string[]): Send {
  let reads = 0
  const series = [
    '{"state":"queued","pct":0}',
    '{"pct":60,"state":"running"}',
    '{"state":"done","result":42}',
  ]
  return req => {
    const path = new URL(req.url, ORIGIN).pathname
    wire.push(`${req.method ?? 'GET'} ${path}`)
    if (req.method === 'POST') return { status: 202, body: '{"id":"j1"}' }
    return { status: 200, body: series[Math.min(reads++, series.length - 1)]! }
  }
}

const SETTLE_JOB = `
  await kovo.user('alice').fetch('/jobs', { method: 'POST', json: {} })
  const s = await kovo.settle(() => kovo.user('alice').fetch('/jobs/j1'), { windowMs: 60000 })
  return JSON.stringify({
    outcome: s.outcome,
    budgetMs: s.budgetMs,
    reads: await Promise.all(s.reads.map(r => r.value.json())),
    distinct: new Set(s.reads.map(r => r.digest)).size,
    atMs: s.reads.map(r => typeof r.atMs),
  })
`

describe('kovo.settle in a real proof round (fake clock)', () => {
  test('polls a deferred job until two identical reads and returns the full series', async t => {
    const wire: string[] = []
    const r = round(t, jobTarget(wire), { oracle: 'compute_expr' })
    const out = await r.drive(SETTLE_JOB)
    assert.equal(out['outcome'], 'converged')
    assert.equal(out['budgetMs'], 60_000)
    assert.deepEqual(out['reads'], [
      { state: 'queued', pct: 0 },
      { pct: 60, state: 'running' },
      { state: 'done', result: 42 },
      { state: 'done', result: 42 },
    ])
    assert.equal(out['distinct'], 3)
    assert.deepEqual(out['atMs'], ['number', 'number', 'number', 'number'])
    assert.deepEqual(wire, [
      'POST /jobs',
      'GET /jobs/j1',
      'GET /jobs/j1',
      'GET /jobs/j1',
      'GET /jobs/j1',
    ])
    assert.equal(r.state.exchanges.length, 5, 'every read is a recorded round exchange')
    // A non-window oracle yields its origin lease before each of the 3 waits.
    assert.equal(r.counters.filter(c => c === 'coding_prove.settle.lease_yielded').length, 3)
    assert.ok(r.counters.includes('coding_prove.settle.converged'))
  })

  test('clean twin: a quiesce-window oracle holds its lease through every wait', async t => {
    const r = round(t, jobTarget([]), { oracle: 'tenancy_canary' })
    const out = await r.drive(SETTLE_JOB)
    assert.equal(out['outcome'], 'converged')
    assert.equal(r.counters.filter(c => c === 'coding_prove.settle.lease_yielded').length, 0)
  })

  test('misuse fails closed as sandbox_api_misuse', async t => {
    const r = round(t, jobTarget([]), { oracle: 'compute_expr' })
    const out = await r.drive(`
      const codes = []
      for (const call of [
        () => kovo.settle(() => 1),
        () => kovo.settle('nope'),
        () => kovo.settle(() => kovo.user('alice').fetch('/jobs/j1'), { windowMs: -1 }),
        () => kovo.settle(() => kovo.user('alice').fetch('/jobs/j1'), { every: 5 }),
      ]) {
        try { await call(); codes.push('ok') } catch (e) { codes.push(e.reasonCode) }
      }
      return JSON.stringify({ codes })
    `)
    assert.deepEqual(out['codes'], Array(4).fill('sandbox_api_misuse'))
  })

  test('until: a stop-hint re-reads the repeatable Response and ends a queued series; the host seals it', async t => {
    const r = round(t, queuedTarget(), { oracle: 'compute_expr' })
    const out = await r.drive(`
      await kovo.user('alice').fetch('/jobs', { method: 'POST', json: {} })
      const s = await kovo.settle(() => kovo.user('alice').fetch('/jobs/j1'), {
        windowMs: 60000,
        until: async res => {
          const a = await res.json()
          const b = await res.clone().json()
          const txt = await res.text()
          return a.state === 'done' && b.state === 'done' && JSON.parse(txt).state === 'done'
        },
      })
      return JSON.stringify({
        outcome: s.outcome,
        reads: await Promise.all(s.reads.map(r => r.value.json())),
        again: await s.reads.at(-1).value.json(),
      })
    `)
    assert.equal(out['outcome'], 'until_met')
    assert.deepEqual(out['reads'], [{ state: 'queued' }, { state: 'queued' }, { state: 'done' }])
    assert.deepEqual(out['again'], { state: 'done' })
    assert.equal(r.state.settleSeries.length, 1)
    const [series] = r.state.settleSeries
    assert.equal(series!.outcome, 'until_met')
    assert.deepEqual(
      series!.exchangeIds,
      r.state.exchanges.slice(1).map(e => e.exchangeId),
    )
    assert.ok(r.counters.includes('coding_prove.settle.until_met'))
  })

  test('until misuse fails closed: a non-function, an undefined result, a request inside until', async t => {
    const r = round(t, queuedTarget(), { oracle: 'compute_expr' })
    const out = await r.drive(`
      const codes = []
      const read = () => kovo.user('alice').fetch('/jobs/j1')
      for (const until of [5, () => undefined, async () => (await kovo.user('alice').fetch('/jobs/j1')).ok]) {
        try { await kovo.settle(read, { until }); codes.push('ok') } catch (e) { codes.push(e.reasonCode) }
      }
      return JSON.stringify({ codes })
    `)
    assert.deepEqual(out['codes'], Array(3).fill('sandbox_api_misuse'))
  })
})

/** A queued job: two identical `queued` reads (digest convergence would stop there) before it lands. */
function queuedTarget(): Send {
  let reads = 0
  const series = ['{"state":"queued"}', '{"state":"queued"}', '{"state":"done"}']
  return req => {
    if (req.method === 'POST') return { status: 202, body: '{"id":"j1"}' }
    return { status: 200, body: series[Math.min(reads++, series.length - 1)]! }
  }
}
