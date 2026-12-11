/**
 * Rung-1 (<5s, $0): the proof sandbox's sleep-free `kovo.settle` convergence poll and read-only `kovo.oob.received`
 * snapshot, exercised in a REAL proof round realm (`openRoundSandbox`) under an injected fake clock (`mock.timers`
 * drives every settle wait: zero real sleeps). `kovo.storedCompute`'s `read` may await one `kovo.settle` series over a
 * deferred (background-worker) render: every read of the series is recorded and tagged `afterRead`, while a `read`
 * awaiting two plain requests still fails closed.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { PROVE_SETTLE_POLL_INTERVAL_MS } from '../src/server/run-safety-budgets.ts'
import {
  compileProveScript,
  PROOF_ROUND_IO,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type {
  ProveOobCallback,
  ProveOobCarrier,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { settleFromRealm } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'https://app.settle-deferred.example'
type Send = (req: RuntimeHttpRequest) => { status: number; body: string }

/** One proof round over a fake target; `drive` runs a script body, ticking the fake clock until it settles. */
function round(
  t: TestContext,
  send: Send,
  opts: { oracle: string; oobCustody?: CodingProveHostOptions['oobCustody'] },
) {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const counters: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    ...(opts.oobCustody ? { oobCustody: opts.oobCustody } : {}),
    runId: 'run-settle-deferred',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true },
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
  await kovo.post('alice', '/jobs', { json: {} })
  const s = await kovo.settle(() => kovo.get('alice', '/jobs/j1'), { windowMs: 60000 })
  return JSON.stringify({
    outcome: s.outcome,
    budgetMs: s.budgetMs,
    reads: s.reads.map(r => r.value.json()),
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
        () => kovo.settle(() => kovo.get('alice', '/jobs/j1'), { windowMs: -1 }),
        () => kovo.settle(() => kovo.get('alice', '/jobs/j1'), { every: 5 }),
      ]) {
        try { await call(); codes.push('ok') } catch (e) { codes.push(e.reasonCode) }
      }
      return JSON.stringify({ codes })
    `)
    assert.deepEqual(out['codes'], Array(4).fill('sandbox_api_misuse'))
  })
})

describe('kovo.storedCompute over a deferred render (multi-read settle series)', () => {
  /** Store -> `{ id }`; the first render of a fresh item is still pending, later renders show the stored body. */
  function storeTarget(): Send {
    const items = new Map<string, { body: string; renders: number }>()
    return req => {
      const path = new URL(req.url, ORIGIN).pathname
      if (req.method === 'POST') {
        const id = `i${items.size + 1}`
        const body = (JSON.parse(req.body ?? '{}') as { body?: string }).body ?? ''
        items.set(id, { body, renders: 0 })
        return { status: 201, body: JSON.stringify({ id }) }
      }
      const item = items.get(path.split('/').at(-1)!)
      if (!item) return { status: 200, body: '{"body":"seed"}' }
      item.renders += 1
      return item.renders === 1
        ? { status: 200, body: '{"state":"pending"}' }
        : { status: 200, body: JSON.stringify({ body: item.body }) }
    }
  }

  test('each read awaits one settle series; every series read is recorded as afterRead', async t => {
    const r = round(t, storeTarget(), { oracle: 'compute_expr' })
    const out = await r.drive(`
      const res = await kovo.storedCompute({
        store: async v => (await kovo.post('alice', '/items', { json: { body: v } })).json(),
        read: created => kovo.settle(() => kovo.get('alice', '/items/' + created.id)),
        baselineRead: () => kovo.get('alice', '/items/i0'),
      })
      return JSON.stringify({ outcomes: [res.control, res.challengeA, res.challengeB].map(s => [s.outcome, s.reads.length]) })
    `)
    assert.deepEqual(out['outcomes'], [
      ['converged', 3],
      ['converged', 3],
      ['converged', 3],
    ])
    const gets = r.state.exchanges.filter(e => e.method === 'GET')
    assert.equal(gets.length, 1 + 3 * 3, 'baseline + three 3-read series')
    assert.ok(gets.every(e => e.roleTag === 'afterRead'))
    const posts = r.state.exchanges.filter(e => e.method === 'POST')
    assert.equal(posts.length, 3)
    assert.ok(posts.every(e => e.roleTag !== 'afterRead'))
  })

  test('clean twin: a read awaiting two plain requests still fails closed', async t => {
    const r = round(t, storeTarget(), { oracle: 'compute_expr' })
    const out = await r.drive(`
      try {
        await kovo.storedCompute({
          store: async v => (await kovo.post('alice', '/items', { json: { body: v } })).json(),
          read: async created => (await kovo.get('alice', '/items/' + created.id), kovo.get('alice', '/items/' + created.id)),
          baselineRead: () => kovo.get('alice', '/items/i0'),
        })
        return JSON.stringify({ code: 'ok' })
      } catch (e) {
        return JSON.stringify({ code: e.reasonCode, message: e.message })
      }
    `)
    assert.equal(out['code'], 'sandbox_api_misuse')
    assert.match(String(out['message']), /read must await exactly one .* \(recorded 2\)/)
  })
})

describe('kovo.oob.received in a real proof round', () => {
  test('a read-only snapshot keyed by handle (never the raw token); misuse fails closed', async t => {
    const delivered: ProveOobCallback[] = []
    const drains: Array<{ tokens: readonly string[]; deadlineMs: number }> = []
    const TOKEN = 'oobtok0123456789abcdef'
    const r = round(
      t,
      req => {
        if (req.body?.includes(`/r/${TOKEN}`))
          delivered.push({ token: TOKEN, protocol: 'http', receivedAtMs: 1234 })
        return { status: 200, body: '{}' }
      },
      {
        oracle: 'oob_custody',
        oobCustody: {
          kind: 'bound',
          imdsAvailable: false,
          mintOobCallback: (carrier: ProveOobCarrier) => ({
            token: TOKEN,
            carrier,
            value: `https://oob.test/r/${TOKEN}`,
          }),
          drainOobEvents: async (tokens, bound) => {
            drains.push({ tokens, deadlineMs: bound.deadlineMs })
            return delivered.filter(c => tokens.includes(c.token))
          },
          collector: () => {
            throw new Error('settlement collector is not exercised by kovo.oob.received')
          },
        },
      },
    )
    const out = await r.drive(`
      const h = kovo.mint('oobCanary')
      const before = await kovo.oob.received(h)
      await kovo.post('alice', '/hooks', { json: { url: h } })
      const after = await kovo.oob.received()
      const codes = []
      for (const bad of ['nope', kovo.mint('victimCanary')]) {
        try { await kovo.oob.received(bad); codes.push('ok') } catch (e) { codes.push(e.reasonCode) }
      }
      return JSON.stringify({ h, before, after, codes })
    `)
    assert.deepEqual(out['before'], [])
    assert.deepEqual(out['after'], [
      { handle: out['h'], carrier: 'live', protocol: 'http', receivedAtMs: 1234 },
    ])
    assert.deepEqual(out['codes'], ['sandbox_api_misuse', 'sandbox_api_misuse'])
    assert.ok(!JSON.stringify(out).includes(TOKEN), 'the raw OOB token never reaches the script')
    assert.deepEqual(drains, [
      { tokens: [TOKEN], deadlineMs: 0 },
      { tokens: [TOKEN], deadlineMs: 0 },
    ])
  })

  test('clean twin: a host without OOB custody reads an empty snapshot', async t => {
    const r = round(t, () => ({ status: 200, body: '{}' }), { oracle: 'oob_custody' })
    const out = await r.drive(`
      const h = kovo.mint('oobCanary')
      return JSON.stringify({ all: await kovo.oob.received(), one: await kovo.oob.received(h) })
    `)
    assert.deepEqual(out, { all: [], one: [] })
  })
})
