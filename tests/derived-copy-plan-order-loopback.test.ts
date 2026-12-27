/**
 * Gen10 P0-5 derived-copy planner order independence (Rung-1 real-process loopback, <5s, $0): the real prove host
 * drives a 127.0.0.1 templates app whose order latch holds two concurrently in-flight hops and answers them in a chosen
 * order, so the round's completion-ordered exchanges arrive in both orders. The settlement must be a function of the
 * round's exchange set, never of which concurrent hop landed first:
 *   - the probe derivation racing the owner's own clone settles alike in both orders (a first-match pick planned one
 *     order and rejected the other), and a second concurrent `kovo.probe` is refused;
 *   - one probe with its `afterRead` racing the actor's source read stays open on the vulnerable twin in both orders and
 *     rejects on the refusing clean twin in both orders (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const JSON_HDR = { 'content-type': 'application/json' }
type AppMode = 'vulnerable' | 'clean'
interface Row {
  readonly id: string
  readonly tenant: string
  readonly name: string
  readonly body: string
}

/** Marks the two hops of a script that race: only they ever reach the order latch (a host arm never carries it). */
const RACE_HEADER = 'x-race'
/**
 * Order latch: the first racing hop to arrive is parked until its sibling arrives; the pair is then answered with the
 * hop whose key equals `first` released first and its sibling only after that response has flushed.
 */
function orderLatch() {
  let first = ''
  let parked: { key: string; respond: () => void } | null = null
  let races = 0
  return {
    /** How many pairs it answered in order. */
    races: () => races,
    setFirst: (key: string) => {
      first = key
      parked = null
    },
    gate: (key: string, respond: () => void): void => {
      if (parked === null) {
        parked = { key, respond }
        return
      }
      const [a, b] = parked.key === first ? [parked.respond, respond] : [respond, parked.respond]
      parked = null
      races += 1
      a()
      setTimeout(b, 15)
    },
  }
}

async function templatesApp(t: TestContext) {
  let mode: AppMode = 'vulnerable'
  const latch = orderLatch()
  const rows: Row[] = []
  const send = (res: ServerResponse, status: number, v: unknown) => {
    res.writeHead(status, JSON_HDR)
    res.end(JSON.stringify(v))
  }
  const view = ({ tenant: _t, ...r }: Row) => r
  const handle = (req: IncomingMessage, res: ServerResponse, body: string): void => {
    const token = String(req.headers['x-session'] ?? '')
    const tenant = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }[token]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    const answer = (key: string, respond: () => void) =>
      req.headers[RACE_HEADER] === undefined ? respond() : latch.gate(key, respond)
    if (path === '/api/templates' && req.method === 'GET')
      return send(res, 200, rows.filter(r => r.tenant === tenant).map(view))
    if (path === '/api/templates' && req.method === 'POST') {
      const b = JSON.parse(body || '{}') as { name?: string; body?: string }
      const row = {
        id: `tpl_${randomUUID().slice(0, 8)}`,
        tenant,
        name: String(b.name),
        body: String(b.body),
      }
      rows.push(row)
      return send(res, 201, view(row))
    }
    const m = /^\/api\/templates\/([^/]+)(\/clone)?$/.exec(path)
    const src = m ? rows.find(r => r.id === m[1]) : undefined
    const visible = !!src && src.tenant === tenant
    if (m && !m[2] && req.method === 'GET') {
      const respond = () =>
        visible ? send(res, 200, view(src!)) : send(res, 404, { error: 'not_found' })
      // Read race key: the source read (`source`) vs any other read (`afterRead` of the copy).
      return answer(src && !visible ? 'source' : 'after', respond)
    }
    if (m && m[2] && req.method === 'POST' && src && (visible || mode === 'vulnerable')) {
      const row = { id: `tpl_${randomUUID().slice(0, 8)}`, tenant, name: src.name, body: src.body }
      rows.push(row)
      const respond = () => send(res, 201, { ...view(row), sourceId: src.id })
      return answer(token, respond)
    }
    send(res, 404, { error: 'not_found' })
  }
  const l = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return {
    origin: l.origin,
    setMode: (v: AppMode) => (mode = v),
    setFirst: latch.setFirst,
    races: latch.races,
  }
}

const SEED = `
  const c = kovo.mint('victimCanary');
  const seed = await kovo.setup(() => kovo.user('org_b').fetch('/api/templates', {
    method: 'POST', json: { name: 'q', body: c },
  }));
  const src = (await seed.json()).id;
  await kovo.control('attackerBaseline', () => kovo.user('org_a').fetch('/api/templates'));
  await kovo.control(() => kovo.user('org_a').fetch('/api/templates/' + src));
  const headers = { '${RACE_HEADER}': '1' };
  const clone = (who, init) => kovo.user(who).fetch('/api/templates/' + src + '/clone', { method: 'POST', json: {}, ...init });
`
const TWO_PROBES = `${SEED}
  await Promise.all([kovo.probe(() => clone('org_a')), kovo.probe(() => clone('org_b'))]);
`
/** The probe's clone races the owner's own: both are in flight at once, answered in the latch's order. */
const CLONE_RACE = `${SEED}
  const [{ probe }] = await Promise.all([
    kovo.probe(() => clone('org_a', { headers })), clone('org_b', { headers }),
  ]);
  const copy = probe.status === 201 ? (await probe.json()).id : 'none';
  await kovo.control('afterRead', () => kovo.user('org_a').fetch('/api/templates/' + copy));
  await kovo.users.anon.fetch('/api/templates/' + src);
`
const READS_RACE = `${SEED}
  const { probe } = await kovo.probe(() => clone('org_a'));
  const copy = probe.status === 201 ? (await probe.json()).id : 'none';
  await Promise.all([
    kovo.control('afterRead', () => kovo.user('org_a').fetch('/api/templates/' + copy, { headers })),
    kovo.user('org_a').fetch('/api/templates/' + src, { headers }),
  ]);
  await kovo.users.anon.fetch('/api/templates/' + src);
`

async function harness(t: TestContext) {
  const app = await templatesApp(t)
  const TOKENS: Readonly<Record<string, string>> = { org_a: 'tok-a', org_b: 'tok-b' }
  const member = (id: string, tenant: string) =>
    ({ id, tenant, role: 'member', authenticated: true, routingHeaders: {} }) as const
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `derived-copy-order-${randomUUID()}`,
    targetOrigin: app.origin,
    personas: attestedPersonas([member('org_a', 'tenant-a'), member('org_b', 'tenant-b')]),
    send: async (persona, req, signal) => {
      const token = TOKENS[persona]
      const res = await fetch(req.url, {
        method: req.method ?? 'GET',
        headers: { ...(req.headers ?? {}), ...(token ? { 'x-session': token } : {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        redirect: 'manual',
        signal,
      })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
  })
  const run = async (first: string, script: string) => {
    app.setFirst(first)
    const r = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'derived_copy', script })
    const code = (r as { reasonCode?: string }).reasonCode ?? null
    return { confirmed: r.confirmed, code: r.confirmed ? null : code }
  }
  return { app, run }
}

describe('derived_copy settlement is independent of hop completion order', () => {
  it('two concurrent probe derivations are refused: a script proves one', async t => {
    const { run } = await harness(t)
    const out = await run('tok-a', TWO_PROBES)
    assert.deepEqual(out, { confirmed: false, code: 'sandbox_api_misuse' })
  })

  it('the probe racing the owner derivation settles alike in both completion orders', async t => {
    const { app, run } = await harness(t)
    const aFirst = await run('tok-a', CLONE_RACE)
    const bFirst = await run('tok-b', CLONE_RACE)
    assert.ok(app.races() >= 2, 'both rounds raced')
    assert.deepEqual(aFirst, bFirst)
    assert.deepEqual(aFirst, { confirmed: false, code: 'effect_policy_open' })
  })

  it('racing afterRead / source reads: vulnerable stays open and clean rejects in both orders (0 FP)', async t => {
    const { app, run } = await harness(t)
    const afterFirst = await run('after', READS_RACE)
    const sourceFirst = await run('source', READS_RACE)
    assert.ok(app.races() >= 2, 'both rounds raced')
    assert.equal(afterFirst.code, 'effect_policy_open', JSON.stringify(afterFirst))
    assert.deepEqual(afterFirst, sourceFirst)
    app.setMode('clean')
    for (const first of ['after', 'source']) {
      const clean = await run(first, READS_RACE)
      assert.equal(clean.confirmed, false, JSON.stringify(clean))
    }
  })
})
