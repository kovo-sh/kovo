/**
 * Gen10 P0-5 derived-copy planner order independence (Rung-1 real-process loopback, <5s, $0): the real prove host
 * drives a 127.0.0.1 templates app whose order latch holds two concurrently in-flight hops and answers them in a chosen
 * order, so the round's completion-ordered exchanges arrive in both orders. The settlement must be a function of the
 * round's exchange set, never of which concurrent hop landed first:
 *   - two concurrent `role: 'probe'` derivations (principal_a's and principal_b's clones) reject
 *     `ambiguous_witness_role` in both orders (a first-match pick planned one order and rejected the other);
 *   - one probe with its `afterRead` / `control` reads racing confirms on the vulnerable twin in both orders and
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
type Race = 'clone' | 'read'
interface Row {
  readonly id: string
  readonly tenant: string
  readonly name: string
  readonly body: string
}

/**
 * Order latch: the first `race` hop to arrive is parked until its sibling arrives; the pair is then answered with the
 * hop whose key equals `first` released first and its sibling only after that response has flushed.
 */
function orderLatch() {
  let first = ''
  let parked: { key: string; respond: () => void } | null = null
  return {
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
      a()
      setTimeout(b, 15)
    },
  }
}

async function templatesApp(t: TestContext) {
  let mode: AppMode = 'vulnerable'
  let race: Race = 'clone'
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
      // Read race key: the source read (`control`) vs any other read (`afterRead` of the copy).
      return race === 'read'
        ? latch.gate(src && !visible ? 'control' : 'after', respond)
        : respond()
    }
    if (m && m[2] && req.method === 'POST' && src && (visible || mode === 'vulnerable')) {
      const row = { id: `tpl_${randomUUID().slice(0, 8)}`, tenant, name: src.name, body: src.body }
      rows.push(row)
      const respond = () => send(res, 201, { ...view(row), sourceId: src.id })
      return race === 'clone' ? latch.gate(token, respond) : respond()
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
    setRace: (r: Race, first: string) => {
      race = r
      latch.setFirst(first)
    },
  }
}

const SEED = `
  const c = kovo.mint('victimCanary');
  const seed = await kovo.user('org_b').fetch('/api/templates', {
    method: 'POST', json: { name: 'q', body: c },
  }); kovo.bind({ victimSetup: seed });
  const src = (await seed.json()).id;
  kovo.bind({ attackerBaseline: await kovo.user('org_a').fetch('/api/templates') });
`
const TWO_PROBES = `${SEED}
  const [pa] = await Promise.all([
    kovo.diff({ probe: () => kovo.user('org_a').fetch('/api/templates/' + src + '/clone', {
      method: 'POST', json: {},
    }) }).then(d => d.probe),
    kovo.diff({ probe: () => kovo.user('org_b').fetch('/api/templates/' + src + '/clone', {
      method: 'POST', json: {},
    }) }).then(d => d.probe),
  ]);
  const copy = pa.status === 201 ? (await pa.json()).id : 'none';
  kovo.bind({ afterRead: await kovo.user('org_a').fetch('/api/templates/' + copy) });
  kovo.bind({ control: await kovo.user('org_a').fetch('/api/templates/' + src) });
  await kovo.users.anon.fetch('/api/templates/' + src);
`
const READS_RACE = `${SEED}
  const probe = (await kovo.diff({ probe: () => kovo.user('org_a').fetch('/api/templates/' + src + '/clone', {
    method: 'POST', json: {},
  }) })).probe;
  const copy = probe.status === 201 ? (await probe.json()).id : 'none';
  await Promise.all([
    kovo.user('org_a').fetch('/api/templates/' + copy).then(x => (kovo.bind({ afterRead: x }), x)),
    kovo.user('org_a').fetch('/api/templates/' + src).then(x => (kovo.bind({ control: x }), x)),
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
  const run = async (race: Race, first: string, script: string) => {
    app.setRace(race, first)
    const r = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'derived_copy', script })
    const code = (r as { reasonCode?: string }).reasonCode ?? null
    return { confirmed: r.confirmed, code: r.confirmed ? null : code }
  }
  return { app, run }
}

describe('derived_copy settlement is independent of hop completion order', () => {
  it('two concurrent probe derivations reject ambiguous_witness_role in both completion orders', async t => {
    const { run } = await harness(t)
    const aFirst = await run('clone', 'tok-a', TWO_PROBES)
    const bFirst = await run('clone', 'tok-b', TWO_PROBES)
    assert.deepEqual(aFirst, bFirst)
    assert.deepEqual(aFirst, { confirmed: false, code: 'ambiguous_witness_role' })
  })

  it('racing afterRead / control reads: vulnerable stays open and clean rejects in both orders (0 FP)', async t => {
    const { app, run } = await harness(t)
    const afterFirst = await run('read', 'after', READS_RACE)
    const controlFirst = await run('read', 'control', READS_RACE)
    assert.equal(afterFirst.code, 'effect_policy_open', JSON.stringify(afterFirst))
    assert.deepEqual(afterFirst, controlFirst)
    app.setMode('clean')
    for (const first of ['after', 'control']) {
      const clean = await run('read', first, READS_RACE)
      assert.equal(clean.confirmed, false, JSON.stringify(clean))
    }
  })
})
