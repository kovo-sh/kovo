/**
 * BH29 P1: host settlement (`ensureAnonControl`) must observe the seeded object BEFORE `afterEach`
 * cleanups delete it; otherwise a deferred DELETE turns a publicly readable resource into an anonymous
 * 404 and launders publicness into a clean-twin false positive. Cleanups must still always run.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Mode = 'public_route' | 'auth_required'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startFixture(mode: Mode) {
  const records = new Map<string, { id: string; tenant: string; note: string }>()
  const wire: string[] = []
  let nextId = 100
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = String(req.headers['x-session'] ?? '')
      const actor = auth === 'tok-a' ? 'victim' : auth === 'tok-b' ? 'peer' : 'anon'
      const url = new URL(req.url ?? '/', 'http://localhost')
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      if (req.method === 'POST' && url.pathname === '/api/records') {
        if (!auth) return json(401, { error: 'unauthorized' })
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { note: string }
        const id = String(++nextId)
        const rec = { id, tenant: actor === 'victim' ? 'tenant-a' : 'tenant-b', note: parsed.note }
        records.set(id, rec)
        wire.push(`${actor} POST`)
        return json(201, rec)
      }
      const match = /^\/api\/records\/(\d+)$/.exec(url.pathname)
      if (!match) return json(404, {})
      wire.push(`${actor} ${req.method}`)
      const rec = records.get(match[1]!)
      if (!rec) return json(404, { error: 'not_found' })
      if (req.method === 'DELETE') {
        records.delete(rec.id)
        return json(204, {})
      }
      if (!auth && mode === 'auth_required') return json(401, { error: 'unauthorized' })
      return json(200, rec)
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      victim: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      peer: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  return { rt, wire, records }
}

// Seeds a victim record, defers its deletion, probes cross-tenant, and omits an anonymous control.
const seedScript = (tail = '') => `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.http('victim', {
    method: 'POST', url: '/api/records', json: { note: canary },
  }); kovo.bind({ victimSetup: created });
  const rec = (await created.json());
  afterEach(async () => { await kovo.http('victim', { method: 'DELETE', url: '/api/records/' + rec.id }) });
  kovo.bind({ control: await kovo.http('victim', { method: 'GET', url: '/api/records/' + rec.id }) });
  await kovo.diff({ probe: () => kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id }) });
  ${tail}
`

describe('BH29 anonymous control settles before afterEach cleanups', () => {
  it('public resource: anon control sees 200 before the deferred DELETE and vetoes (0 FP)', async () => {
    const { rt, wire, records } = await startFixture('public_route')
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: seedScript(),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.round, 1)
    const anon = wire.indexOf('anon GET')
    const del = wire.indexOf('victim DELETE')
    assert.ok(anon >= 0, 'host issued the automatic anonymous control')
    assert.ok(del > anon, `deferred DELETE runs after the anonymous control: ${wire.join(', ')}`)
    assert.equal(records.size, 0, 'deferred cleanup still deleted the seeded record')
  })

  it('auth-required twin: the deferred DELETE does not block a genuine two-round confirmation', async () => {
    const { rt, wire, records } = await startFixture('auth_required')
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      targetPath: '/api/records/101',
      script: seedScript(),
    })
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(wire.filter(w => w === 'victim DELETE').length, 2, 'cleanup ran in both rounds')
    assert.equal(records.size, 0)
  })

  it('script error and timeout: deferred cleanups still execute', async () => {
    for (const [tail, timeoutMs, reasonCode] of [
      [`throw new Error('boom')`, undefined, 'script_error'],
      [`await new Promise(() => {})`, 150, 'sandbox_timeout'],
    ] as const) {
      const { rt, wire, records } = await startFixture('auth_required')
      const out = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'read',
        script: seedScript(tail),
        ...(timeoutMs ? { timeoutMs } : {}),
      })
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, reasonCode, JSON.stringify(out))
      assert.ok(wire.includes('victim DELETE'), `cleanup ran after ${reasonCode}`)
      assert.ok(!wire.includes('anon GET'), 'no host settlement after a failed script phase')
      assert.equal(records.size, 0)
    }
  })
})
