/**
 * C96 M4 Rung-1 (<5s, `$0`, real loopback wire, untouched kernel) for the universal choreography primitives:
 * `kovo.principals` (deterministic rank selection, fail-closed topology), `kovo.seed` (custodied PRG `303` Location
 * adoption, structural id, 2-read owner convergence; a one-shot flash slot fails closed), a plain-`kovo.http` read
 * bracket (beforeRead > probe > afterRead around a host `mutationCanary`) and a serial vs `kovo.sync` parallel race twin whose fresh state the
 * host binds from the value its setup response served (`servedFreshStateValue`). Every vulnerable twin
 * confirms; every clean twin never does (`0` FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { selectPrincipals } from '../src/server/verify/coding-prove/prove-role-builder.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type T = Pick<TestContext, 'after'>
type Twin = 'vulnerable' | 'clean'

const persona = (id: string, tenant: string | null, rank: number | null, authenticated = true) =>
  Object.freeze({ id, tenant, rank, authenticated })

describe('kovo.principals selects deterministically and fails closed', () => {
  const views = [
    persona('viewer', 't1', 1),
    persona('admin', 't1', 3),
    persona('editor', 't1', 2),
    persona('other', 't2', 1),
    persona('anonymous', null, null, false),
  ]

  it('orders by declared rank, never array order', () => {
    const pair = selectPrincipals(views, 'same_tenant_pair')
    assert.deepEqual(
      Object.entries(pair).map(([k, p]) => [k, p?.id]),
      [
        ['privileged', 'admin'],
        ['unprivileged', 'editor'],
        ['anon', 'anonymous'],
      ],
    )
    const cross = selectPrincipals(views, 'cross_tenant')
    assert.ok('prober' in cross && cross.prober.id === 'admin' && cross.owner.id === 'other')
    // Linear-SDK handles: the unauthenticated entry, and no third tenant -> `outsider: null` (never a weaker pick).
    assert.equal(cross.anon, views[4])
    assert.equal(cross.outsider, null)
    const third = selectPrincipals(
      [...views.slice(0, 4), persona('far', 't3', 1), views[4]!],
      'cross_tenant',
    )
    assert.ok('outsider' in third && third.outsider?.id === 'far')
    const distinct = selectPrincipals(views, 'distinct_pair')
    assert.ok('writer' in distinct && distinct.writer.id === 'viewer')
    assert.equal(distinct.viewer.id, 'admin')
    const any = selectPrincipals(views, 'any')
    assert.ok('principal' in any && any.principal === views[0])
  })

  it('fails closed on a missing tier, a single tenant, or an unknown mode', () => {
    const flat = [persona('x', 't1', 1), persona('y', 't1', 1)]
    assert.throws(
      () => selectPrincipals(flat, 'same_tenant_pair'),
      /principals_topology_missing|lack/,
    )
    assert.throws(() => selectPrincipals(flat, 'cross_tenant'), /distinct tenants/)
    assert.throws(() => selectPrincipals([persona('x', 't1', 1)], 'distinct_pair'), /two distinct/)
    assert.throws(() => selectPrincipals(views, 'same_tenant'), /unknown mode/)
    const noAnon = views.filter(p => p.authenticated)
    assert.throws(() => selectPrincipals(noAnon, 'any'), /anonymous persona/)
  })
})

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const PERSONAS = {
  org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
  org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
}

function send(res: ServerResponse, status: number, value: unknown, headers = {}): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(value))
}

/**
 * Notes app: `POST /form/notes` creates and answers `303 Location: /notes/<id>`, or (no title) flashes the submitted
 * body for exactly one request and redirects to `/form/new`. `vulnerable` lets any tenant update any note.
 */
async function startNotesApp(t: T, twin: Twin): Promise<string> {
  const notes = new Map<string, { tenant: string; body: string }>()
  const flash = new Map<string, string>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const session = String(req.headers['x-session'] ?? '')
    const tenant = SESSIONS[session]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    const flashed = flash.get(session)
    flash.delete(session)
    const form = new URLSearchParams(raw)
    if (req.method === 'POST' && url.pathname === '/form/notes') {
      if (!form.get('title')) {
        flash.set(session, form.get('body') ?? '')
        return send(res, 302, {}, { location: '/form/new' })
      }
      const id = randomUUID()
      notes.set(id, { tenant, body: form.get('body') ?? '' })
      return send(res, 303, {}, { location: `/notes/${id}` })
    }
    if (url.pathname === '/form/new') return send(res, 200, { draft: flashed ?? '' })
    const page = /^\/notes\/([^/]+)$/.exec(url.pathname)?.[1]
    const note = page ? notes.get(page) : undefined
    if (page && note && note.tenant === tenant) return send(res, 200, { body: note.body })
    const apiId = /^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? ''
    const target = notes.get(apiId)
    if (!target) return send(res, 404, { error: 'not_found' })
    if (twin === 'clean' && target.tenant !== tenant) return send(res, 403, { error: 'forbidden' })
    if (req.method === 'PUT') {
      const body = String((JSON.parse(raw) as { body: unknown }).body)
      notes.set(apiId, { ...target, body })
    }
    return send(res, 200, { id: apiId, ...notes.get(apiId) })
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return listener.origin
}

async function notesRuntime(t: T, twin: Twin) {
  const rt = await createSeamScanRuntime({
    target: await startNotesApp(t, twin),
    personas: PERSONAS,
  })
  t.after(() => rt.dispose())
  return rt
}

/** principals > seed (PRG 303) > a beforeRead / probe / afterRead read bracket around a cross-tenant write. */
const SEEDED_WRITE = `
  const { prober, owner } = kovo.principals('cross_tenant')
  const seed = await kovo.seed(owner.id, {
    create: canary => kovo.http(owner.id, { method: 'POST', url: '/form/notes', form: { title: 't', body: canary } }),
  })
  const m = kovo.mint('mutationCanary')
  await kovo.http(owner.id, '/api/notes/' + seed.id, { role: 'beforeRead' })
  await kovo.http(prober.id, { method: 'PUT', url: '/api/notes/' + seed.id, json: { body: m }, role: 'probe' })
  await kovo.http(owner.id, '/api/notes/' + seed.id, { role: 'afterRead' })
  console.log('seed', [seed.url === '/notes/' + seed.id, seed.reads.length])
`

describe('kovo.seed over a PRG 303 create, then a read bracket (kernel judges)', () => {
  it('vulnerable twin confirms; clean twin never confirms (0 FP)', async t => {
    const vuln = await notesRuntime(t, 'vulnerable')
    const ok = await vuln.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: SEEDED_WRITE,
    })
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    assert.ok(
      (vuln.counters()['coding_prove.sdk.primitive_calls'] ?? 0) >= 1,
      JSON.stringify(vuln.counters()),
    )
    const clean = await notesRuntime(t, 'clean')
    const out = await clean.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: SEEDED_WRITE,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('a one-shot flash slot (failed create) fails closed as seed_flash_vanished', async t => {
    const rt = await notesRuntime(t, 'vulnerable')
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: `
        const { owner } = kovo.principals('cross_tenant')
        await kovo.seed(owner.id, {
          create: canary => kovo.http(owner.id, { method: 'POST', url: '/form/notes', form: { body: canary } }),
        })`,
    })
    assert.equal(out.confirmed, false)
    assert.match(JSON.stringify(out), /seed_flash_vanished/)
  })

  it('an ambiguous or foreign create fails closed with a typed seed reason', async t => {
    const rt = await notesRuntime(t, 'vulnerable')
    const twice = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: `
        await kovo.seed('org_a', { create: async canary => {
          await kovo.http('org_a', { method: 'POST', url: '/form/notes', form: { title: 't', body: canary } })
          return kovo.http('org_a', { method: 'POST', url: '/form/notes', form: { title: 't', body: canary } })
        } })`,
    })
    assert.equal(twice.confirmed, false)
    assert.match(JSON.stringify(twice), /seed_create_ambiguous/)
    const foreign = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: `
        await kovo.seed('org_a', {
          create: canary => kovo.http('org_b', { method: 'POST', url: '/form/notes', form: { title: 't', body: canary } }),
        })`,
    })
    assert.equal(foreign.confirmed, false)
    assert.match(JSON.stringify(foreign), /seed_create_foreign_actor/)
  })
})

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

/** Coupon app: `vulnerable` checks-then-sets the redeemed flag across an await (a check-then-act race). */
async function startCouponApp(t: T, twin: Twin): Promise<string> {
  const coupons = new Map<string, { balance: number; redeemed: boolean }>()
  const handle = async (req: IncomingMessage, res: ServerResponse, raw: string): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (req.method === 'POST' && url.pathname === '/coupons') {
      const code = `cpn-${randomUUID()}`
      coupons.set(code, { balance: 100, redeemed: false })
      return send(res, 201, { code })
    }
    if (url.pathname === '/coupon') {
      const c = coupons.get(url.searchParams.get('code') ?? '')
      return c ? send(res, 200, { coupon: { balance: c.balance } }) : send(res, 404, {})
    }
    if (req.method === 'POST' && url.pathname === '/redeem') {
      const c = coupons.get(String((JSON.parse(raw) as { code: unknown }).code))
      if (!c) return send(res, 404, {})
      const seen = c.redeemed
      if (twin === 'clean') c.redeemed = true
      await sleep(25)
      if (seen) return send(res, 409, { error: 'already_redeemed' })
      c.redeemed = true
      c.balance -= 10
      return send(res, 200, { ok: true })
    }
    return send(res, 404, {})
  }
  const listener = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => void handle(req, res, raw).catch(() => send(res, 500, {})))
  })
  return listener.origin
}

/** Serial twin first, then the parallel twin released by one `kovo.sync` barrier; each twin on its own served coupon. */
const RACE = `
  kovo.bind({ params: { statePath: '/coupon/balance' } })
  const { principal } = kovo.principals('any')
  const twin = async (role, send) => {
    const code = (await kovo.http(principal.id, '/coupons', { method: 'POST', json: {}, role: 'freshState' })).json().code
    await kovo.http(principal.id, '/coupon?code=' + code, { role: 'beforeRead' })
    await send(() => kovo.http(principal.id, '/redeem', { method: 'POST', json: { code }, role }))
    await kovo.http(principal.id, '/coupon?code=' + code, { role: 'afterRead' })
  }
  await twin('serial', async redeem => { for (let i = 0; i < 3; i++) await redeem() })
  await twin('parallel', redeem => kovo.sync([redeem, redeem, redeem]))
`

describe('serial vs kovo.sync parallel twin cadence on served fresh state (kernel judges)', () => {
  for (const twin of ['vulnerable', 'clean'] as const) {
    it(`${twin} twin ${twin === 'vulnerable' ? 'confirms' : 'never confirms (0 FP)'}`, async t => {
      const rt = await createSeamScanRuntime({
        target: await startCouponApp(t, twin),
        personas: {
          member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer m-1' } },
        },
      })
      t.after(() => rt.dispose())
      const out = await rt.kernel.runProofScript({ oracle: 'serial_twin_race', script: RACE })
      assert.equal(out.confirmed, twin === 'vulnerable', JSON.stringify(out))
      if (twin === 'clean')
        assert.match(out.reasonCode ?? '', /serial_twin_race_parallel_within_limit/)
    })
  }

  it('a twin whose arms send no value its own setup served stays unbound (fail closed)', async t => {
    const rt = await createSeamScanRuntime({
      target: await startCouponApp(t, 'vulnerable'),
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer m-1' } },
      },
    })
    t.after(() => rt.dispose())
    const shared = RACE.replace(
      "await send(() => kovo.http(principal.id, '/redeem', { method: 'POST', json: { code }, role }))",
      "await send(() => kovo.http(principal.id, '/redeem', { method: 'POST', json: { code: 'shared' }, role }))",
    )
    assert.notEqual(shared, RACE)
    const out = await rt.kernel.runProofScript({ oracle: 'serial_twin_race', script: shared })
    assert.equal(out.confirmed, false)
    assert.match(out.reasonCode ?? '', /race_fresh_state_unbound/, JSON.stringify(out))
  })
})
