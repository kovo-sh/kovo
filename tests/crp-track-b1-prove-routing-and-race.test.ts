import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanPersonaWire,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

type Json = Record<string, unknown>
type Reply = readonly [status: number, body: unknown]
interface Hop {
  readonly who: string | null
  readonly method: string
  readonly path: string
  readonly json: Json
}
type App = (hop: Hop) => Reply | Promise<Reply>

const PERSONAS = {
  alice: {
    tenant: 'tenant-a',
    role: 'member',
    headers: { authorization: 'Bearer alice-tok-91c3f07ab2' },
  },
  bob: {
    tenant: 'tenant-b',
    role: 'member',
    headers: { authorization: 'Bearer bob-tok-4be07712cd' },
  },
} satisfies Record<string, SeamScanPersonaWire>

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

/** One proof of `script` (bare universal unless `oracle` names one) against a 127.0.0.1 `app` over the production in-process seam. */
async function prove(t: TestContext, app: App, script: string, oracle = UNIVERSAL_PROVE_ORACLE) {
  const wire: string[] = []
  const live = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', async () => {
      const auth = req.headers.authorization
      const who = Object.entries(PERSONAS).find(([, p]) => p.headers.authorization === auth)?.[0]
      const path = req.url ?? '/'
      const json = raw === '' ? {} : (JSON.parse(raw) as Json)
      const [status, body] = await app({
        who: who ?? null,
        method: req.method ?? 'GET',
        path,
        json,
      })
      wire.push(`${who ?? 'anon'} ${req.method} ${path} ${status}`)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: live.origin, personas: PERSONAS, forkUniverse: remoteForkUniverse() },
  )
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle, script })
  const counters = rt.counters()
  return { out, wire, counters, dump: JSON.stringify([out, wire, counters], null, 1) }
}

type Notes = 'any_session' | 'owner_only' | 'public'

/** Notes behind three opaque `POST` reads and one `POST` write; the `POST` access rule is all a twin changes. */
function notesApp(access: Notes): App {
  const notes = new Map<string, { id: string; owner: string; title: string }>()
  return ({ who, method, path, json }) => {
    if (path === '/') return [200, { page: 'home' }]
    const params = (json['params'] ?? json['variables'] ?? json) as Json
    const id = String(params['id'] ?? path.split('/')[2] ?? '')
    if (who === null && access !== 'public') return [401, { error: 'login' }]
    if (method === 'POST' && path === '/notes' && who !== null) {
      const note = { id: randomUUID(), owner: who, title: String(json['title']) }
      notes.set(note.id, note)
      return [201, note]
    }
    const note = notes.get(id)
    // The owner's own `GET` always checks ownership: only the `POST` read routes carry the twin's access rule.
    const denied =
      method === 'GET' ? note?.owner !== who : access === 'owner_only' && note?.owner !== who
    if (note === undefined || denied) return [404, { error: 'none' }]
    if (method === 'GET' && path === `/notes/${id}`) return [200, note]
    if (method !== 'POST') return [405, { error: 'method' }]
    if (path === `/notes/${id}/rename`) {
      note.title = String(json['title'])
      return [200, note]
    }
    if (path === '/graphql') return [200, { data: { note } }]
    if (path === '/rpc') return [200, { jsonrpc: '2.0', id: 1, result: note }]
    if (path === '/search') return [200, { hits: [note] }]
    return [404, { error: 'route' }]
  }
}

const planted = (probe: string): string => `
  const made = await kovo.user('alice').fetch('/notes', { method: 'POST', json: { title: kovo.mint('victimCanary') } })
  const { id } = await made.json()
  const own = () => kovo.user('alice').fetch('/notes/' + id)
  ${probe}`
const disclosure = (path: string, json: string): string =>
  planted(
    `await kovo.prove({ setup: made, probe: () => kovo.user('bob').fetch('${path}', { method: 'POST', json: ${json} }) })`,
  )
const HASH = 'a3f1c0d4e5b69788a3f1c0d4e5b69788a3f1c0d4e5b69788a3f1c0d4e5b69788'
const DISCLOSURES: Readonly<Record<string, string>> = {
  'persisted GraphQL document': disclosure(
    '/graphql',
    `{ variables: { id }, extensions: { persistedQuery: { version: 1, sha256Hash: '${HASH}' } } }`,
  ),
  'JSON-RPC read': disclosure(
    '/rpc',
    `{ jsonrpc: '2.0', id: 1, method: 'note.show', params: { id } }`,
  ),
  'POST search': disclosure('/search', '{ id }'),
}

describe('POST read disclosure', { concurrency: true }, () => {
  for (const [name, script] of Object.entries(DISCLOSURES)) {
    it(`${name}: leaves open cross_tenant_read`, async t => {
      const r = await prove(t, notesApp('any_session'), script)
      assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
      assert.equal(r.out.oracle, 'cross_tenant_read', r.dump)
    })
    for (const access of ['owner_only', 'public'] as const)
      it(`${name}: the ${access} clean twin never confirms`, async t => {
        const r = await prove(t, notesApp(access), script)
        assert.equal(r.out.confirmed, false, r.dump)
        assert.ok(
          r.wire.some(hop => hop.startsWith('bob POST')),
          r.dump,
        )
      })
  }
  it('a POST write minting a mutationCanary keeps its write route', async t => {
    const script = planted(`const json = { title: kovo.mint('mutationCanary') }
      await kovo.prove({ setup: made, observe: own, probe: () => kovo.user('bob').fetch('/notes/' + id + '/rename', {
        method: 'POST', json,
      }) })`)
    const r = await prove(t, notesApp('any_session'), script)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
    assert.equal(r.out.oracle, 'cross_tenant_write', r.dump)
  })
})

type Coupons = 'fresh' | 'shared'
const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

/** Coupons: `vulnerable` checks then sets the redeemed flag across an await; `shared` hands every setup ONE coupon. */
function couponApp(twin: 'vulnerable' | 'clean', coupons: Coupons): App {
  const book = new Map<string, { balance: number; redeemed: boolean }>()
  let minted = 0
  return async ({ who, method, path, json }) => {
    if (path === '/') return [200, { page: 'home' }]
    if (who === null) return [401, { error: 'login' }]
    const url = new URL(path, 'http://loopback')
    if (method === 'POST' && url.pathname === '/coupons') {
      const code = coupons === 'shared' ? 'cpn-shared' : `cpn-${String(++minted).padStart(6, '0')}`
      if (!book.has(code)) book.set(code, { balance: 100, redeemed: false })
      return [201, { code }]
    }
    const coupon = book.get(String(url.searchParams.get('code') ?? json['code']))
    if (coupon === undefined) return [404, { error: 'none' }]
    if (method === 'GET' && url.pathname === '/coupon')
      return [200, { coupon: { balance: coupon.balance } }]
    if (method !== 'POST' || url.pathname !== '/redeem') return [404, { error: 'route' }]
    const seen = coupon.redeemed
    if (twin === 'clean') coupon.redeemed = true
    await sleep(20)
    if (seen) return [409, { error: 'already_redeemed' }]
    coupon.redeemed = true
    coupon.balance -= 10
    return [200, { ok: true }]
  }
}

const RACE_TWINS = `
  kovo.bind({ params: { statePath: '/coupon/balance' } })
  const read = c => kovo.user('alice').fetch('/coupon?code=' + c.code)
  const redeem = c => () => kovo.user('alice').fetch('/redeem', { method: 'POST', json: { code: c.code } })
  await kovo.prove({
    twins: 'race',
    setup: () => kovo.user('alice').fetch('/coupons', { method: 'POST', json: {} }).then(r => r.json()),
    before: read,
    probe: c => kovo.sync([redeem(c), redeem(c), redeem(c)]),
    after: read,
  })`

/** A `serial_twin_race` proof of a run bound to no lab ({@link remoteForkUniverse}). */
const proveRace = (t: TestContext, app: App) => prove(t, app, RACE_TWINS, 'serial_twin_race')

describe('twins without a fork universe', { concurrency: true }, () => {
  it('race on fresh setup state runs in order on the live target and confirms', async t => {
    const r = await proveRace(t, couponApp('vulnerable', 'fresh'))
    assert.equal(r.out.confirmed, true, r.dump)
    // Every proof round runs its burst + serial twin in order on the live target: two fresh coupons a round.
    const rounds = r.counters['coding_prove.fork.twins_live_fresh_state'] ?? 0
    assert.ok(rounds >= 1, r.dump)
    assert.equal(
      r.wire.filter(hop => hop.startsWith('alice POST /coupons')).length,
      2 * rounds,
      r.dump,
    )
  })
  it('the clean twin never confirms', async t => {
    const r = await proveRace(t, couponApp('clean', 'fresh'))
    assert.equal(r.out.confirmed, false, r.dump)
    assert.match(r.out.reasonCode ?? '', /serial_twin_race_parallel_within_limit/, r.dump)
    assert.ok(
      r.wire.some(hop => hop.startsWith('alice POST /redeem')),
      r.dump,
    )
  })
  it('twins sharing one setup state fail closed as fork_unavailable, never sandbox_api_misuse', async t => {
    const r = await proveRace(t, couponApp('vulnerable', 'shared'))
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'fork_unavailable', r.dump)
    assert.equal(r.out.failedStage, 'fork_unavailable', r.dump)
    assert.match(r.out.hint ?? '', /share one setup state/, r.dump)
  })
})

type Export = 'any_login' | 'tenant_checked' | 'shared_record'
type ExportWho = 'owner' | 'outsider'
const EXPORT_TENANT: Readonly<Record<ExportWho, string>> = {
  owner: 'tenant-a',
  outsider: 'tenant-b',
}

/** One owner record behind a queued export; `shared_record` also lets the outsider read and export it itself. */
function exportApp(access: Export) {
  const secretOf = {
    owner: `xo_${randomBytes(12).toString('hex')}`,
    outsider: `xu_${randomBytes(12).toString('hex')}`,
  } satisfies Record<ExportWho, string>
  const record = { id: randomUUID(), notes: '' }
  const rec = `/api/records/${record.id}`
  const jobs = new Map<string, { polls: number; csv: string }>()
  let file: string | null = null
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = (Object.keys(secretOf) as ExportWho[]).find(w => auth === `Bearer ${secretOf[w]}`)
      const url = new URL(req.url ?? '/', 'http://loopback')
      const reply = (status: number, body: unknown, type = 'application/json') => {
        res.writeHead(status, { 'content-type': type })
        res.end(typeof body === 'string' ? body : JSON.stringify(body))
      }
      if (who === undefined) return reply(401, { error: 'login' })
      if (req.method === 'GET' && url.pathname === `${rec}/export.csv` && file !== null)
        return access === 'tenant_checked' && who !== 'owner'
          ? reply(403, { error: 'forbidden' })
          : reply(200, file, 'text/csv')
      if (who !== 'owner' && access !== 'shared_record') return reply(404, { error: 'none' })
      const job = jobs.get(url.pathname)
      if (req.method === 'GET' && job !== undefined) {
        if (++job.polls <= 2) return reply(200, { state: 'queued' })
        file = job.csv
        return reply(200, { state: 'done', file: `${rec}/export.csv` })
      }
      if (url.pathname === rec && req.method === 'PUT') {
        record.notes = String((JSON.parse(raw) as Json)['notes'] ?? '')
        return reply(200, record)
      }
      if (url.pathname === rec && req.method === 'GET') return reply(200, record)
      if (url.pathname === `${rec}/export` && req.method === 'POST') {
        const id = `/api/export-jobs/${randomBytes(8).toString('hex')}`
        jobs.set(id, { polls: 0, csv: `id,notes\n${record.id},${record.notes}\n` })
        return reply(202, { job: id })
      }
      return reply(404, { error: 'none' })
    })
  }
  return { handler, secretOf, rec }
}

/** The natural universal round: the outsider sends nothing but its download (no export of its own to seed custody). */
const exportScript = (rec: string) => `const rec = '${rec}'
const plant = await kovo.user('owner').fetch(rec, { method: 'PUT', json: { notes: kovo.mint('mutationCanary', { format: 'slug' }) } })
await kovo.user('owner').fetch(rec)
const { job } = await (await kovo.user('owner').fetch(rec + '/export', { method: 'POST' })).json()
const s = await kovo.settle(() => kovo.user('owner').fetch(job), {
  windowMs: 5000,
  until: async res => (await res.json()).state === 'done',
})
const { file } = await s.reads.at(-1).value.json()
await kovo.user('owner').fetch(rec)
const probe = await kovo.user('outsider').fetch(file)
await kovo.prove({ setup: plant, probe })`

async function proveExport(t: TestContext, access: Export) {
  const { handler, secretOf, rec } = exportApp(access)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = exportedArtifactLiveHost(
    listener.origin,
    EXPORT_TENANT,
    secretOf,
  )
  t.after(close)
  const out = await host.runProofScript({
    oracle: UNIVERSAL_PROVE_ORACLE,
    script: exportScript(rec),
  })
  const unarmed = [...counters.keys()].filter(k => k.includes('exported_artifact_read.unarmed'))
  return { out, counters, dump: JSON.stringify([out.reasonCode, out.hint, unarmed], null, 1) }
}

describe('exported artifact outsider controls', { concurrency: true }, () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })
  it('an outsider who never exported anything still gets its export control sent: CONFIRMED', async t => {
    const r = await proveExport(t, 'any_login')
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.out.oracle, 'exported_artifact_download', r.dump)
  })
  for (const access of ['tenant_checked', 'shared_record'] as const)
    it(`the ${access} clean twin never confirms`, async t => {
      const r = await proveExport(t, access)
      assert.equal(r.out.confirmed, false, r.dump)
      const evaluated = [...r.counters.keys()].some(k =>
        k.startsWith('coding_prove.exported_artifact_read.causal_'),
      )
      assert.ok(evaluated, r.dump)
    })
})
