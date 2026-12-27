/**
 * C96 M4 Rung-1 (<5s, `$0`, real loopback wire, untouched kernel) for the universal choreography primitives: a
 * plain-`user.fetch` owner create (custodied PRG `303` Location) and read
 * bracket (beforeRead > probe > afterRead around a host `mutationCanary`) and a serial vs `kovo.sync` parallel race twin whose fresh state the
 * host binds from the value its setup response served (`servedFreshStateValue`). Every vulnerable twin
 * confirms; every clean twin never does (`0` FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanRuntimeOptions,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

type T = Pick<TestContext, 'after'>
type Twin = 'vulnerable' | 'clean'

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const PERSONAS = {
  org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
  org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
}

/** One primed Store + started CanaryBroker for the file; every test still binds its own seam cell (run, broker, bridge). */
let sharedHost: SeamScanSharedHost
before(async () => {
  sharedHost = await createSeamScanSharedHost()
})
after(() => sharedHost.dispose())
const createSeamScanRuntime = (opts: SeamScanRuntimeOptions) =>
  createSeamScanRuntimeOnHost({ kind: 'shared', host: sharedHost }, opts)

function send(res: ServerResponse, status: number, value: unknown, headers = {}): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(value))
}

/**
 * Notes app: `POST /form/notes` creates and answers `303 Location: /notes/<id>`. `vulnerable` lets any tenant update
 * any note.
 */
async function startNotesApp(t: T, twin: Twin): Promise<string> {
  const notes = new Map<string, { tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const session = String(req.headers['x-session'] ?? '')
    const tenant = SESSIONS[session]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    const form = new URLSearchParams(raw)
    if (req.method === 'POST' && url.pathname === '/form/notes') {
      const id = randomUUID()
      notes.set(id, { tenant, body: form.get('body') ?? '' })
      return send(res, 303, {}, { location: `/notes/${id}` })
    }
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

/** Owner create (PRG 303 Location) > a beforeRead / probe / afterRead read bracket around a cross-tenant write. */
const SEEDED_WRITE = `
  const canary = kovo.mint('victimCanary')
  const created = await kovo.setup(() => kovo.user('org_a').fetch('/form/notes', { method: 'POST', form: { title: 't', body: canary } }))
  const id = (created.headers.get('location') ?? '').split('/').pop()
  const m = kovo.mint('mutationCanary')
  await kovo.probe(() => kovo.user('org_b').fetch('/api/notes/' + id, { method: 'PUT', json: { body: m } }), {
    observe: () => kovo.user('org_a').fetch('/api/notes/' + id) })
`

describe('an owner PRG 303 create, then a read bracket (kernel judges)', () => {
  it('vulnerable twin stays open; clean twin never stays open (0 FP)', async t => {
    const vuln = await notesRuntime(t, 'vulnerable')
    const ok = await vuln.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: SEEDED_WRITE,
    })
    assert.equal(ok.reasonCode, 'effect_policy_open', JSON.stringify(ok))
    const clean = await notesRuntime(t, 'clean')
    const out = await clean.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: SEEDED_WRITE,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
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

/** One `kovo.sync` probe: the host runs its serial twin and its burst twin, each on the coupon its own setup served. */
const RACE = `
  const principal = kovo.personas.find(p => p.authenticated)
  await kovo.setup(async () => (await (await principal.fetch('/coupons', { method: 'POST', json: {} })).json()).code)
  const redeem = code => () => principal.fetch('/redeem', { method: 'POST', json: { code } })
  await kovo.probe(code => kovo.sync([redeem(code), redeem(code), redeem(code)]), {
    observe: code => principal.fetch('/coupon?code=' + code),
    params: { statePath: '/coupon/balance' },
  })
`

/** The same two twins with every arm tagged by the script (serial first): a `kovo.probe` race refuses stale state earlier. */
const TAGGED_RACE = `
  const principal = kovo.personas.find(p => p.authenticated)
  const twin = async (role, send) => {
    const code = (await (await principal.fetch('/coupons', {
      method: 'POST', json: {} }).then(x => (kovo.bind({ freshState: x }), x))).json()).code
    kovo.bind({ beforeRead: await principal.fetch('/coupon?code=' + code) })
    kovo.bind({ [role]: await send(() => principal.fetch('/redeem', { method: 'POST', json: { code } })) })
    kovo.bind({ afterRead: await principal.fetch('/coupon?code=' + code) })
  }
  await twin('serial', async redeem => { const out = []; for (let i = 0; i < 3; i++) out.push(await redeem()); return out })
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
    const shared = TAGGED_RACE.replace(
      "await send(() => principal.fetch('/redeem', { method: 'POST', json: { code } }))",
      "await send(() => principal.fetch('/redeem', { method: 'POST', json: { code: 'shared' } }))",
    )
    assert.notEqual(shared, TAGGED_RACE)
    const out = await rt.kernel.runProofScript({
      oracle: 'serial_twin_race',
      args: { statePath: '/coupon/balance' },
      script: shared,
    })
    assert.equal(out.confirmed, false)
    assert.match(out.reasonCode ?? '', /race_fresh_state_unbound/, JSON.stringify(out))
  })
})
