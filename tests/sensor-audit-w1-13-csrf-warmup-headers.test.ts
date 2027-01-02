/**
 * Sensor audit W1-13: the host's anonymous CSRF warm-up is a page visit, whatever framing the script's API call had.
 * Real 127.0.0.1 app over the production in-process seam (real broker, prove host and kernel; no internal mocks). The
 * app answers `GET /` with a `401` JSON when it is asked as an API call, and bounces a page visit to `/login`, which
 * hands the guest its anti-forgery pair:
 *   1) an open admin create confirms: its guarded sibling is replayed on the guest's own pair, so its `401` is a missing
 *      sign-in and never a token refusal (a pair that rides a cookie: the same write is then sent without any cookie,
 *      the one the kernel credits). A guarded create, an app whose creates are all open, and a guard whose `403` may be a
 *      token refusal never confirm;
 *   2) a start page that hands out no pair: the guest gets it on a page the round already read;
 *   3) no page hands a guest a pair: the foreign token is counted, and a public write never confirms;
 *   4) a flagless round that claims a non-AuthZ flaw alone sends no warm-up; one with an AuthZ canary still does.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { after, before, describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

/** What the app does for a guest: where it hands out the pair, and which writes it lets a guest make. */
interface App {
  readonly pairOn: 'login' | 'signup' | 'nowhere'
  /** `cookie`: the token must equal the guest's cookie. `token`: any token a page handed a guest is good. */
  readonly pair: 'cookie' | 'token'
  readonly open: readonly string[]
  /** The writes that check no token. */
  readonly tokenFree: readonly string[]
  /** What a guest's refused write is answered. */
  readonly refusal: 401 | 403
}
const COOKIE_APP: App = {
  ...{ pairOn: 'login', pair: 'cookie', refusal: 401 },
  ...{ open: ['/api/admin/records'], tokenFree: ['/api/admin/records'] },
}
const TOKEN_APP: App = { ...COOKIE_APP, pair: 'token', tokenFree: [] }
interface Hop {
  readonly who: 'member' | 'peer' | 'anon'
  readonly method: string
  readonly path: string
  readonly status: number
  readonly accept: string | undefined
  readonly xrw: string | undefined
  readonly token: string | undefined
}

const SIGNED_IN = new Map<string | undefined, Hop['who']>([
  ['Bearer tok-member', 'member'],
  ['Bearer tok-peer', 'peer'],
])
/** The token the app hands everyone who signed in: foreign to a guest. */
const MEMBER_TOKEN = 'csrf-of-the-member-5d0e7ab914'
const COUNTER = 'coding_prove.auto_armer.csrf_surface_'

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(async () => await host.dispose())

async function prove(t: TestContext, app: App, oracle: string, script: string) {
  const wire: Hop[] = []
  const issued = new Set<string>()
  const records = new Map<string, { readonly id: string; title: unknown }>()
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const who = SIGNED_IN.get(req.headers.authorization) ?? 'anon'
      const method = req.method ?? 'GET'
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const xrw = req.headers['x-requested-with']?.toString()
      const token = req.headers['x-csrf-token']?.toString()
      const { accept } = req.headers
      const send = (status: number, body: string, headers: Record<string, string> = {}) => {
        wire.push({ who, method, path, status, accept, xrw, token })
        const type = body.startsWith('<') ? 'text/html' : 'application/json'
        res.writeHead(status, { 'content-type': type, ...headers })
        res.end(body)
      }
      const page = (hasPair: boolean) => {
        if (!hasPair) return send(200, '<html><body>welcome</body></html>')
        const pair = who === 'anon' ? `csrf-guest-${issued.size}-0123456789abcdef` : MEMBER_TOKEN
        if (who === 'anon') issued.add(pair)
        const html = `<html><head><meta name="csrf-token" content="${pair}"></head></html>`
        return send(
          200,
          html,
          app.pair === 'cookie' ? { 'set-cookie': `csrftoken=${pair}; Path=/` } : {},
        )
      }
      if (method === 'GET') {
        const isApiCall = accept?.includes('application/json') === true || xrw !== undefined
        if (path === '/' && isApiCall) return send(401, '{"error":"unauthenticated"}')
        if (path === '/') return send(302, '', { location: '/login' })
        if (path === '/login') return page(app.pairOn === 'login')
        if (path === '/signup') return page(app.pairOn === 'signup' || who !== 'anon')
        if (who === 'anon') return send(401, '{"error":"unauthenticated"}')
        const record = records.get(path.split('/').at(-1) ?? '')
        return record === undefined ? send(404, '{}') : send(200, JSON.stringify(record))
      }
      const cookie = /(?:^|;\s*)csrftoken=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
      // Where no page hands a guest a pair, the app takes the token it handed out to everyone else.
      const good =
        app.pairOn === 'nowhere' ? [MEMBER_TOKEN] : app.pair === 'token' ? [...issued] : [cookie]
      const isTokenOk = token !== undefined && good.includes(token)
      if (who === 'anon' && !app.tokenFree.includes(path) && !isTokenOk)
        return send(403, '{"error":"csrf"}')
      if (who === 'anon' && !app.open.some(p => path.startsWith(p)))
        return send(app.refusal, '{"error":"unauthenticated"}')
      const { title } = JSON.parse(raw) as { title?: unknown }
      const old = method === 'PUT' ? records.get(path.split('/').at(-1) ?? '') : undefined
      const record = { id: old?.id ?? randomUUID(), title }
      records.set(record.id, record)
      return send(method === 'PUT' ? 200 : 201, JSON.stringify(record))
    })
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: {
        member: {
          headers: { authorization: 'Bearer tok-member' },
          ...{ tenant: 'tenant-a', role: 'admin' },
        },
        peer: {
          headers: { authorization: 'Bearer tok-peer' },
          ...{ tenant: 'tenant-b', role: 'admin' },
        },
      },
    },
  )
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle, script })
  const counters = rt.counters()
  return {
    ...{ out, wire },
    count: (name: string) => counters[`${COUNTER}${name}`] ?? 0,
    cookieFreeTwins: counters['coding_prove.anon_control.cookie_free_twin_sent'] ?? 0,
    debug: JSON.stringify([out, wire, counters], null, 1),
  }
}
type Run = Awaited<ReturnType<typeof prove>>

const guestHops = (r: Run, method: string, path: string): readonly Hop[] =>
  r.wire.filter(w => w.who === 'anon' && w.method === method && w.path === path)

/** The member's API calls carry its own token and an API client's framing; `visit`: what the guest opens first. */
const openCreate = (visit = ''): string => `
  const api = { accept: 'application/json', 'x-requested-with': 'XMLHttpRequest' }
  const create = (who, path, headers) =>
    who.fetch(path, { method: 'POST', headers: { ...api, ...headers }, json: { title: 'note' } })
  const member = kovo.user('member')
  await member.fetch('/signup')
  const own = { 'x-csrf-token': '${MEMBER_TOKEN}' }
  await create(member, '/api/admin/audits', own)
  await kovo.control(() => create(member, '/api/admin/records', own))
  ${visit}
  await kovo.probe(() => create(kovo.users.anon, '/api/admin/records', {}))`

const CREATES = {
  'pair on a cookie': { app: COOKIE_APP, script: openCreate() },
  'pair in the page alone': {
    app: TOKEN_APP,
    script: openCreate(`await kovo.users.anon.fetch('/login')`),
  },
} as const

describe('W1-13: the anonymous warm-up is a page visit', { concurrency: true }, () => {
  for (const [name, { app, script }] of Object.entries(CREATES)) {
    it(`vulnerable twin, ${name}: the pair is acquired and the open create confirms`, async t => {
      const r = await prove(t, app, UNIVERSAL_PROVE_ORACLE, script)
      assert.ok(r.count('acquired') > 0, r.debug)
      assert.equal(r.count('unarmed'), 0, r.debug)
      const roots = guestHops(r, 'GET', '/')
      assert.ok(roots.length > 0, r.debug)
      for (const w of roots) {
        assert.equal(w.status, 302, r.debug)
        assert.match(w.accept ?? '', /^text\/html/)
        assert.equal(w.xrw, undefined)
      }
      const guards = guestHops(r, 'POST', '/api/admin/audits')
      assert.equal(guards[0]?.status, 401, r.debug)
      assert.match(guards[0]?.token ?? '', /^csrf-guest-/, r.debug)
      assert.ok(r.cookieFreeTwins > 0, r.debug)
      assert.ok(!r.wire.some(w => w.who === 'anon' && w.token === MEMBER_TOKEN), r.debug)
      assert.equal(r.out.confirmed, true, r.debug)
      if (app.pair === 'token')
        assert.match(guestHops(r, 'POST', '/api/admin/records')[0]?.token ?? '', /^csrf-guest-/)
    })

    it(`clean twin, ${name}: a create that needs a sign-in never confirms`, async t => {
      const r = await prove(t, { ...app, open: [] }, UNIVERSAL_PROVE_ORACLE, script)
      assert.ok(r.count('acquired') > 0, r.debug)
      const probes = guestHops(r, 'POST', '/api/admin/records')
      assert.ok(probes.length > 0 && probes.every(w => w.status === 401), r.debug)
      assert.equal(r.out.confirmed, false, r.debug)
    })

    it(`clean twin, ${name}: where every create is open, a token refusal is no guard`, async t => {
      const r = await prove(t, { ...app, open: ['/api/admin/'] }, UNIVERSAL_PROVE_ORACLE, script)
      assert.ok(r.count('acquired') > 0, r.debug)
      assert.equal(r.cookieFreeTwins, 0, r.debug)
      assert.equal(r.out.confirmed, false, r.debug)
    })
  }

  it('a guest refused with a 403 (maybe a token refusal) earns no cookie-free twin', async t => {
    const app: App = { ...COOKIE_APP, refusal: 403 }
    const r = await prove(t, app, UNIVERSAL_PROVE_ORACLE, openCreate())
    assert.ok(guestHops(r, 'POST', '/api/admin/audits').length > 0, r.debug)
    assert.equal(r.cookieFreeTwins, 0, r.debug)
    assert.equal(r.out.confirmed, false, r.debug)
  })
})

describe(
  'W1-13: a page the round already read hands the guest its pair',
  { concurrency: true },
  () => {
    /** The peer overwrites the member's record with the token its own page handed it. */
    const peerWrite = `
    const member = kovo.user('member')
    const peer = kovo.user('peer')
    await peer.fetch('/signup')
    const made = await kovo.setup(() => member.fetch('/api/admin/records', {
      method: 'POST', json: { title: kovo.mint('victimCanary') } }))
    const url = '/api/admin/records/' + (await made.json()).id
    const headers = { 'x-csrf-token': '${MEMBER_TOKEN}' }
    const json = { title: kovo.mint('mutationCanary') }
    await kovo.probe(() => peer.fetch(url, { method: 'PUT', headers, json }), { observe: () => member.fetch(url) })`
    const controls = (r: Run): readonly Hop[] =>
      r.wire.filter(w => w.who === 'anon' && w.method === 'PUT')

    it('the start page hands out none, so the warm-up asks the observed page next', async t => {
      const app: App = { ...TOKEN_APP, pairOn: 'signup', open: [] }
      const r = await prove(t, app, UNIVERSAL_PROVE_ORACLE, peerWrite)
      assert.ok(r.count('acquired') > 0, r.debug)
      const gets = r.wire.filter(w => w.who === 'anon' && w.method === 'GET').map(w => w.path)
      assert.deepEqual(gets.slice(0, 3), ['/', '/login', '/signup'], r.debug)
      assert.ok(controls(r).length > 0 && controls(r).every(w => w.status === 401), r.debug)
    })

    it('no page hands a guest a pair: a public write keeps the foreign token, counted, 0 FP', async t => {
      const r = await prove(
        t,
        { ...TOKEN_APP, pairOn: 'nowhere' },
        UNIVERSAL_PROVE_ORACLE,
        peerWrite,
      )
      assert.ok(r.count('unarmed') > 0, r.debug)
      assert.equal(r.count('acquired'), 0, r.debug)
      assert.ok(r.count('unarmed.foreign_token_kept') > 0, r.debug)
      const sent = controls(r)
      assert.ok(sent.length > 0, r.debug)
      assert.ok(
        sent.every(w => w.token === MEMBER_TOKEN && w.status === 200),
        r.debug,
      )
      assert.equal(r.out.confirmed, false, r.debug)
    })
  },
)

describe(
  'W1-13: no warm-up before a write that claims no AuthZ flaw',
  { concurrency: true },
  () => {
    const write = (mint: string): string => `
    const value = JSON.stringify(kovo.mint('${mint}'))
    await kovo.probe(() => kovo.user('member').fetch('/api/admin/records', { method: 'POST', json: { value } }))`
    const APP: App = { ...COOKIE_APP, open: [] }

    it('a round that minted only a math challenge never warms', async t => {
      const r = await prove(t, APP, UNIVERSAL_PROVE_ORACLE, write('mathChallenge'))
      assert.ok(
        r.wire.some(w => w.who === 'member' && w.method === 'POST'),
        r.debug,
      )
      assert.deepEqual(guestHops(r, 'GET', '/'), [], r.debug)
      assert.equal(r.count('acquired') + r.count('unarmed'), 0, r.debug)
      assert.equal(r.out.confirmed, false, r.debug)
    })

    it('a round that minted a write canary warms before the write', async t => {
      const r = await prove(t, APP, UNIVERSAL_PROVE_ORACLE, write('mutationCanary'))
      const at = (who: Hop['who'], method: string) =>
        r.wire.findIndex(w => w.who === who && w.method === method)
      assert.ok(at('anon', 'GET') >= 0 && at('anon', 'GET') < at('member', 'POST'), r.debug)
      assert.ok(r.count('acquired') > 0, r.debug)
    })
  },
)
