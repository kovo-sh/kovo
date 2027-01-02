/**
 * Declared `csrf: { from, to }` bindings end to end (<5s, $0): the real broker, prove host and kernel against an app that
 * requires an anti-forgery token under names of its own.
 *   - one declaration carries a write through `user.fetch` and a sign-in through `jar.fetch`; the clean twins reject;
 *   - a refused token page or a wrong name refuses the request before it is sent, whatever other token is in reach;
 *   - `csrf: 'omit'` and the probe of a `csrf_bypass` proof never carry the token;
 *   - the anonymous control of a bound write still presents its own token, so a token refusal never reads as a boundary.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Build = 'vuln' | 'clean'

interface Line {
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
  /** The anti-forgery token the request carried under the app's own header or field name. */
  readonly token: string | null
}

const PERSONAS: Readonly<Record<string, string>> = { 'sid-alice': 'alice', 'sid-bob': 'bob' }
/** Opaque: a token that spelled out the session value would be masked as a credential. */
const tokenOf = (session: string): string =>
  createHash('sha256').update(`af:${session}`).digest('hex').slice(0, 24)
/** Items, profile and sign-in behind a per-session token; `clean` checks the owner, the token and the new account. */
async function appFor(t: TestContext, build: Build) {
  const wire: Line[] = []
  const items = new Map<string, { id: string; name: string; by: string }>()
  const bios = new Map<string, string>()
  const signedIn = new Set<string>()
  let minted = 0
  const app = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const path = req.url ?? '/'
    const method = req.method ?? 'GET'
    const cookies = new Map(
      String(req.headers.cookie ?? '')
        .split(/;\s*/)
        .map(c => [c.slice(0, c.indexOf('=')), c.slice(c.indexOf('=') + 1)] as const),
    )
    const sid = cookies.get('sid') ?? ''
    const who = PERSONAS[sid] ?? 'guest'
    const isJson = String(req.headers['content-type'] ?? '').includes('json')
    const body: Record<string, unknown> = isJson
      ? (JSON.parse(raw) as Record<string, unknown>)
      : Object.fromEntries(new URLSearchParams(raw))
    const token = (req.headers['x-my-app-token'] ?? body['my_tok'] ?? null) as string | null
    const reply = (status: number, value: unknown, headers: Record<string, string> = {}): void => {
      wire.push({ who, method, path, status, token })
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(typeof value === 'string' ? value : JSON.stringify(value))
    }
    const html = { 'content-type': 'text/html' }
    if (path === '/expired-401') return reply(401, { error: 'sign in' })
    if (path === '/expired-302') return reply(302, {}, { location: '/login' })
    if (path === '/login' && method === 'GET') {
      const visitor = `v${++minted}`
      const page = `<form method="post"><input type="hidden" name="my_tok" value="${tokenOf(visitor)}"></form>`
      return reply(200, page, { ...html, 'set-cookie': `visitor=${visitor}; Path=/` })
    }
    if (path === '/login') {
      if (token !== tokenOf(cookies.get('visitor') ?? '')) return reply(403, { error: 'token' })
      const session = `new-${++minted}`
      if (build === 'vuln') signedIn.add(session)
      return reply(200, { ok: true }, { 'set-cookie': `sid=${session}; Path=/; HttpOnly` })
    }
    if (path === '/account') {
      const active = who === 'alice' || signedIn.has(sid)
      return reply(active ? 200 : 401, active ? { active, uid: 7 } : { active })
    }
    if (who === 'guest') return reply(401, { error: 'sign in' })
    if (path === '/session-info') return reply(200, { antiCsrf: tokenOf(sid) })
    if (path === '/token-cookie')
      return reply(200, {}, { 'set-cookie': `my_csrf_val=${tokenOf(sid)}; Path=/` })
    if (path === '/form')
      return reply(
        200,
        `<form><input type="hidden" name="my_tok" value="${tokenOf(sid)}"></form>`,
        {
          ...html,
          'set-cookie': `sid=${sid}; Path=/; Secure; SameSite=None`,
        },
      )
    if (path === '/profile') {
      if (method === 'GET') return reply(200, { profile: { bio: bios.get(who) ?? 'initial' } })
      if (build === 'clean' && token !== tokenOf(sid)) return reply(403, { error: 'token' })
      bios.set(who, String(body['bio']))
      return reply(200, { ok: true })
    }
    if (method !== 'GET' && token !== tokenOf(sid)) return reply(403, { error: 'token' })
    if (method === 'POST') {
      const item = { id: `it_${items.size}c41e07b9d2`, name: String(body['name']), by: who }
      items.set(item.id, item)
      return reply(201, item)
    }
    const item = items.get(path.split('/').at(-1) ?? '')
    if (!item || (build === 'clean' && item.by !== who)) return reply(404, { error: 'not_found' })
    if (method === 'PATCH') item.name = String(body['name'])
    reply(200, item)
  })
  const persona = (sid: string, tenant: string) => ({ cookies: { sid }, tenant, role: 'member' })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { alice: persona('sid-alice', 'tenant-a'), bob: persona('sid-bob', 'tenant-b') },
  })
  t.after(() => rt.dispose())
  const prove = async (
    input: Omit<Parameters<typeof rt.kernel.runProofScript>[0], 'script'>,
    script: string,
  ) => (await rt.kernel.runProofScript({ ...input, script })) as ProofScriptOutcome
  const writes = (who: string) => wire.filter(l => l.who === who && l.method !== 'GET')
  return { wire, prove, writes }
}

const HEADER = "{ kind: 'header', name: 'X-My-App-Token' }"
const FORM = "{ kind: 'form_field', name: 'my_tok', fromPath: '/form' }"
const FIELD = "{ kind: 'body_field', name: 'my_tok' }"
const JSON_LEAF = "{ kind: 'json', pointer: '/antiCsrf', fromPath: '/session-info' }"
const WRITE = { oracle: 'tenancy_canary', mode: 'write' } as const

/** Alice creates an item, bob edits it: every write declares the one binding. */
const itemWrite = (from: string, to: string): string => `
  const alice = kovo.user('alice'), bob = kovo.user('bob')
  const csrf = { from: ${from}, to: ${to} } satisfies CsrfBinding
  const url = await kovo.setup(async () => {
    const made = await alice.fetch('/items', { method: 'POST', json: { name: kovo.mint('victimCanary') }, csrf })
    return '/items/' + (await made.json()).id
  })
  await kovo.control(() => alice.fetch(url, { method: 'PATCH', json: { name: 'plain' }, csrf }))
  await kovo.probe(() => bob.fetch(url, { method: 'PATCH', json: { name: kovo.mint('mutationCanary') }, csrf }), {
    observe: () => alice.fetch(url),
  })`

describe('one declared binding carries an authenticated write', () => {
  for (const [name, from, to] of [
    ['a JSON leaf to a header', JSON_LEAF, HEADER],
    [
      'a cookie to a header',
      "{ kind: 'cookie', name: 'my_csrf_val', primePath: '/token-cookie' }",
      HEADER,
    ],
    ['a hidden input to a body field', FORM, FIELD],
  ] as const)
    it(`${name}: each user sends their own token, and the clean twin rejects`, async t => {
      const vuln = await appFor(t, 'vuln')
      const open = await vuln.prove(WRITE, itemWrite(from, to))
      assert.equal(open.reasonCode, 'effect_policy_open', JSON.stringify([open, vuln.wire]))
      const sent = [...vuln.writes('alice'), ...vuln.writes('bob')]
      assert.deepEqual(
        sent.map(l => [l.who, l.method, l.status, l.token]),
        [
          ['alice', 'POST', 201, tokenOf('sid-alice')],
          ['alice', 'PATCH', 200, tokenOf('sid-alice')],
          ['bob', 'PATCH', 200, tokenOf('sid-bob')],
        ],
      )
      const clean = await appFor(t, 'clean')
      const refused = await clean.prove(WRITE, itemWrite(from, to))
      assert.equal(refused.confirmed, false)
      assert.equal(refused.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(refused))
      assert.deepEqual(
        clean.writes('bob').map(l => [l.status, l.token]),
        [[404, tokenOf('sid-bob')]],
        'refused for the owner, not for the token',
      )
    })
})

describe('jar.fetch reads and sends the token under the jar itself', () => {
  it('signs in behind a token paired with a visitor cookie, on each of two jars', async t => {
    for (const [build, status] of [
      ['vuln', 200],
      ['clean', 401],
    ] as const) {
      const { prove, wire } = await appFor(t, build)
      await prove(
        WRITE,
        `const csrf = { from: { kind: 'form_field', name: 'my_tok', fromPath: '/login' }, to: ${FIELD} } satisfies CsrfBinding
        const jars = [kovo.jar(), kovo.jar()]
        for (const jar of jars) await jar.fetch('/login', { method: 'POST', form: { user: 'new' }, csrf })
        for (const jar of jars) await jar.fetch('/account')`,
      )
      const one = (visitor: string) => [
        ['GET', '/login', 200, null],
        ['POST', '/login', 200, tokenOf(visitor)],
      ]
      const account = ['GET', '/account', status, null]
      assert.deepEqual(
        wire.map(l => [l.method, l.path, l.status, l.token]),
        [...one('v1'), ...one('v3'), account, account],
      )
    }
  })

  it('a binding never writes a credential header: the jar holds those itself', async t => {
    const { prove, wire } = await appFor(t, 'vuln')
    const out = await prove(
      WRITE,
      `await kovo.jar().fetch('/login', { method: 'POST', json: {}, csrf: {
        from: ${JSON_LEAF}, to: { kind: 'header', name: 'Authorization' } } })`,
    )
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.match(out.hint ?? '', /refuses credential header "Authorization"/)
    assert.deepEqual(wire, [])
  })
})

describe('an unresolved token refuses the request before it is sent', () => {
  for (const sender of ["kovo.user('alice')", 'kovo.jar()'])
    for (const [from, why] of [
      ["{ kind: 'json', pointer: '/antiCsrf', fromPath: '/expired-401' }", /session_expired/],
      ["{ kind: 'json', pointer: '/antiCsrf', fromPath: '/expired-302' }", /session_expired/],
      // Each page issues a token under another name (`my_tok`, `visitor`): it is never taken in its place.
      ["{ kind: 'form_field', name: 'other_tok', fromPath: '/login' }", /token_absent/],
      ["{ kind: 'cookie', name: 'other_val', primePath: '/login' }", /token_absent/],
    ] as const)
      it(`${sender} ${from}`, async t => {
        const { prove, wire } = await appFor(t, 'vuln')
        const out = await prove(
          WRITE,
          `await ${sender}.fetch('/items', { method: 'POST', json: { name: 'x' }, csrf: { from: ${from}, to: ${HEADER} } })`,
        )
        assert.equal(out.confirmed, false)
        assert.match(out.hint ?? '', why, JSON.stringify(out))
        assert.equal(wire.length, 1, 'the one token read')
        assert.equal(wire[0]?.method, 'GET')
      })
})

describe('a request that must miss its token never gets it', () => {
  const proof = (probeCsrf: string): string => `
    const alice = kovo.user('alice')
    const csrf = { from: ${FORM}, to: ${FIELD} } satisfies CsrfBinding
    const post = { method: 'POST', headers: {
      origin: 'https://fixture-m.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
    } }
    await kovo.control(() => alice.fetch('/profile', { method: 'POST', form: { bio: 'ctl-bio-1' }, csrf }))
    await kovo.control('unauthControl', () => kovo.user('anonymous').fetch('/profile', { ...post, form: { bio: 'anon' }, csrf: 'omit' }))
    await kovo.control('beforeRead', () => alice.fetch('/profile'))
    await kovo.probe(() => alice.fetch('/profile', { ...post, form: { bio: kovo.mint('mutationCanary') }, csrf: ${probeCsrf} }))
    await kovo.control('afterRead', () => alice.fetch('/profile'))`

  for (const probeCsrf of ["'omit'", 'csrf'])
    it(`csrf_bypass probe sent with csrf: ${probeCsrf}`, async t => {
      const vuln = await appFor(t, 'vuln')
      const out = await vuln.prove({ oracle: 'csrf_bypass' }, proof(probeCsrf))
      assert.equal(out.confirmed, true, JSON.stringify(out))
      const clean = await appFor(t, 'clean')
      const refused = await clean.prove({ oracle: 'csrf_bypass' }, proof(probeCsrf))
      assert.equal(refused.confirmed, false)
      assert.match(refused.reasonCode ?? '', /csrf_bypass_probe_rejected/, JSON.stringify(refused))
      const [control, ...rest] = clean.writes('alice')
      assert.deepEqual([control?.status, control?.token], [200, tokenOf('sid-alice')])
      assert.ok(rest.length > 0)
      assert.ok(
        rest.every(l => l.status === 403 && l.token === null),
        JSON.stringify(rest),
      )
    })
})

describe('the anonymous control of a bound write', () => {
  /** `PUT /notes/1` checks a double-submit token, then nobody (public) or the session. */
  const notesApp = async (t: TestContext, access: 'public' | 'auth_required') => {
    const anon: { readonly status: number; readonly token: string }[] = []
    let title = 'initial'
    let guests = 0
    const app = await listenDisposable(t, async (req, res) => {
      let raw = ''
      for await (const chunk of req) raw += String(chunk)
      const user = String(req.headers['x-session'] ?? '')
      const reply = (status: number, value: unknown, headers: Record<string, string> = {}) =>
        void res
          .writeHead(status, { 'content-type': 'application/json', ...headers })
          .end(typeof value === 'string' ? value : JSON.stringify(value))
      if (req.url === '/token') return reply(user ? 200 : 401, { token: tokenOf(user) })
      if (req.url === '/') {
        const guest = `af-guest-${++guests}-0123456789`
        return reply(200, `<meta name="csrf-token" content="${guest}">`, {
          'content-type': 'text/html',
          'set-cookie': `csrftoken=${guest}; Path=/`,
        })
      }
      if (req.method === 'GET') return reply(200, { id: '1', title })
      const token = String(req.headers['x-csrf-token'] ?? req.headers['x-csrftoken'] ?? '')
      const own = user
        ? tokenOf(user)
        : /csrftoken=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1]
      const status = token !== own ? 403 : !user && access === 'auth_required' ? 401 : 200
      if (!user) anon.push({ status, token })
      if (status === 200) title = String((JSON.parse(raw) as { title: unknown }).title)
      return reply(status, status === 200 ? { id: '1', title } : { error: 'refused' })
    })
    const persona = (sid: string, tenant: string) => ({
      ...{ headers: { 'x-session': sid }, tenant, role: 'member' },
    })
    const rt = await createSeamScanRuntime({
      target: app.origin,
      personas: { alice: persona('tok-a', 'tenant-a'), bob: persona('tok-b', 'tenant-b') },
    })
    t.after(() => rt.dispose())
    const out = (await rt.kernel.runProofScript({
      ...WRITE,
      script: `
        const alice = kovo.user('alice'), bob = kovo.user('bob')
        const csrf = { from: { kind: 'json', pointer: '/token', fromPath: '/token' }, to: { kind: 'header', name: 'x-csrf-token' } } satisfies CsrfBinding
        await kovo.setup(() => alice.fetch('/notes/1', { method: 'PUT', json: { title: kovo.mint('victimCanary') }, csrf }))
        await kovo.probe(() => bob.fetch('/notes/1', { method: 'PUT', json: { title: kovo.mint('mutationCanary') }, csrf }), {
          observe: () => alice.fetch('/notes/1'),
        })`,
    })) as ProofScriptOutcome
    return { out, anon }
  }

  for (const [access, status] of [
    ['public', 200],
    ['auth_required', 401],
  ] as const)
    it(`${access}: it presents its own token, so its answer (${status}) is about the caller`, async t => {
      const { out, anon } = await notesApp(t, access)
      assert.ok(anon.length > 0, JSON.stringify(out))
      assert.ok(
        anon.every(a => a.status === status && a.token.startsWith('af-guest-')),
        JSON.stringify(anon),
      )
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    })
})
