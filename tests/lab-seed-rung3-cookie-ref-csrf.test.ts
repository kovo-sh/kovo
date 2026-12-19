/**
 * C57 Rung-3 double-submit CSRF seeding: the app sets `Set-Cookie: _csrf=<random>` and every state-changing request must
 * echo that exact cookie value in a form field (`_csrf`) or header (`X-CSRF-Token`). A recipe binds it with the
 * universal `$ref(cookie:<name>)` slot (the jar of the step's own session) or `$ref(cookie:<persona>:<name>)` (a named
 * persona's jar), resolved live at replay time from the per-persona cookie jar. Every request goes over real loopback
 * HTTP through `applySeedRecipe` + `verifySeededState`; an absent cookie fails closed before the request is sent.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { SeedRecipeDriftError } from '../src/domain/seed-recipe.ts'
import type { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { applySeedRecipe, SeedApplyDriftError } from '../src/server/runtime/lab/seed-apply.ts'
import { verifySeededState } from '../src/server/runtime/lab/seed-verify.ts'
import { listenDisposable } from './helpers/disposable.ts'

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: {},
}

const NO_LAB_EXT = {
  origins: new Map<string, string>(),
  extHost: {} as LabExternalServicesHost,
  containerExec: { kind: 'denied', reason: 'no --allow-exec in this test' },
  browser: { kind: 'unavailable', reason: 'no browser hook in this test' },
} as const

interface Seen {
  readonly method: string
  readonly url: string
  readonly csrfOk: boolean
}

const cookieOf = (header: string, name: string): string =>
  new RegExp(`(?:^|; )${name}=([^;]+)`).exec(header)?.[1] ?? ''

/**
 * Double-submit CSRF app: `GET /login` issues a fresh `_csrf` cookie; every POST must carry the same value in the
 * `_csrf` body field or the `x-csrf-token` header (403 otherwise). `POST /session` answers `302` + `sid` cookie.
 */
async function startApp(t: TestContext) {
  const users = new Map<string, { id: string; password: string }>()
  const sessions = new Map<string, string>()
  const seen: Seen[] = []
  const json = (res: ServerResponse, status: number, body: unknown, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify(body))
  }
  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const body = (
      chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}
    ) as Record<string, string>
    const cookie = req.headers.cookie ?? ''
    const csrfCookie = cookieOf(cookie, '_csrf')
    const echoed = body._csrf ?? req.headers['x-csrf-token'] ?? ''
    const csrfOk = csrfCookie !== '' && echoed === csrfCookie
    seen.push({ method: req.method ?? '', url: req.url ?? '', csrfOk })
    if (req.method === 'GET' && req.url === '/login') {
      const token = randomBytes(16).toString('hex')
      return json(res, 200, {}, { 'set-cookie': `_csrf=${token}; Path=/; SameSite=Lax` })
    }
    if (req.method === 'POST' && !csrfOk) return json(res, 403, { error: 'csrf_mismatch' })
    if (req.method === 'POST' && req.url === '/signup') {
      const id = `u${randomBytes(3).toString('hex')}`
      users.set(body.email ?? '', { id, password: body.password ?? '' })
      return json(res, 201, { id })
    }
    if (req.method === 'POST' && req.url === '/session') {
      const user = users.get(body.email ?? '')
      if (!user || user.password !== body.password) return json(res, 401, { error: 'bad_login' })
      const sid = randomBytes(12).toString('hex')
      sessions.set(sid, user.id)
      return json(res, 302, {}, { location: '/', 'set-cookie': `sid=${sid}; Path=/; HttpOnly` })
    }
    const principal = sessions.get(cookieOf(cookie, 'sid'))
    if (principal === undefined) return json(res, 401, { error: 'signed_out' })
    if (req.method === 'GET' && req.url === '/me') return json(res, 200, { id: principal })
    if (req.method === 'POST' && req.url === '/items') return json(res, 201, { owner: principal })
    return json(res, 404, { error: 'no_route' })
  }
  const server = await listenDisposable(t, (req, res) => {
    handler(req, res).catch((err: unknown) => json(res, 500, { error: String(err) }))
  })
  return { origin: server.origin, seen }
}

function persona(handle: string) {
  return {
    handle,
    roleLabel: 'member',
    authKind: 'cookie',
    tenantRef: `${handle}-org`,
    privilege: 'member',
    whoami: {
      method: 'GET',
      path: '/me',
      expectStatus: 200,
      principalIdCapture: { pointer: '/id', capture: `${handle}.principal` },
    },
  }
}

const creds = (handle: string) => ({
  email: `$ref(mint:email:${handle})`,
  password: `$ref(mint:secret:${handle})`,
})
const step = (
  id: string,
  as: string | null,
  method: 'GET' | 'POST',
  path: string,
  expectStatus: number,
  extra = {},
) => ({ kind: 'http', id, as, method, path, expectStatus, ...extra })

/**
 * Anonymous login page → form sign-up echoing `_csrf` (its minted credentials hand the anonymous jar to the persona) →
 * fresh login page (a NEW `_csrf`) → form sign-in echoing it → persona item echoing its jar `_csrf` in a header.
 */
function csrfSteps(handle: string, header: string) {
  const form = (extra: Record<string, string>) => ({
    body: { ...extra, _csrf: '$ref(cookie:_csrf)' },
  })
  return [
    step(`login-page-${handle}`, null, 'GET', '/login', 200),
    step(`signup-${handle}`, null, 'POST', '/signup', 201, form(creds(handle))),
    step(`login-page-2-${handle}`, null, 'GET', '/login', 200),
    step(`login-${handle}`, null, 'POST', '/session', 302, form(creds(handle))),
    step(`item-${handle}`, handle, 'POST', '/items', 201, {
      headers: { 'X-CSRF-Token': header },
      body: { name: `${handle}-first` },
    }),
  ]
}

async function apply(origin: string, steps: unknown[]) {
  const recipe = {
    version: 1,
    pin: PIN,
    boot: { env: {} },
    personas: [persona('alice'), persona('bob')],
    objects: [],
    steps,
  }
  return applySeedRecipe({
    ...NO_LAB_EXT,
    recipeText: JSON.stringify(recipe),
    applyKey: randomBytes(16).toString('hex'),
    observedPin: PIN,
    baseOrigin: origin,
    signal: AbortSignal.timeout(3000),
  })
}

const RECIPE_STEPS = [
  ...csrfSteps('alice', '$ref(cookie:_csrf)'),
  // Explicit persona jar form: bob's own jar, named.
  ...csrfSteps('bob', '$ref(cookie:bob:_csrf)'),
]

describe('C57 rung-3 $ref(cookie:…) binds double-submit CSRF cookies into form fields and headers', () => {
  it('2/2 clean cold-boot replays echo the live _csrf cookie and verify both personas', async t => {
    for (const round of [1, 2]) {
      const app = await startApp(t)
      const state = await apply(app.origin, RECIPE_STEPS)
      const report = await verifySeededState(state, {
        kind: 'skip',
        reason: 'rung-3 double-submit csrf regression',
      })
      assert.equal(report.counters['seed.verify.whoami_distinct_ok'], 2, `round ${round}`)
      assert.equal(report.authProbe.get('alice'), 'ok')
      assert.equal(report.authProbe.get('bob'), 'ok')
      const posts = app.seen.filter(s => s.method === 'POST')
      assert.equal(posts.length, 6, `round ${round}: sign-up + sign-in + item per persona`)
      assert.ok(
        posts.every(s => s.csrfOk),
        'every POST echoed its jar _csrf value',
      )
      // The _csrf cookie rode the anonymous sign-in into each persona's own jar; jars stay distinct.
      const alice = state.jars.get('alice')?.get('_csrf')
      const bob = state.jars.get('bob')?.get('_csrf')
      assert.ok(alice !== undefined && bob !== undefined && alice !== bob)
    }
  })

  it('an absent cookie fails closed with a typed diagnostic naming the jar, before any request is sent', async t => {
    const app = await startApp(t)
    const err = await apply(app.origin, csrfSteps('alice', '$ref(cookie:_csrf)').slice(1)).then(
      () => assert.fail('expected REF_UNRESOLVED drift'),
      (e: unknown) => e,
    )
    assert.ok(err instanceof SeedApplyDriftError)
    assert.equal(err.reason, 'REF_UNRESOLVED')
    assert.equal(err.stage, 'step')
    assert.equal(err.path, '$.steps[0].body._csrf')
    assert.ok(
      err.message.includes(
        "cookie _csrf is absent from the anonymous session's jar (holds: no cookies)",
      ),
      err.message,
    )
    assert.equal(app.seen.length, 0, 'the unresolved request never reached the app')
  })

  it('a named persona jar without the cookie reports the cookie names it does hold', async t => {
    const app = await startApp(t)
    const steps = [
      ...csrfSteps('alice', '$ref(cookie:_csrf)').slice(0, 4),
      step('item-alice', 'alice', 'POST', '/items', 201, {
        headers: { 'X-CSRF-Token': '$ref(cookie:alice:xsrf)' },
      }),
    ]
    const err = await apply(app.origin, steps).then(
      () => assert.fail('expected REF_UNRESOLVED drift'),
      (e: unknown) => e,
    )
    assert.ok(err instanceof SeedApplyDriftError)
    assert.equal(err.path, '$.steps[4].headers.X-CSRF-Token')
    assert.ok(
      err.message.includes("cookie xsrf is absent from persona alice's jar (holds: _csrf, sid)"),
      err.message,
    )
  })

  it('a cookie slot with extra arguments is a malformed ref at parse time', async t => {
    const app = await startApp(t)
    const steps = [
      step('login-page', null, 'GET', '/login', 200, {
        headers: { 'X-CSRF-Token': '$ref(cookie:alice:_csrf:extra)' },
      }),
    ]
    const err = await apply(app.origin, steps).then(
      () => assert.fail('expected RECIPE_REF_MALFORMED'),
      (e: unknown) => e,
    )
    assert.ok(err instanceof SeedRecipeDriftError)
    assert.equal(err.reason, 'RECIPE_REF_MALFORMED')
    assert.equal(app.seen.length, 0)
  })
})
