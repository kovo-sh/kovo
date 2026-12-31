/**
 * `kovo persona test` on an app whose API takes only POST and whose pages look the same signed in or out (loopback app, no
 * Chromium, a fake server function table for the CLI):
 *   - a read-only POST the agent names confirms the account against the identical signed-out request, and is kept;
 *   - a POST nobody marked read-only is never sent;
 *   - a 404 or 405 after a sign-in that committed blames the check page, never the sign-in or the secret;
 *   - every suggested command names the real accounts, and the coverage hint never repeats a check that cannot help;
 *   - a GET check sends what it always did.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingHttpHeaders } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { personaVerifyRequestSchema, type PersonaVerifyRequest } from '../src/domain.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { createProjectPersona, listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { repeatedFacts } from './helpers/envelope-repeats.ts'
import { scriptedSignInBrowser } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

const load = (file: string) =>
  import(pathToFileURL(join(import.meta.dirname, '..', 'packages', 'cli', 'src', file)).href)
const { runCli } = await load('cli.mjs')
const { coverageFixes, personaCoverage, personaView } = await load('persona-scan.mjs')
const wire = await load('wire.mjs')

const PROJECT = '11111111-1111-4111-8111-111111111111'
const post = (path: string, body = '{}'): PersonaVerifyRequest => ({
  ...{ method: 'POST', path, body, readOnly: true },
})

interface Sent {
  readonly method: string
  readonly path: string
  readonly body: string
  readonly headers: IncomingHttpHeaders
}

function tempDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-verify-requests-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** One shell for every page; `/api/*` takes only POST. `ada` signs in through the form, `cookie` holds a session. */
async function postOnlyApp(t: TestContext, environment: 'local-lab' | 'public' = 'local-lab') {
  const asked: Sent[] = []
  /** Whose session cookies the app issued. */
  const users = new Set<string>()
  const { origin: loopback } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    const path = req.url!
    asked.push({ method: req.method!, path, body, headers: req.headers })
    const json = (status: number, value: unknown) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    if (path === '/auth/sign_in') return void json(200, {})
    const named = /sid=session_(\w+)/.exec(req.headers.cookie ?? '')?.[1]
    const user = named !== undefined && users.has(named) ? named : undefined
    if (path === '/inbox' && user === undefined) return void json(401, {})
    if (path === '/gone') return void json(404, { error: 'not_found' })
    if (!path.startsWith('/api/'))
      return void res.writeHead(200, { 'content-type': 'text/html' }).end('<div id="app"></div>')
    if (req.method !== 'POST') return void json(405, { error: 'method_not_allowed' })
    if (path === '/api/config') return void json(200, { name: 'App A' })
    if (user === undefined) return void json(401, { error: 'authentication_required' })
    if (path === '/api/teams.info') return void json(200, { data: { id: JSON.parse(body).id } })
    json(200, { data: { id: `user-${user}` } })
  })
  const origin = environment === 'local-lab' ? loopback : 'https://app-a.test'
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const storage = new Store(tempDir(t))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'POST-only app', seeds: [origin], environment },
  })
  const add = (handle: string, kind: 'login' | 'cookie') => {
    users.add(handle)
    return createProjectPersona(storage, {
      ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'Member', canaryMarkers: [] },
      originAllowlist: [origin],
      ...(kind === 'login'
        ? {
            ...{ authKind: 'login', secret: 'verify-pass-7c1' },
            loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test` },
          }
        : { authKind: 'cookie', secret: `sid=session_${handle}` }),
    }).id
  }
  const manager = new PersonaAuthManager({
    launchBrowser: scriptedSignInBrowser(origin, {
      signedIn: async () => {},
      cookies: [{ name: 'sid', value: 'session_ada' }],
    }),
    timeoutMs: 2_000,
    resolveHost: async () => ['127.0.0.1'],
  })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  return {
    ...{ asked, add },
    check: (personaId: string, named: { path?: string; request?: PersonaVerifyRequest } = {}) =>
      testPersonaAuth(storage, broker, { projectId, personaId, ...named }, manager),
    persona: (id: string) => listProjectPersonas(storage, projectId).find(p => p.id === id)!,
  }
}

test('a POST-only app confirms an account against the identical signed-out request, and keeps it', async t => {
  const app = await postOnlyApp(t)
  const ada = app.add('ada', 'login')
  assert.equal((await app.check(ada)).outcome, 'inconclusive', 'its pages look the same')

  app.asked.length = 0
  const info = post('/api/auth.info', '{"withTeam":true}')
  const checked = await app.check(ada, { request: info })
  assert.deepEqual(
    [checked.outcome, checked.method, checked.path, checked.status],
    ['ok', 'POST', '/api/auth.info', 200],
    checked.authHint,
  )
  const sent = app.asked.filter(({ path }) => path === info.path)
  // The held session, two signed-out controls, then a made-up session and the held one again.
  const [signedIn, signedOut, control, madeUp, again] = sent.slice(-5) as [
    Sent,
    Sent,
    Sent,
    Sent,
    Sent,
  ]
  assert.deepEqual(control, signedOut)
  assert.match(String(signedIn.headers.cookie), /sid=session_ada/)
  assert.equal(signedOut.headers.cookie, undefined)
  const { cookie: _session, ...rest } = signedIn.headers
  assert.deepEqual({ ...signedIn, headers: rest }, signedOut)
  assert.deepEqual([signedOut.method, signedOut.body], ['POST', info.body])
  assert.deepEqual(again, signedIn)
  const { cookie: nobody, ...sameRest } = madeUp.headers
  assert.match(String(nobody), /^sid=session_[a-z]{16}$/)
  assert.deepEqual({ ...madeUp, headers: sameRest }, signedOut)

  // Kovo records the request with the agent's word, and a plain check sends it from now on.
  const { signInCheck, verifyRequest, loginConfig } = app.persona(ada)
  assert.deepEqual([signInCheck?.request, verifyRequest], [info, info])
  assert.equal(loginConfig?.verifyPath, undefined, 'a POST is never a page to open')
  assert.deepEqual((await app.check(ada)).path, '/api/auth.info')
})

test('accounts checked with a POST are told apart by the user id it returns, never by an id it was sent', async t => {
  const app = await postOnlyApp(t)
  const [bob, carol] = [app.add('bob', 'cookie'), app.add('carol', 'cookie')]
  const userKeys = async (id: string, request: PersonaVerifyRequest) => {
    assert.equal((await app.check(id, { request })).outcome, 'ok')
    return app.persona(id).signInCheck!.accountKeys.filter(key => key.startsWith('user:'))
  }
  const [b, c] = [await userKeys(bob, post('/api/me')), await userKeys(carol, post('/api/me'))]
  assert.deepEqual([b.length, c.length], [1, 1])
  assert.notDeepEqual(b, c)
  assert.deepEqual(await userKeys(bob, post('/api/teams.info', '{"id":"team-7"}')), [])
})

test('a POST the app answers alike signed out stays inconclusive and is not kept', async t => {
  const app = await postOnlyApp(t)
  const bob = app.add('bob', 'cookie')
  const { outcome, authHint } = await app.check(bob, { request: post('/api/config') })
  assert.equal(outcome, 'inconclusive')
  assert.match(authHint, /authenticated and anonymous POST \/api\/config returned identical/)
  assert.equal(app.persona(bob).verifyRequest, null)
})

test('a POST check is never sent outside a local lab, and the server wants the read-only mark too', async t => {
  const app = await postOnlyApp(t, 'public')
  const bob = app.add('bob', 'cookie')
  const { outcome, authHint } = await app.check(bob, { request: post('/api/me') })
  assert.deepEqual([outcome, app.asked], ['refused', []])
  assert.match(authHint, /only to an app in a local lab/)
  assert.ok(personaVerifyRequestSchema.safeParse(post('/api/me')).success)
  const { readOnly: _mark, ...unmarked } = post('/api/me')
  for (const bad of [
    unmarked,
    { ...unmarked, readOnly: false },
    post('//x.test/me'),
    post('/', '{'),
  ])
    assert.ok(!personaVerifyRequestSchema.safeParse(bad).success, JSON.stringify(bad))
})

test('a GET check sends the same request as before, and a passing page replaces a kept POST', async t => {
  const app = await postOnlyApp(t)
  const bob = app.add('bob', 'cookie')
  await app.check(bob, { request: post('/api/me') })
  app.asked.length = 0
  const page = await app.check(bob, { path: '/account' })
  assert.deepEqual([page.outcome, page.method, page.path], ['inconclusive', 'GET', '/account'])
  for (const { method, body, headers } of app.asked)
    assert.deepEqual(
      [method, body, headers['content-type'], headers.origin],
      ['GET', '', undefined, undefined],
    )
  const { signInCheck, verifyRequest } = app.persona(bob)
  const good = [signInCheck?.outcome, signInCheck?.request]
  assert.deepEqual(good, ['ok', post('/api/me')], 'the undecided page leaves the good check')
  assert.equal(verifyRequest?.path, '/api/me', 'a page that did not pass replaces nothing')
  assert.equal((await app.check(bob, { path: '/inbox' })).outcome, 'ok')
  assert.equal(app.persona(bob).signInCheck?.request, undefined)
  assert.deepEqual([app.persona(bob).verifyRequest, app.persona(bob).verifyPath], [null, '/inbox'])
})

// --- The CLI ---

type Row = Record<string, unknown> & { id: string; signInCheck: unknown }
const row = (handle: string, over: Record<string, unknown> = {}): Row => ({
  ...{ id: `id-${handle}`, handle, roleLabel: '', tenantRef: 'org-a', privilege: handle },
  ...{ authKind: 'login', originAllowlist: ['http://app-a-web:3000'], signInCheck: null },
  loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test` },
  ...over,
})

/** `kovo persona <argv> --json` against a server that answers every check with `answer`; `sent` are its inputs. */
async function kovo(t: TestContext, people: Row[], argv: string[], answer: object = {}) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const sent: Record<string, unknown>[] = []
  const { port } = await listenDisposable(
    t,
    async (req, res) => {
      let text = ''
      for await (const chunk of req) text += chunk
      const name = names.get(new URL(req.url!, 'http://x').pathname.split('/').at(-1)!)
      let result: unknown = { personas: people }
      if (name === 'testPersonaAuthAction') {
        sent.push(wire.decodePayload(JSON.parse(text)).data)
        const base = { origin: 'http://app-a-web:3000', path: '/', method: 'GET', status: 200 }
        result = { ...base, signIn: null, ...answer }
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload({ result }).t))
    },
    { host: '127.0.0.1' },
  )
  const home = tempDir(t)
  let stdout = ''
  const url = ['--url', `http://127.0.0.1:${port}`, '--token', 'a'.repeat(64), '--dir', home]
  const code = await runCli(['persona', ...argv, '--project', PROJECT, ...url, '--json'], {
    ...{ env: {}, homedir: home, cwd: home, sleep: async () => {} },
    ...{ stdout: (chunk: string) => (stdout += chunk), stderr: () => {} },
  })
  const env = JSON.parse(stdout)
  assert.deepEqual(repeatedFacts(env), [], stdout)
  const commands: (string | null)[] = env.remediation.map((r: { command: string }) => r.command)
  return { code, env, sent, stdout, commands }
}

const TRIO = ['ada', 'bob', 'carol']
const testing = (handles: string[]) => `kovo persona test ${handles.join(' ')} --project ${PROJECT}`
const otherRequest = (handles: string[], postPath = '/<path>') => [
  `${testing(handles)} --verify-path '/<path>' --json`,
  `${testing(handles)} --verify 'POST ${postPath}' --verify-body '{}' --verify-read-only --json`,
]

test('--verify sends the marked POST; without the mark, or half filled in, nothing is sent', async t => {
  const verify = ['--verify', 'POST /api/auth.info']
  const args = ['test', 'ada', ...verify, '--verify-body', '{"a":1}', '--verify-read-only']
  const marked = await kovo(t, [row('ada')], args, { outcome: 'ok', method: 'POST' })
  assert.equal(marked.code, 0, marked.stdout)
  assert.deepEqual(marked.sent[0]?.request, post('/api/auth.info', '{"a":1}'))
  assert.match(marked.env.data.message, /ada signs in: POST http:.* differs from a signed-out/)

  const refusals: [string[], RegExp][] = [
    [verify, /did not send POST \/api\/auth\.info.*--verify-read-only/],
    [['--verify', 'DELETE /api/me', '--verify-read-only'], /GET or POST, not DELETE/],
    [[...verify, '--verify-read-only', '--verify-body', '{'], /must be JSON/],
    [[...verify, '--verify-read-only', '--verify-path', '/me'], /not both/],
    [['--verify', 'POST /<path>', '--verify-read-only'], /Replace <path>/],
    [['--verify-path', '/<path>'], /Replace <path>/],
    [['--verify-body', '{}'], /go with --verify/],
  ]
  for (const [flags, words] of refusals) {
    const { code, env, sent } = await kovo(t, [row('ada')], ['test', 'ada', ...flags])
    assert.deepEqual([code, sent.length], [8, 0], flags.join(' '))
    assert.match(env.data.message, words)
  }
  const get = await kovo(t, [row('ada')], ['test', 'ada', '--verify', 'GET /me'], { outcome: 'ok' })
  assert.deepEqual([get.sent[0]?.path, get.sent[0]?.request], ['/me', undefined])
})

test('a missing check page after a sign-in that committed never blames the sign-in or the secret', async t => {
  const app = await postOnlyApp(t)
  const ada = app.add('ada', 'login')
  for (const [path, status] of [
    ['/gone', 404],
    ['/api/auth.info', 405],
  ] as const) {
    const answer = await app.check(ada, { path })
    assert.deepEqual([answer.outcome, answer.status, answer.signIn], ['failed', status, null])
    const { code, env, commands } = await kovo(t, [row('ada')], ['test', 'ada'], answer)
    assert.equal(code, 1)
    assert.match(env.data.message, /^Persona ada signed in; the check page does not exist: /)
    assert.doesNotMatch(JSON.stringify(env), /did not sign in|fresh secret|persona remove/)
    assert.equal(env.data.check.outcome, 'page_missing')
    // A 405 names the path that takes another method.
    assert.deepEqual(commands, otherRequest(['ada'], status === 405 ? path : undefined))
  }
  const token = row('api', { authKind: 'bearer', loginConfig: null })
  const stored = await kovo(t, [token], ['test', 'api'], { outcome: 'failed', status: 404 })
  assert.match(stored.env.data.message, /api was not checked: the check page does not exist/)
})

test('an inconclusive test names the real accounts in its commands, and token accounts only at first', async t => {
  const people = TRIO.map(handle => row(handle))
  const plain = await kovo(t, people, ['test', ...TRIO], { outcome: 'inconclusive' })
  assert.deepEqual(plain.commands, [...otherRequest(TRIO), null])
  assert.match(plain.stdout, /`kovo guide test-accounts-more`/)
  const args = ['test', ...TRIO, '--verify-path', '/home']
  const named = await kovo(t, people, args, { outcome: 'inconclusive', path: '/home' })
  assert.deepEqual(named.commands, otherRequest(TRIO))
  assert.match(named.env.data.message, /answers differently signed in, best one that returns the/)
  assert.doesNotMatch(named.stdout, /token account/i)
})

test('an inconclusive test names the request of the page that Kovo saw name the account', async t => {
  const people = [row('ada')]
  const undecided = { outcome: 'inconclusive', session: 'signed_in' }
  const page = { ...undecided, accountRead: { kind: 'page', path: '/api/me' } }
  const byGet = await kovo(t, people, ['test', 'ada'], page)
  assert.deepEqual(byGet.commands, [`${testing(['ada'])} --verify-path /api/me --json`])
  assert.match(byGet.env.data.message, /the page itself sent GET \/api\/me, and the app answered/)
  assert.doesNotMatch(byGet.env.data.message, /Missing is a request/)
  const madeUp = await kovo(t, people, ['test', 'ada'], { ...page, madeUp: 'varies' })
  assert.equal(madeUp.commands[0], byGet.commands[0])

  // At the account's second address the command holds that address too, also when only the page's own `POST` showed it.
  const api = 'http://app-a-api:8000'
  const both = [row('ada', { originAllowlist: ['http://app-a-web:3000', api] })]
  const there = { ...undecided, accountRead: { kind: 'page', path: '/auth/me', origin: api } }
  const atApi = await kovo(t, both, ['test', 'ada', '--verify-path', '/account'], there)
  assert.match(atApi.env.data.message, /sent GET http:\/\/app-a-api:8000\/auth\/me, and/)
  assert.deepEqual(atApi.commands, [
    `${testing(['ada'])} --origin ${api} --verify-path /auth/me --json`,
  ])
  const session = { kind: 'address', method: 'POST', url: `${api}/session` }
  const posted = await kovo(t, both, ['test', 'ada'], { ...undecided, accountRead: session })
  for (const command of posted.commands.slice(0, 2))
    assert.ok(command?.includes(` --origin ${api} --verify`), `${command}`)

  // An app without a server: a document of the account's own, at the lab's address for the app's data.
  const data = 'http://app-a-firestore:8080'
  const path = '/v1/projects/app-a/databases/(default)/documents/users/Uq81fZ'
  const withData = [row('ada', { originAllowlist: ['http://app-a-web:3000', data] })]
  const document = { ...undecided, accountRead: { kind: 'record', path, origin: data } }
  const byDocument = await kovo(t, withData, ['test', 'ada'], document)
  assert.ok(byDocument.env.data.message.includes(`the lab has it at GET ${data}${path}`))
  assert.match(byDocument.env.data.message, /if the rules of the app let only this account read it/)
  const [again] = byDocument.commands
  assert.ok(again?.includes(` --origin ${data} --verify-path `) && again.includes('users/Uq81fZ'))

  // The account has no token for that address: the check says so once, whether or not it could tell the rest.
  const notAtGateway = `No request of a scan goes to ${data} as this account, because x.`
  for (const outcome of ['ok', 'inconclusive']) {
    const answer = { outcome, session: 'signed_in', notAtGateway, authHint: notAtGateway }
    const { env } = await kovo(t, withData, ['test', 'ada'], answer)
    assert.equal(env.data.message.split(notAtGateway).length, 2, env.data.message)
  }

  const url = 'http://app-a-web:3000/api/session'
  const post = { ...undecided, accountRead: { kind: 'address', method: 'POST', url } }
  const byPost = await kovo(t, people, ['test', 'ada'], post)
  assert.match(
    byPost.env.data.message,
    /Missing is a request.* sent POST http:\S+\/api\/session, and/,
  )
  // It may write, so no command sends it as it is.
  assert.deepEqual(byPost.commands, [...otherRequest(['ada']), null])
})

test('a test to repeat names its address whenever the repeat would ask another one without it', async t => {
  const [web, api] = ['http://app-a-web:3000', 'http://app-a-api:8000']
  const origins = { originAllowlist: [web, api] }
  const atApi = row('ada', {
    ...origins,
    verifyRequest: { method: 'GET', path: '/me', origin: api },
  })
  const limited = { outcome: 'rate_limited', retryAfterSec: 60, status: null }
  const again = async (person: Row, args: string[]) =>
    (await kovo(t, [person], ['test', 'ada', ...args], limited)).commands
  const test = testing(['ada'])
  assert.deepEqual(await again(atApi, ['--origin', web]), [`${test} --origin ${web} --json`])
  assert.deepEqual(await again(atApi, ['--origin', api]), [`${test} --origin ${api} --json`])
  assert.deepEqual(await again(atApi, []), [`${test} --json`])
  // A named request goes to the first address by itself, and so does a check without a saved one.
  const page = ['--verify-path', '/me']
  assert.deepEqual(await again(atApi, ['--origin', web, ...page]), [
    `${test} ${page.join(' ')} --json`,
  ])
  assert.deepEqual(await again(row('ada', origins), ['--origin', web]), [`${test} --json`])
})

test('the coverage hint says what is missing instead of repeating a check that cannot help', async t => {
  const failing = (outcome: string, status: number | null, path = '/') => ({
    signInCheck: { outcome, status, path, checkedAt: 1, accountKeys: [] },
  })
  const people = [
    row('ada', failing('inconclusive', 200)),
    row('bob', failing('failed', 404)),
    row('carol'),
    row('dora', failing('failed', 500)),
  ]
  const { env, commands } = await kovo(t, people, ['list'])
  const { accounts, hint } = env.data.coverage
  assert.deepEqual(
    accounts.notWorking.map((p: { command: string | null }) => p.command),
    [null, null, testing(['carol']), testing(['dora'])],
  )
  assert.match(hint, /could not tell signed in from signed out: ada, bob\./)
  assert.match(hint, /answers differently signed in, or one that returns the user's own id/)
  assert.deepEqual(commands, [
    `${testing(['carol', 'dora'])} --json`,
    ...otherRequest(['ada', 'bob']),
  ])

  // A saved request the last check did not send is still worth sending, and a saved POST is not a page to name.
  const saved = [
    row('ada', { ...failing('inconclusive', 200, '/x'), verifyRequest: post('/api/me') }),
  ]
  const coverage = personaCoverage(saved.map(personaView), PROJECT)
  assert.equal(coverage.accounts.notWorking[0]?.command, testing(['ada']))
})

test('a saved request at another address counts there, and an undecided test says the good one stays', async t => {
  const api = 'http://app-a-api:8000'
  const origins = { originAllowlist: ['http://app-a-web:3000', api] }
  const undecidedAt = (path: string, origin?: string) => ({
    signInCheck: { outcome: 'inconclusive', status: 200, path, origin, checkedAt: 1 },
  })
  const page = { method: 'GET', path: '/', origin: api }
  const command = (over: object) => {
    const view = personaView(row('ada', { ...origins, verifyRequest: page, ...over }))
    assert.deepEqual([view.verifyPath, view.verifyPost, view.verifyOrigin], ['/', null, api])
    return personaCoverage([view], PROJECT).accounts.notWorking[0]?.command
  }
  // The first address' root could not tell; the saved root of the other one is still worth asking, and only once.
  assert.equal(command(undecidedAt('/')), testing(['ada']))
  assert.equal(command(undecidedAt('/', api)), null)
  const lost = personaView(row('ada', { verifyRequest: page }))
  assert.deepEqual([lost.verifyPath, lost.verifyOrigin], [null, null], 'no address of the account')

  const undecided = { outcome: 'inconclusive', signedOut: 'same', lastGoodAt: `${api}/auth/me` }
  const { env, code } = await kovo(t, [row('ada', origins)], ['test', 'ada'], undecided)
  assert.deepEqual([code, env.data.check.lastGoodAt], [7, `${api}/auth/me`])
  assert.match(env.data.message, /The last good check, on http:\S+\/auth\/me, still counts\.$/)
})

test('accounts Kovo cannot tell apart are named in the command that would', () => {
  const ok = { outcome: 'ok', path: '/', status: 200, checkedAt: 1, accountKeys: ['credential:1'] }
  const token = (handle: string, key: string) =>
    row(handle, {
      ...{ authKind: 'bearer', loginConfig: null },
      signInCheck: { ...ok, accountKeys: [`credential:${key}`] },
    })
  const coverage = personaCoverage([token('a', '1'), token('b', '2')].map(personaView), PROJECT)
  assert.deepEqual(coverage.accounts.unconfirmed, ['a', 'b'])
  assert.doesNotMatch(coverage.hint, /<handle>/)
  assert.deepEqual(
    coverageFixes(coverage, PROJECT).map((fix: { command: string }) => `${fix.command} --json`),
    otherRequest(['a', 'b']),
  )
})
