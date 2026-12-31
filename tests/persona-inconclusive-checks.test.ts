/**
 * A sign-in check that cannot decide does not burn sign-ins (loopback app, no Chromium, a fake server function table for
 * the CLI):
 *   - a request the signed-in page sent itself is the check when the app answers it differently signed out, whatever the
 *     status, and never when its signed-out answers differ from each other;
 *   - after a fresh sign-in ended inconclusive, the same check reuses that session; another check, a new lab boot or
 *     `--fresh` signs in again;
 *   - `kovo lab down` ends the sessions of that project alone, at once or at the next start of the lab;
 *   - an app that throttles sign-ins is the status `rate_limited`, not an `error`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { forgetLabSignIns } from '../src/server/boundary/custody/persona-sign-in-check.ts'
import { registerLabVendorRoutes } from '../src/server/boundary/custody/lab-vendor-routes.ts'
import { createProjectPersona, listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { AGENT_EXIT_CODES } from '../src/shared/agent-contract/index.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { repeatedFacts } from './helpers/envelope-repeats.ts'
import { idleSandbox } from './helpers/idle-sandbox.ts'
import { scriptedSignInBrowser } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

const load = (file: string) =>
  import(pathToFileURL(join(import.meta.dirname, '..', 'packages', 'cli', 'src', file)).href)
const { runCli } = await load('cli.mjs')
const { forgetEndedSessions, labDown } = await load('lab-down.mjs')
const { labProjectName } = await load('lab-engine.mjs')
const { writeLabRecord } = await load('lab-record.mjs')
const { cmdLabDown } = await load('setup-lab-commands.mjs')
const { createContext } = await load('util.mjs')
const wire = await load('wire.mjs')
const cliEnvelope = await load('agent-envelope.mjs')

function tempDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-inconclusive-checks-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

interface Answer {
  readonly status?: number
  readonly headers?: Record<string, string>
  readonly body: string
}
/** What the app answers `GET path` for the user of a live session (null: signed out), on its `n`th request. */
type Api = (path: string, user: string | null, n: number) => Answer | null

/** A single-page app: one shell for every page `api` leaves out. Its pages ask for `asks` signed out, then signed in. */
async function app(t: TestContext, api: Api, asks: readonly string[] = []) {
  const live = new Set<string>()
  let signIns = 0
  let asked = 0
  const { origin } = await listenDisposable(t, async (req, res) => {
    for await (const _chunk of req);
    if (req.url === '/auth/sign_in') {
      live.add(`s${(signIns += 1)}`)
      return void res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
    }
    const session = /sid=(\w+)/.exec(req.headers.cookie ?? '')?.[1]
    const user = live.has(session ?? '') ? 'ada' : null
    const {
      status = 200,
      headers = {},
      body,
    } = api(req.url!, user, (asked += 1)) ?? {
      body: '<div id="app"></div>',
    }
    res.writeHead(status, { 'content-type': 'application/json', ...headers }).end(body)
  })
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const storage = new Store(tempDir(t))
  t.after(() => storage.close())
  const newProject = () => {
    const { id: projectId } = storage.createProject({
      ...{ requestId: randomUUID(), name: 'Inconclusive checks', seeds: [origin] },
      environment: 'local-lab',
    })
    const loginConfig = { adapter: 'browser_session', email: 'ada@app-a.test' } as const
    const { id: personaId } = createProjectPersona(storage, {
      ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
      ...{ originAllowlist: [origin], authKind: 'login', secret: 'undecided-pass-7a1' },
      ...{ canaryMarkers: [], loginConfig },
    })
    return { projectId, personaId }
  }
  const { projectId, personaId } = newProject()
  const manager = new PersonaAuthManager({
    launchBrowser: scriptedSignInBrowser(origin, {
      signedIn: async send => {
        for (const path of asks) await send('GET', path, { cookie: `sid=s${signIns}` })
      },
      // Read when the browser starts, before its sign-in issues the next session.
      get cookies() {
        return [{ name: 'sid', value: `s${signIns + 1}` }]
      },
    }),
    timeoutMs: 2_000,
    resolveHost: async () => ['127.0.0.1'],
  })
  // A broker per check: one paces its requests, and waits out a `Retry-After` itself, neither of which is tested here.
  const broker = () => new RequestBroker({ rejectUnauthorized: false })
  const persona = () => listProjectPersonas(storage, projectId).find(p => p.id === personaId)
  return {
    ...{ storage, projectId, newProject },
    checkIn: (project: { projectId: string; personaId: string }, path: string) =>
      testPersonaAuth(storage, broker(), { ...project, path }, manager),
    persona,
    check: (over: { path?: string; fresh?: boolean } = {}) =>
      testPersonaAuth(storage, broker(), { projectId, personaId, ...over }, manager),
    bootLab: () =>
      registerLabVendorRoutes(storage, {
        ...{ requestId: randomUUID(), projectId, routes: { kind: 'none' } },
        ...{ listedHosts: [], dataStores: [] },
      }),
    signOutEveryone: () => live.clear(),
    signIns: () => signIns,
    saved: () => persona()?.loginConfig?.verifyPath,
  }
}

// --- The check Kovo finds itself ---

test('a page request answered with an empty user signed out is the check, and confirms', async t => {
  const site = await app(
    t,
    (path, user) => {
      if (path === '/api/config') return { body: '{"theme":"dark"}' }
      return path === '/api/auth/user' ? { body: user === null ? '{}' : '{"id":7}' } : null
    },
    ['/api/config', '/api/auth/user'],
  )
  const first = await site.check()
  assert.deepEqual(
    [first.outcome, first.path, first.signedOut],
    ['ok', '/api/auth/user', 'differs'],
    first.authHint,
  )
  assert.equal(site.saved(), '/api/auth/user')
  const once = site.signIns()
  assert.deepEqual([(await site.check()).session, site.signIns()], ['reused', once])
})

test('a page request whose signed-out answers differ from each other is never the check', async t => {
  const site = await app(
    t,
    (path, user, n) => (path === '/api/feed' ? { body: `{"for":"${user}","at":${n}}` } : null),
    ['/api/feed'],
  )
  const { outcome, path, authHint } = await site.check()
  assert.deepEqual([outcome, path, site.saved()], ['inconclusive', '/', undefined], authHint)
})

// --- Sign-ins an undecided check costs ---

test('the same check after an undecided sign-in reuses its session, and says what would help', async t => {
  const site = await app(t, () => null)
  assert.deepEqual([(await site.check()).session, site.signIns() > 0], ['signed_in', true])
  const once = site.signIns()
  for (let i = 0; i < 3; i += 1) {
    const again = await site.check()
    assert.deepEqual([again.outcome, again.session], ['inconclusive', 'reused'], again.authHint)
    assert.match(again.authHint, /did not sign in again: name another request to check/)
  }
  assert.equal(site.signIns(), once, 'no new sign-in')
})

test('--fresh, another check and a new lab boot each sign in again', async t => {
  const site = await app(t, () => null)
  const signsIn = async (over: { path?: string; fresh?: boolean }) => {
    const before = site.signIns()
    const { outcome } = await site.check(over)
    assert.equal(outcome, 'inconclusive')
    return site.signIns() > before
  }
  assert.equal(await signsIn({}), true)
  assert.equal(await signsIn({}), false)
  assert.equal(await signsIn({ fresh: true }), true)
  assert.equal(await signsIn({}), false)
  assert.equal(await signsIn({ path: '/home' }), true)
  assert.equal(await signsIn({ path: '/home' }), false)
  site.bootLab()
  assert.equal(await signsIn({ path: '/home' }), true)
})

test('a held session the app now refuses is replaced, however the last check ended', async t => {
  let members = false
  const site = await app(t, (_path, user) =>
    members && user === null ? { status: 401, body: '{}' } : null,
  )
  assert.equal((await site.check()).outcome, 'inconclusive')
  const once = site.signIns()
  members = true
  site.signOutEveryone()
  const { outcome, session } = await site.check()
  assert.deepEqual([outcome, session, site.signIns() > once], ['ok', 'signed_in', true])
})

for (const server of ['on', 'off'] as const)
  test(`kovo lab down with the server ${server}: the sessions of that lab are forgotten before they are used again`, async t => {
    const site = await app(t, (path, user) =>
      path === '/me' ? { status: user === null ? 401 : 200, body: '{"id":7}' } : null,
    )
    const other = site.newProject()
    const check = () => site.check({ path: '/me' })
    assert.deepEqual([(await check()).session, (await check()).session], ['signed_in', 'reused'])
    assert.equal((await site.checkIn(other, '/me')).session, 'signed_in')

    const repo = tempDir(t)
    const home = join(repo, '.kovo-home')
    const lab = labProjectName(repo)
    const record = { projectId: site.projectId, origin: 'http://web:3000', restore: null }
    writeLabRecord(home, lab, { ...record, hostPorts: [], database: { kind: 'none' } })
    const rpc = async (name: string, data: { requestId: string; projectId: string }) => {
      assert.equal(name, 'forgetLabSignIns')
      return forgetLabSignIns(site.storage, data)
    }
    let stdout = ''
    const print = { stdout: (text: string) => (stdout += text), stderr: () => {} }
    const at = { env: { KOVO_HOME: home }, homedir: repo, cwd: repo, platform: 'linux' }
    const docker = async () => ({ code: 0, stdout: '', stderr: '' })
    const ports = {
      ...{ labDown, labEngine: () => ({ docker, sandbox: idleSandbox(home) }) },
      stopLabJob: async () => ({ kind: 'idle' }),
      checkHealth: async () => ({ ok: server === 'on', status: server === 'on' ? 200 : 0 }),
      labRpc: () => (server === 'on' ? rpc : assert.fail('the server does not run')),
    }
    assert.equal(
      await cmdLabDown(createContext({ ...at, ...print }), { repo, json: true }, ports),
      0,
    )
    const { message } = JSON.parse(stdout).data
    assert.equal(
      /The sessions of its test accounts went with its data/.test(message),
      server === 'on',
    )
    assert.equal(site.persona()?.signInCheck === null, server === 'on')

    // What the next start of the lab does, whoever deleted the data. Once: what is signed in after that stays.
    const next = await forgetEndedSessions(rpc, home, lab, site.projectId)
    assert.deepEqual(next, { kind: 'done', sessions: server === 'on' ? 0 : 1 })
    assert.equal(site.persona()?.signInCheck, null)
    const once = site.signIns()
    const again = await check()
    // The app still takes the old session: the lab keeps its signing key.
    assert.deepEqual([again.outcome, again.session], ['ok', 'signed_in'])
    assert.ok(site.signIns() > once)
    await forgetEndedSessions(rpc, home, lab, site.projectId)
    assert.equal((await check()).session, 'reused')

    const kept = listProjectPersonas(site.storage, other.projectId)[0]
    assert.equal(kept?.signInCheck?.outcome, 'ok')
    assert.equal((await site.checkIn(other, '/me')).session, 'reused')
  })

// --- Throttling ---

test('a throttled comparison is a wait with the words of the app, and costs no sign-in after it', async t => {
  let limit: Answer | null = null
  const site = await app(t, (path, user) =>
    path !== '/me' ? null : user === null ? limit : { body: '{"id":7}' },
  )
  const words = 'Too many requests, try again after 5 minutes'
  limit = { status: 429, body: JSON.stringify({ message: words }) }
  const quoted = await site.check({ path: '/me' })
  assert.deepEqual([quoted.outcome, quoted.retryAfterSec], ['rate_limited', null], quoted.authHint)
  assert.ok(quoted.authHint.includes(`and said "${words}"`), quoted.authHint)
  const once = site.signIns()
  limit = { ...limit, headers: { 'retry-after': '30' } }
  const timed = await site.check({ path: '/me' })
  assert.deepEqual([timed.outcome, timed.retryAfterSec], ['rate_limited', 30], timed.authHint)
  limit = null
  assert.equal((await site.check({ path: '/me' })).outcome, 'ok')
  assert.equal(site.signIns(), once)
})

test('a throttled look at an undecided session keeps it: the next same check does not sign in', async t => {
  let throttled = false
  const site = await app(t, () => (throttled ? { status: 429, body: 'slow down' } : null))
  await site.check()
  const once = site.signIns()
  throttled = true
  assert.equal((await site.check()).outcome, 'rate_limited')
  throttled = false
  assert.equal((await site.check()).outcome, 'inconclusive')
  assert.equal(site.signIns(), once)
})

// --- The CLI ---

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'
const row = (handle: string) => ({
  ...{ id: `id-${handle}`, handle, roleLabel: '', tenantRef: 'org-a', privilege: 'member' },
  ...{ authKind: 'login', originAllowlist: [ORIGIN], signInCheck: null },
  loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test` },
})

/** `kovo persona test <handles> <flags> --json`; the server answers the checks with `answers`, in order. */
async function personaTest(t: TestContext, handles: string[], answers: object[], flags = ['']) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const sent: { fresh?: boolean }[] = []
  const { origin: url } = await listenDisposable(t, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk)
    let result: object = { personas: handles.map(row) }
    if (
      names.get(new URL(req.url!, 'http://x').pathname.split('/').at(-1)!) ===
      'testPersonaAuthAction'
    ) {
      sent.push(wire.decodePayload(JSON.parse(Buffer.concat(chunks).toString('utf8'))).data)
      const checked = { origin: ORIGIN, path: '/', method: 'GET', status: 200, signIn: null }
      result = { ...checked, ...answers.shift() }
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result }).t))
  })
  const home = tempDir(t)
  let stdout = ''
  const at = ['--project', PROJECT, '--url', url, '--token', 'a'.repeat(64), '--dir', home]
  const argv = ['persona', 'test', ...handles, ...flags.filter(Boolean), ...at, '--json']
  const code = await runCli(argv, {
    ...{ env: {}, homedir: home, cwd: home, sleep: async () => {} },
    ...{ stdout: (chunk: string) => (stdout += chunk), stderr: () => {} },
  })
  const env = JSON.parse(stdout)
  assert.deepEqual(repeatedFacts(env), [], stdout)
  return { code, env, sent }
}

const throttled = {
  ...{ outcome: 'rate_limited', status: null, retryAfterSec: null },
  authHint: 'The app is rate limiting Kovo: it answered with HTTP 429 and said "try later"',
}

test('a throttled test is rate_limited (exit 11), quotes the app and repeats the same test', async t => {
  const { code, env } = await personaTest(t, ['ada'], [throttled])
  assert.deepEqual([code, env.exitCode, env.status], [11, 11, 'rate_limited'])
  assert.match(env.data.message, /and said "try later"\. Keep the persona/)
  assert.equal(env.data.check.retryAfterSec, null)
  assert.equal(env.remediation[0].command, `kovo persona test ada --project ${PROJECT} --json`)
  assert.deepEqual({ ...cliEnvelope.AGENT_EXIT_CODES }, { ...AGENT_EXIT_CODES })
})

test('of several accounts a failure outranks a wait, and a wait outranks an undecided check', async t => {
  const unsure = { outcome: 'inconclusive' }
  const rejected = { outcome: 'rejected', status: null }
  const statusOf = async (answers: object[]) =>
    (await personaTest(t, ['ada', 'bob', 'carol'].slice(0, answers.length), answers)).env.status
  assert.equal(await statusOf([unsure, throttled]), 'rate_limited')
  assert.equal(await statusOf([unsure, throttled, rejected]), 'error')
  assert.equal(await statusOf([unsure, { outcome: 'ok' }]), 'inconclusive')
})

test('--fresh reaches the server and stays in the retry; without it a reused session says how to sign in again', async t => {
  const fresh = await personaTest(t, ['ada'], [throttled], ['--fresh'])
  assert.equal(fresh.sent[0]?.fresh, true)
  assert.match(fresh.env.remediation[0].command, / --fresh --json$/)

  const reused = { outcome: 'inconclusive', session: 'reused', signedOut: 'same' }
  const { code, env, sent } = await personaTest(t, ['ada'], [reused])
  assert.deepEqual([code, sent[0]?.fresh], [7, undefined])
  assert.match(env.data.message, /still cannot tell .* did not sign in again \(--fresh does\)/)
  assert.match(env.remediation[0].command, /--verify-path '\/<path>'/)
  const signedIn = await personaTest(t, ['ada'], [{ ...reused, session: 'signed_in' }])
  assert.doesNotMatch(signedIn.env.data.message, /still|--fresh/)
})
