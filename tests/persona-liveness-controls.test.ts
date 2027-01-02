/**
 * `kovo persona test` never reports a dead session as signed in (loopback app, no Chromium, a fake server function table
 * for the CLI):
 *   - a page that answers every request differently proves nothing, `GET` or `POST`: the check is inconclusive, and stays so
 *     for the session its own sign-in left undecided;
 *   - a stable page is confirmed as before, and a held session it confirms is reused;
 *   - the envelope and the text say which of the two happened;
 *   - a throttled sign-in quotes the app and never names a secret an account does not have;
 *   - a vendor question's commands keep the agent on the JSON contract.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { PersonaVerifyRequest } from '../src/domain.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { NOTHING_TYPED } from '../src/server/boundary/auth/login-observation.ts'
import { describeRateLimit } from '../src/server/boundary/auth/sign-in-rate-limit.ts'
import { compareSignedOut } from '../src/server/boundary/auth/signed-out-differential.ts'
import type { CheckAnswer } from '../src/server/boundary/auth/signed-out-differential.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  classifyLivenessProbe,
  detectSessionExpiry,
} from '../src/server/boundary/auth/session-liveness.ts'
import {
  createCustodyHost,
  type LivenessTemplate,
} from '../src/server/boundary/transport/persona-custody-host.ts'
import { PersonaLivenessGate } from '../src/server/boundary/transport/persona-liveness-gate.ts'
import { hostRuntimeOver, liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { immediateRefreshTargetOf } from '../src/server/core/http/html-refresh.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { repeatedFacts } from './helpers/envelope-repeats.ts'
import { ScriptedSignInManager } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

const load = (file: string) =>
  import(pathToFileURL(join(import.meta.dirname, '..', 'packages', 'cli', 'src', file)).href)
const { runCli } = await load('cli.mjs')
const { settleLabVendors } = await load('lab-vendors.mjs')
const wire = await load('wire.mjs')

function tempDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-liveness-controls-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The live clock, but a wait for a request slot is over at once and moves it by as much; time limits stay real. */
function waitsSkipped() {
  let skippedMs = 0
  return hostRuntimeOver({
    monotonicNow: () => liveHostRuntime.monotonicNow() + skippedMs,
    wallNow: () => liveHostRuntime.wallNow() + skippedMs,
    schedule: (ms, fire, liveness) => {
      if (liveness === 'unref') return liveHostRuntime.schedule(ms, fire, liveness)
      const over = () => {
        skippedMs += ms
        fire()
      }
      return liveHostRuntime.schedule(0, over, liveness)
    },
  })
}

/** What the app answers for the user of a live session (null: signed out) on its `n`th page request. */
type Page = (user: string | null, n: number) => { status?: number; body: string }

/** An app whose every sign-in issues a new session; `signOutEveryone` is a changed cookie secret. */
async function app(t: TestContext, answers: Page) {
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
    const { status = 200, body } = answers(live.has(session ?? '') ? 'ada' : null, (asked += 1))
    res.writeHead(status, { 'content-type': 'text/html' }).end(body)
  })
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const storage = new Store(tempDir(t))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Liveness controls', seeds: [origin] },
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ originAllowlist: [origin], authKind: 'login', secret: 'controls-pass-3e8' },
    ...{ canaryMarkers: [], loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test' } },
  })
  const page = {
    signedIn: async () => {},
    // Read when the browser starts, before its sign-in issues the next session.
    get cookies() {
      return [{ name: 'sid', value: `s${signIns + 1}` }]
    },
  }
  const manager = new ScriptedSignInManager(origin, page, {
    timeoutMs: 2_000,
    resolveHost: async () => ['127.0.0.1'],
  })
  const broker = new RequestBroker({ rejectUnauthorized: false, runtime: waitsSkipped() })
  return {
    check: async (request?: PersonaVerifyRequest) => {
      const named = request === undefined ? {} : { request }
      const input = { projectId, personaId, ...named }
      return await testPersonaAuth(storage, broker, input, manager)
    },
    signOutEveryone: () => live.clear(),
    signIns: () => signIns,
  }
}

const POST_ME: PersonaVerifyRequest = {
  method: 'POST',
  path: '/api/me',
  body: '{}',
  readOnly: true,
}
const shell = (stamp: number, user: string | null) =>
  `<script src="/app.js?t=${1_798_141_979_000 + stamp}"></script><p>${user ?? 'Sign in'}</p>`

test('a page whose every answer differs never confirms a session, live or dead, by GET or POST', async t => {
  for (const request of [undefined, POST_ME]) {
    const site = await app(t, (user, n) => ({ body: shell(n, user) }))
    const live = await site.check(request)
    assert.deepEqual(
      [live.outcome, live.session, live.signedOut],
      ['inconclusive', 'signed_in', 'varies'],
      live.authHint,
    )
    assert.match(live.authHint, /answers every request differently, signed in or not/)

    // The held session is dead and the page cannot say so: never `ok`, and no sign-in for the same answer either.
    site.signOutEveryone()
    const before = site.signIns()
    const dead = await site.check(request)
    assert.deepEqual([dead.outcome, dead.session], ['inconclusive', 'reused'], dead.authHint)
    assert.equal(site.signIns(), before)
  }
})

test('a stable page confirms the session: held ones are reused, a dead one is replaced', async t => {
  const pages: Page[] = [
    user => ({ body: shell(0, user) }),
    // Only the status repeats: a refusal may carry its own request id.
    (user, n) => (user === null ? { status: 401, body: `request ${n}` } : { body: shell(n, user) }),
  ]
  for (const request of [undefined, POST_ME])
    for (const page of pages) {
      const site = await app(t, page)
      const seen = async () => {
        const { outcome, session, signedOut } = await site.check(request)
        return [outcome, session, signedOut]
      }
      assert.deepEqual(await seen(), ['ok', 'signed_in', 'differs'])
      const once = site.signIns()
      assert.deepEqual(await seen(), ['ok', 'reused', 'differs'])
      assert.equal(site.signIns(), once, 'no new sign-in')
      site.signOutEveryone()
      assert.deepEqual(await seen(), ['ok', 'signed_in', 'differs'])
      assert.ok(site.signIns() > once)
    }
})

const answer = (body: string, over: Partial<CheckAnswer> = {}): CheckAnswer => ({
  ...{ status: 200, redirectPath: null, body: { kind: 'complete', text: body } },
  ...{ throttled: null, ...over },
})

/** The comparison of `first` with scripted later answers, in the order the app is asked for them. */
async function compared(
  first: CheckAnswer,
  later: readonly (readonly ['in' | 'out', CheckAnswer])[],
) {
  const left = [...later]
  const next = (who: 'in' | 'out') => async () => {
    const [expected, given] = left.shift()!
    assert.equal(who, expected)
    return given
  }
  const result = await compareSignedOut(first, { signedIn: next('in'), signedOut: next('out') })
  assert.equal(left.length, 0, 'every scripted answer was asked for')
  return result.kind
}

test('a difference counts only where repeated signed-out answers agree', async () => {
  const [mine, out] = [answer('ada'), answer('sign in')]
  assert.equal(await compared(mine, [['out', mine]]), 'same')
  // A clock that ticks once between two requests leaves two equal controls, but not a different answer between them.
  const ticked = answer('12:00:01')
  const clock = [
    ['out', ticked],
    ['in', ticked],
  ] as const
  assert.equal(await compared(answer('12:00:00'), clock), 'varies')
  const stable = [
    ['out', out],
    ['in', answer('ada, again')],
    ['out', out],
  ] as const
  assert.equal(await compared(mine, stable), 'differs')
  const moving = [
    ['out', out],
    ['in', mine],
    ['out', answer('sign in 2')],
  ] as const
  assert.equal(await compared(mine, moving), 'varies')
  // Statuses and redirects that do not repeat prove nothing either.
  const [failed, moved] = [answer('', { status: 500 }), answer('', { redirectPath: '/welcome' })]
  assert.equal(
    await compared(mine, [
      ['out', failed],
      ['out', failed],
    ]),
    'differs',
  )
  assert.equal(
    await compared(mine, [
      ['out', failed],
      ['out', out],
    ]),
    'varies',
  )
  assert.equal(
    await compared(mine, [
      ['out', moved],
      ['out', out],
    ]),
    'varies',
  )
  // A throttled or cut-short control is no answer.
  const throttled = answer('', {
    status: 429,
    throttled: { status: 429, retryAfterSec: null },
  })
  assert.equal(await compared(mine, [['out', throttled]]), 'unreadable')
  assert.equal(
    await compared(mine, [
      ['out', failed],
      ['out', throttled],
    ]),
    'unreadable',
  )
  assert.equal(
    await compared(mine, [['out', answer('', { body: { kind: 'truncated', prefix: 'si' } })]]),
    'unreadable',
  )
})

test('a throttled sign-in quotes the app when no header names a wait, and never claims there is none', () => {
  const said = (body: string | undefined, retryAfterSec: number | null = null) =>
    describeRateLimit(
      ...(['The app', 'POST http://app-a/login', { status: 429, retryAfterSec }, body] as const),
      NOTHING_TYPED,
    )
  const words = 'Too many sign-ins, try again after 5 minutes'
  for (const body of [
    words,
    `${words}\nrequest 7`,
    JSON.stringify({ message: words }),
    JSON.stringify({ error: words }),
    JSON.stringify({ error: { message: words } }),
  ])
    assert.match(said(body), new RegExp(`HTTP 429 and said "${words}"\\. The credentials`), body)
  for (const body of [undefined, '', '<!doctype html><p>Slow down</p>', '{"status":429}', '{"mes'])
    assert.match(said(body), /with HTTP 429\. The credentials were not judged\.$/, String(body))
  assert.match(said(words, 60), /with HTTP 429 and asked to wait 60 s\. /)
  assert.doesNotMatch(said('Slow\u001b[31m down'), /\u001b/)
})

// --- Immediate refresh navigations ---

const APP = 'https://app-a.test'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const refreshTo = (content: string) =>
  `<!doctype html><html><head><title>x</title><meta http-equiv="Refresh" content="${content}"></head></html>`

test('an immediate refresh names its target; delayed, inert and non-document ones name none', () => {
  const meta = (content: string) => immediateRefreshTargetOf(HTML, refreshTo(content))
  for (const content of [
    '0;url=/login',
    '0; URL=/login',
    "0;url='/login'",
    '0 , /login',
    'url=/login',
  ])
    assert.equal(meta(content), '/login', content)
  assert.equal(meta('0.0;url=/login?a=1&amp;b=2'), '/login?a=1&b=2')
  for (const content of ['30;url=/login', '0', '0;url=', 'soon;url=/login', '0x;url=/login', ''])
    assert.equal(meta(content), null, content)
  assert.equal(immediateRefreshTargetOf({ refresh: '0; url=/login' }, null), '/login')
  assert.equal(immediateRefreshTargetOf({ Refresh: ['0;url=/login'] }, ''), '/login')
  // The header decides over the document, as in a browser.
  assert.equal(
    immediateRefreshTargetOf({ ...HTML, Refresh: '9;url=/a' }, refreshTo('0;url=/b')),
    null,
  )

  const tag = '<meta http-equiv="refresh" content="0;url=/login">'
  assert.equal(immediateRefreshTargetOf({}, tag), '/login')
  for (const inert of [
    `<!-- ${tag} -->`,
    `<script>'${tag}'</script>`,
    `<template>${tag}</template>`,
    `<body><p>${tag}</p>`,
    `Paste this: ${tag}`,
    tag.replaceAll('<', '&lt;'),
  ])
    assert.equal(immediateRefreshTargetOf(HTML, inert), null, inert)
  assert.equal(immediateRefreshTargetOf({ 'content-type': 'application/json' }, tag), null)
})

test('a 200 refresh to the login page is an expiry; to any other page it is not', () => {
  const read = (body: string, headers: Record<string, string> = HTML, pathAndQuery = '/home') =>
    detectSessionExpiry({
      ...{ status: 200, headers, body, requestOrigin: APP, loginUrl: `${APP}/login` },
      request: { method: 'GET', pathAndQuery },
    })
  const expired = { expired: true, reason: 'login_redirect', redirectTarget: `${APP}/login` }
  assert.deepEqual(read(refreshTo('0;url=/login')), expired)
  assert.deepEqual(read('', { ...HTML, Refresh: '0; url=/login' }), expired)
  assert.deepEqual(read(refreshTo('0;url=/dashboard')), {
    ...{ expired: false, reason: null, inconclusive: 'unattributed_redirect' },
    redirectTarget: `${APP}/dashboard`,
  })
  const alive = { expired: false, reason: null }
  assert.deepEqual(read(refreshTo('30;url=/login')), alive)
  assert.deepEqual(read(refreshTo('0;url=/home')), alive, 'a page that reloads itself')
  assert.deepEqual(read('<p>&lt;meta http-equiv="refresh" content="0;url=/login"&gt;</p>'), alive)
  assert.equal(read(refreshTo('0;url=/login'), HTML, '/login').expired, false)

  const signature = { verifyMethod: 'GET', verifyPath: '/home', loginUrl: `${APP}/login` }
  const probe = { status: 200, headers: HTML, body: refreshTo('0;url=/login') }
  assert.deepEqual(classifyLivenessProbe(probe, { ...signature, requestOrigin: APP }), {
    ...{ status: 'dead', reason: 'redirect_login' },
  })
})

test('a page that refreshes signed-out visitors away is a witness; a public page never is', async () => {
  const probeOf = async (signedOut: string, asPersona: string, pathAndQuery = '/home') => {
    const captured = (text: string) => ({ kind: 'complete', text }) as const
    const host = createCustodyHost({
      ...{ personaHandle: 'ada', persona: undefined },
      request: {
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...{ origin: 'https://app-a.test', method: 'GET', pathAndQuery: '/' },
      },
      send: async probe => ({
        ...{ status: 200, respHeaders: HTML },
        captured: captured('personaHandle' in probe ? asPersona : signedOut),
      }),
      ...{ registerSecret: () => {}, event: () => {}, callerSignal: undefined, now: () => 0 },
    })
    const gate = new PersonaLivenessGate()
    const t: LivenessTemplate = { origin: APP, pathAndQuery, template: pathAndQuery }
    const x = { personaKey: 'run\0ada', handle: 'ada' }
    return [await gate.probe(x, t, null, host), gate.isPublic(x.personaKey, t)]
  }
  const [login, mine] = [refreshTo('0;url=/login'), '<p>ada</p>']
  assert.deepEqual(await probeOf(login, mine), ['alive', false])
  assert.deepEqual(await probeOf(login, login), ['dead', false])
  assert.deepEqual(await probeOf(login, refreshTo('0;url=/dashboard')), ['inconclusive', false])
  // One script serves both pages: only the query tells the login page from the home page.
  const [q1, q2] = ['login', 'home'].map(q => refreshTo(`0;url=/index.php?q=${q}`)) as [
    string,
    string,
  ]
  assert.deepEqual(await probeOf(q1, q2, '/index.php?q=start'), ['inconclusive', false])
  for (const open of [
    mine,
    refreshTo('30;url=/login'),
    refreshTo('0;url=/home'),
    `<!--${login}-->`,
  ])
    assert.deepEqual(await probeOf(open, mine), ['inconclusive', true], open)
})

test('a page that forwards the signed-in user is still compared with its signed-out answer', async t => {
  const to = (path: string, said = '') => ({ body: `${refreshTo(`0;url=${path}`)}<p>${said}</p>` })
  const site = await app(t, user => (user === null ? to('/welcome') : to('/dashboard', user)))
  assert.equal((await site.check()).outcome, 'ok')
  const same = await app(t, () => to('/welcome'))
  assert.equal((await same.check()).outcome, 'inconclusive')
})

// --- The CLI ---

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'
const row = (handle: string, loginConfig: Record<string, unknown> = {}) => ({
  ...{ id: `id-${handle}`, handle, roleLabel: '', tenantRef: 'org-a', privilege: 'member' },
  ...{ authKind: 'login', originAllowlist: [ORIGIN], signInCheck: null },
  loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test`, ...loginConfig },
})

/** `kovo persona test --json` for `people`, whose checks the server answers with `answers`. */
async function personaTest(t: TestContext, people: ReturnType<typeof row>[], answers: object[]) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const { origin: url } = await listenDisposable(t, async (req, res) => {
    for await (const _chunk of req);
    const name = names.get(new URL(req.url!, 'http://x').pathname.split('/').at(-1)!)
    const checked = { origin: ORIGIN, path: '/', method: 'GET', status: 200, signIn: null }
    const result =
      name === 'testPersonaAuthAction' ? { ...checked, ...answers.shift() } : { personas: people }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result }).t))
  })
  const home = tempDir(t)
  let stdout = ''
  const at = ['--project', PROJECT, '--url', url, '--token', 'a'.repeat(64), '--dir', home]
  await runCli(['persona', 'test', ...people.map(p => p.handle), ...at, '--json'], {
    ...{ env: {}, homedir: home, cwd: home, sleep: async () => {} },
    ...{ stdout: (chunk: string) => (stdout += chunk), stderr: () => {} },
  })
  const env = JSON.parse(stdout)
  assert.deepEqual(repeatedFacts(env), [], stdout)
  return env.data
}

test('each persona says whether Kovo reused its session or signed in', async t => {
  const reused = { outcome: 'ok', session: 'reused' }
  const signedIn = { outcome: 'ok', session: 'signed_in' }
  const one = await personaTest(t, [row('ada')], [reused])
  assert.equal(one.check.session, 'reused')
  assert.match(one.message, /Kovo reused the session it already held, with no new sign-in\./)
  const fresh = await personaTest(t, [row('ada')], [signedIn])
  assert.equal(fresh.check.session, 'signed_in')
  assert.match(fresh.message, /Kovo signed in for this check\./)

  const several = await personaTest(
    t,
    ['ada', 'bob', 'carol'].map(handle => row(handle)),
    [signedIn, reused, signedIn],
  )
  assert.deepEqual(
    several.checks.map((c: { check: { session: string } }) => c.check.session),
    ['signed_in', 'reused', 'signed_in'],
  )
  assert.match(
    several.message,
    /^All 3 personas sign in\. Kovo signed in for this check: ada, carol\./,
  )
  assert.match(several.message, /with no new sign-in: bob\./)

  // A server that does not say, or a check without a sign-in, claims neither.
  const silent = await personaTest(t, [row('ada')], [{ outcome: 'ok' }])
  assert.equal(silent.check.session, null)
  assert.doesNotMatch(silent.message, /reused|for this check/)
})

test('an always-different page is not said to look the same signed out', async t => {
  const varies = { outcome: 'inconclusive', session: 'signed_in', signedOut: 'varies' }
  const { message } = await personaTest(t, [row('ada')], [varies])
  assert.match(message, /but the page answers every request differently, even signed out, so Kovo/)
  const same = await personaTest(t, [row('ada')], [{ ...varies, signedOut: 'same' }])
  assert.match(same.message, /but the page looks the same signed out, so Kovo/)
})

test('a throttled account without a secret is not told to keep one', async t => {
  const throttled = { outcome: 'rate_limited', status: null, authHint: 'The app said "wait".' }
  const secretless = row('ada', { signInVia: 'mail-link' })
  const mailed = await personaTest(t, [secretless], [throttled])
  assert.match(mailed.message, /The app said "wait"\. Keep the persona\.$/)
  const typed = await personaTest(t, [row('bob')], [throttled])
  assert.match(typed.message, /Keep the persona and its secret\.$/)
})

test('every option of a vendor question is a --json command', async t => {
  const repo = tempDir(t)
  mkdirSync(join(repo, '.kovo'))
  const manifest = { vendors: { stripe: { uses: ['customers', 'other'] } } }
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  const { questions } = await settleLabVendors(repo)
  assert.deepEqual(
    questions[0].options.map((o: { command: string }) => o.command),
    ['fake', 'test', 'off'].map(use => `kovo lab vendor stripe --use ${use} --json`),
  )
})
