/**
 * `kovo persona test` with several accounts says each thing once (hermetic: the CLI against a loopback fake of the server
 * functions):
 *   - accounts with the same outcome and advice are one group, with one command that tests them all;
 *   - different outcomes stay separate, and each account's own fact stays on its entry;
 *   - an entry carries what the next step needs, never the account view or a sign-in state read before the check.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { cmdPersonaTest } from '../packages/cli/src/persona.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { listenDisposable } from './helpers/disposable.ts'
import { repeatedFacts } from './helpers/envelope-repeats.ts'

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'
const HANDLES = ['ada', 'alice', 'bob']
const row = (handle, over = {}) => ({
  id: `id-${handle}`,
  handle,
  roleLabel: 'member',
  tenantRef: 'org-a',
  privilege: 'member',
  authKind: 'login',
  loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test` },
  originAllowlist: [ORIGIN],
  signInCheck: null,
  ...over,
})

/** `kovo persona test` of every persona; `answers` maps a handle to the server's check. */
async function personaTest(t, personas, answers, json = true) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const { port } = await listenDisposable(
    t,
    (req, res) => {
      const chunks = []
      req.on('data', chunk => chunks.push(chunk))
      req.on('end', () => {
        const name = names.get(new URL(req.url, 'http://x').pathname.split('/').at(-1))
        let result = { personas }
        if (name === 'testPersonaAuthAction') {
          const { data } = wire.decodePayload(JSON.parse(Buffer.concat(chunks).toString('utf8')))
          const persona = personas.find(p => p.id === data.personaId)
          const answer = answers[persona.handle]
          persona.signInCheck = { outcome: answer.outcome, path: '/', checkedAt: 1 }
          result = { origin: ORIGIN, path: '/', status: 200, signIn: null, ...answer }
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(wire.encodePayload({ result }).t))
      })
    },
    { host: '127.0.0.1' },
  )
  const home = mkdtempSync(join(tmpdir(), 'kovo-grouped-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  let stdout = ''
  let stderr = ''
  const ctx = createContext({
    env: {},
    homedir: home,
    cwd: home,
    sleep: async () => {},
    stdout: text => (stdout += text),
    stderr: text => (stderr += text),
  })
  const url = `http://127.0.0.1:${port}`
  const flags = { dir: home, url, token: 'a'.repeat(64), project: PROJECT, json }
  const code = await cmdPersonaTest(
    ctx,
    flags,
    personas.map(p => p.handle),
  )
  if (!json) return { code, stdout, stderr }
  const env = JSON.parse(stdout)
  assert.deepEqual(repeatedFacts(env), [], stdout)
  return { code, stdout, env }
}

const all = answer => Object.fromEntries(HANDLES.map(handle => [handle, answer]))
const unsure = { outcome: 'inconclusive' }
const rejected = { outcome: 'rejected', status: null }
const count = (text, part) => text.split(part).length - 1
const testAll = `kovo persona test ada alice bob --project ${PROJECT}`
/** The two ways to name a better request for the accounts of `again`. */
const otherRequest = again => [
  `${again} --verify-path '/<path>' --json`,
  `${again} --verify 'POST /<path>' --verify-body '{}' --verify-read-only --json`,
]

test('three accounts with one inconclusive outcome are one group that names its commands once', async t => {
  const people = HANDLES.map(handle => row(handle))
  const { code, stdout, env } = await personaTest(t, people, all(unsure))
  assert.equal(code, 7)
  assert.match(
    env.data.message,
    /^Kovo cannot tell yet whether 3 of 3 personas sign in\. ada, alice, bob reached http:\/\/app-a-web:3000\/ \(HTTP 200\), but/,
  )
  assert.deepEqual(
    env.remediation.map(r => r.command),
    [...otherRequest(testAll), null],
  )
  assert.equal(count(stdout, 'looks the same signed out'), 1)
  assert.equal(count(stdout, 'Retry with a page only signed-in users can open'), 1)
  assert.deepEqual(
    env.data.checks.map(c => [c.persona, c.status, c.check.outcome, c.message]),
    HANDLES.map(handle => [
      {
        ...{ handle, id: `id-${handle}`, tenantRef: 'org-a' },
        ...{ privilege: 'member', authKind: 'login' },
      },
      'inconclusive',
      'inconclusive',
      undefined,
    ]),
  )
  // The per-account entries grow with the accounts; the words do not.
  const one = await personaTest(t, [row('ada')], all(unsure))
  const words = e => e.data.message.length + e.remediation.reduce((n, r) => n + r.message.length, 0)
  assert.ok(words(env) < 1.5 * words(one.env), `${words(env)} against ${words(one.env)}`)
})

test('no entry says a sign-in state or an account field the next step does not need', async t => {
  const people = [row('ada'), row('alice', { roleLabel: 'Billing agent' }), row('bob')]
  const many = await personaTest(t, people, all(unsure))
  const one = await personaTest(t, [row('ada')], all(unsure))
  for (const { stdout } of [many, one])
    assert.doesNotMatch(stdout, /untested|accountKey|originAllowlist|adapter|entitlement/)
  assert.deepEqual(one.env.data.persona, many.env.data.checks[0].persona)
  assert.deepEqual(
    many.env.data.checks.map(c => c.persona.roleLabel),
    [undefined, 'Billing agent', undefined],
  )
})

test('different outcomes are separate groups, each with its own accounts and command', async t => {
  const people = [...HANDLES, 'carl', 'dora'].map(handle => row(handle))
  const answers = {
    ada: unsure,
    alice: rejected,
    bob: unsure,
    carl: rejected,
    dora: { outcome: 'ok' },
  }
  const { code, env } = await personaTest(t, people, answers)
  assert.equal(code, 1)
  assert.match(
    env.data.message,
    /^1 of 5 personas sign in; 2 do not sign in \(alice, carl\); Kovo cannot tell yet whether 2 sign in \(ada, bob\)\. .*ada, bob reached .* alice, carl did not sign in \(rejected\)/,
  )
  assert.deepEqual(
    env.remediation.map(r => r.command),
    [
      ...otherRequest(`kovo persona test ada bob --project ${PROJECT}`),
      null,
      ...['alice', 'carl'].map(h => `kovo persona remove ${h} --project ${PROJECT} --json`),
    ],
  )
  assert.match(env.remediation[0].message, /^ada, bob: Retry /)
  assert.match(env.remediation[3].message, /^alice, carl: Remove the persona/)
})

test('one group whose fix is a command gets that command for every account', async t => {
  const answer = { outcome: 'blocked', status: null }
  const { env } = await personaTest(
    t,
    HANDLES.map(handle => row(handle)),
    all(answer),
  )
  assert.deepEqual(
    env.remediation.map(r => r.command),
    [`${testAll} --json`],
  )
})

test('an account another one repeats stays in its group, with that fact on its own entry', async t => {
  const eve = row('eve', { loginConfig: { adapter: 'browser_session', email: 'alice@app-a.test' } })
  const blocked = { outcome: 'blocked', status: null }
  const { env } = await personaTest(t, [row('alice'), row('bob'), eve], {
    alice: blocked,
    bob: blocked,
  })
  const { message, checks } = env.data
  assert.match(message, / alice, bob did not sign in \(blocked\)\. .* Kovo did not sign eve in/)
  assert.match(message, /Same account as another persona: alice, eve\. Read their message in/)
  assert.match(checks[0].message, /^eve is the same account as alice/)
  assert.equal(checks[1].message, undefined)
  assert.match(checks[2].message, /^eve is the same account as alice .* fresh secret does not help/)
  assert.deepEqual(
    env.remediation.map(r => r.command),
    ['test alice bob', 'remove eve'].map(c => `kovo persona ${c} --project ${PROJECT} --json`),
  )
})

test('the terminal says a group in a few lines', async t => {
  const { code, stdout, stderr } = await personaTest(
    t,
    HANDLES.map(h => row(h)),
    all(unsure),
    false,
  )
  assert.deepEqual([code, stdout], [7, ''])
  const lines = stderr.trimEnd().split('\n')
  assert.equal(lines.length, 5, stderr)
  assert.match(lines[1], /^ada, alice, bob reached/)
  assert.ok(lines[2].includes(testAll))
})

test('the first sentence counts what Kovo knows of each account, and no more', async t => {
  const refused = { outcome: 'expired', status: 401 }
  const signedIn = { outcome: 'ok' }
  const cases = [
    [all(signedIn), 'All 3 personas sign in.'],
    [all(rejected), '3 of 3 personas do not sign in.'],
    [all(refused), '3 of 3 personas signed in, but did not pass the check.'],
    [
      { ada: signedIn, alice: signedIn, bob: rejected },
      '2 of 3 personas sign in; 1 does not sign in (bob).',
    ],
    [
      { ada: signedIn, alice: refused, bob: unsure },
      '1 of 3 personas sign in; 1 signed in, but did not pass the check (alice); Kovo cannot tell yet whether 1 signs in (bob).',
    ],
    [
      { ada: unsure, alice: unsure, bob: { outcome: 'refused' } },
      'Kovo cannot tell yet whether 2 of 3 personas sign in (ada, alice); Kovo did not check 1 (bob).',
    ],
  ]
  for (const [answers, sentence] of cases) {
    const people = HANDLES.map(handle => row(handle))
    const { env } = await personaTest(t, people, answers)
    assert.ok(env.data.message.startsWith(sentence), env.data.message)
  }
})

test('a session refused after a good sign-in is not called expired; the outcome stays for agents', async t => {
  const refused = { outcome: 'expired', status: 401 }
  const { env } = await personaTest(t, [row('ada')], { ada: refused })
  assert.match(
    env.data.message,
    /^Persona ada signed in, but .* \(HTTP 401\) refused the session\. /,
  )
  assert.doesNotMatch(env.data.message, /expired/)
  assert.equal(env.data.check.outcome, 'expired')
})

test('what Kovo held back of a sign-in that worked is said once, whether the check passes or not', async t => {
  const why = 'the sign-in had already been answered, so the POST was not sent'
  const kind = { makesNothing: false, toOwnPage: false }
  const asked = { method: 'POST', url: `${ORIGIN}/api/records`, reason: why, ...kind }
  const lost = { session: 'signed_in', heldBack: [asked] }
  const said = 'Kovo held back POST /api/records ('
  const lacks = 'so the app may lack what it would have made.'
  for (const outcome of ['ok', 'inconclusive']) {
    const { env } = await personaTest(t, [row('ada')], { ada: { outcome, ...lost } })
    assert.equal(env.status, outcome)
    assert.ok(env.data.message.includes(`While ada signed in, ${said}`), env.data.message)
    assert.ok(env.data.message.includes(lacks), env.data.message)
    assert.deepEqual(env.data.check.heldBack, [asked])
  }
  const several = {
    ada: { outcome: 'ok', ...lost },
    alice: { outcome: 'ok', heldBack: [asked, { ...asked, method: 'PUT' }] },
    bob: { outcome: 'inconclusive', ...lost },
  }
  const people = () => HANDLES.map(handle => row(handle))
  const { env } = await personaTest(t, people(), several)
  assert.equal(count(env.data.message, said), 1)
  assert.ok(env.data.message.includes(`While ada, bob signed in, ${said}`), env.data.message)
  assert.match(env.data.message, /While alice signed in, .* and 1 more request of the page/)
  // A terminal shows no data, so it has the reason.
  const { stderr } = await personaTest(t, people(), several, false)
  assert.ok(stderr.includes(`${said}${why}), ${lacks}`), stderr)
  // What can have made nothing, as the last call of Clerk's library, is in the data and gets no warning; the app's own write does.
  const empty = { ...asked, url: `${ORIGIN}/sign-in`, makesNothing: true }
  const quiet = await personaTest(t, [row('ada')], { ada: { outcome: 'ok', heldBack: [empty] } })
  assert.doesNotMatch(quiet.env.data.message, /held back/)
  assert.deepEqual(quiet.env.data.check.heldBack, [empty])
  const { makesNothing: _, toOwnPage: __, ...unsaid } = asked
  const beside = { outcome: 'ok', heldBack: [empty, unsaid] }
  const mixed = await personaTest(t, [row('ada')], { ada: beside })
  assert.ok(mixed.env.data.message.includes(`While ada signed in, ${said}`), mixed.env.data.message)
  assert.doesNotMatch(mixed.env.data.message, /more request/)
  assert.deepEqual(mixed.env.data.check.heldBack, [empty, asked])
  // An older server says nothing of it, and neither does Kovo.
  const older = await personaTest(t, [row('ada')], { ada: { outcome: 'ok' } })
  assert.doesNotMatch(older.env.data.message, /held back/)
  assert.deepEqual(older.env.data.check.heldBack, [])
})

test('what pages asked of their own addresses is said once for the app, and as no loss', async t => {
  const why = 'the sign-in was over, so the POST was not sent'
  const own = { method: 'POST', url: `${ORIGIN}/home`, reason: why }
  const read = { ...own, makesNothing: false, toOwnPage: true }
  const loss = { ...own, url: `${ORIGIN}/api/records`, makesNothing: false, toOwnPage: false }
  const answers = {
    ada: { outcome: 'ok', heldBack: [read] },
    alice: { outcome: 'ok', heldBack: [read, loss] },
    bob: { outcome: 'ok', heldBack: [{ ...read, url: `${ORIGIN}/admin` }] },
  }
  const people = HANDLES.map(handle => row(handle))
  const { message } = (await personaTest(t, people, answers)).env.data
  assert.equal(count(message, 'Kovo did not send'), 1, message)
  assert.match(message, /Kovo did not send POST \/home, POST \/admin, which pages of the app sent/)
  assert.match(message, /While alice signed in, Kovo held back POST \/api\/records \(/)
  assert.equal(count(message, 'may lack'), 1, message)
})

test('a last page that did not open is a warning of a sign-in that stays good', async t => {
  const reason =
    'Kovo did not allow it ("http://0.0.0.0:3000" is no origin the sign-in may navigate to)'
  const ended = { outcome: 'ok', unopenedPage: { address: '0.0.0.0:3000/router', reason } }
  const answers = { ada: ended, alice: ended, bob: { outcome: 'ok' } }
  const people = HANDLES.map(handle => row(handle))
  const { env } = await personaTest(t, people, answers)
  assert.equal(env.status, 'ok')
  assert.match(
    env.data.message,
    /At the end of the sign-in of ada, alice, the app led .* to 0\.0\.0\.0:3000\/router, and that page did not open: Kovo did not allow it \(.*KOVO_APP_URL.*KOVO_HOST_<SERVICE>/,
  )
  assert.equal(count(env.data.message, 'did not open'), 1)
  assert.deepEqual(env.data.checks[0].check.unopenedPage, '0.0.0.0:3000/router')
  assert.equal(env.data.checks[2].check.unopenedPage, null)
})

test('a check that fails right after a sign-in does not say that anything expired', async t => {
  const fresh = { outcome: 'expired', status: 302, session: 'signed_in' }
  const { env } = await personaTest(t, [row('ada')], { ada: fresh })
  assert.match(env.data.message, /^Persona ada did not sign in at /)
  assert.doesNotMatch(env.data.message, /expired/)
  const held = await personaTest(t, [row('ada')], { ada: { ...fresh, session: null } })
  assert.match(held.env.data.message, /did not sign in \(expired\) at /)
})

test("a sign-in that the lab's provider or the app's page stopped reaches the agent in their words, and blames no account", async t => {
  const saw = (step, cause) => ({
    ...{ step, url: 'http://app-a-web:3000/login', httpStatus: 200, pageLoad: 'finished', cause },
    inputs: { identifier: false, password: false, oneTimeCode: false, ssoLink: false },
  })
  const answer = {
    ...{ responder: 'identity_provider', method: 'GET', url: 'http://mock-idp:8080/authorize' },
    ...{ status: 400, codes: ['invalid_request'], message: 'redirect_uri is not registered' },
  }
  const returnTo = `${ORIGIN}/callback`
  for (const [signIn, authHint, advice] of [
    [
      saw('provider_control', { kind: 'no_provider_control', scriptHosts: [] }),
      'The page itself threw an error: "sdk-js must run on a secure origin". Set `"secureAddress": true`',
      /correct that error first/,
    ],
    [
      saw('provider_control', { kind: 'provider_refused_app', answer, returnTo }),
      'It answered GET http://mock-idp:8080/authorize with HTTP 400 and said "redirect_uri is not registered"',
      /do not change the account.*the app asks for http:\/\/app-a-web:3000\/callback/,
    ],
    [
      saw('completion', { kind: 'no_session_after_provider' }),
      'The app answered POST http://app-a-web:3000/callback with HTTP 500',
      /the account and its secret are not the problem/,
    ],
  ]) {
    const failed = { outcome: 'failed', path: null, status: null, signIn, authHint }
    const { env } = await personaTest(t, [row('ada')], { ada: failed })
    assert.equal(env.status, 'error')
    assert.ok(env.data.message.includes(authHint), env.data.message)
    assert.match(env.data.message, /ada did not sign in/)
    assert.doesNotMatch(env.data.message, /sign-in itself worked/)
    assert.match(env.remediation[0].message, advice)
  }
})
