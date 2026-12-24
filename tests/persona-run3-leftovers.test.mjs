/**
 * What `kovo persona test` and the coverage hint say after a full run on a real app (hermetic: the CLI against a fake
 * server function table with a fake clock, and the real sign-in check against a 127.0.0.1 app):
 *   - an account whose sign-in email another one has is reported without asking the server to sign in;
 *   - the server's own refusal stays the backstop, without words that contradict the duplicate advice;
 *   - a rate limit that was waited out is recorded on that account's entry;
 *   - a failed sign-in never reports the sign-in page's status as the check page's;
 *   - a covered set is never asked for another account.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { cmdPersonaTest } from '../packages/cli/src/persona.mjs'
import { personaCoverage, personaView } from '../packages/cli/src/persona-scan.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import {
  PersonaAuthError,
  PersonaRateLimitedError,
} from '../src/server/boundary/auth/persona-auth-types.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { repeatedFacts } from './helpers/envelope-repeats.ts'
import { withEnv } from './helpers/with-env.ts'

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'
const working = (...accountKeys) => ({ outcome: 'ok', path: '/', checkedAt: 1, accountKeys })
const row = (handle, over = {}) => ({
  id: `id-${handle}`,
  handle,
  roleLabel: handle,
  tenantRef: 'org-a',
  privilege: 'member',
  authKind: 'login',
  loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test` },
  originAllowlist: [ORIGIN],
  signInCheck: null,
  ...over,
})
const sameEmail = email => ({ loginConfig: { adapter: 'browser_session', email } })

function tempDir(t, name) {
  const dir = mkdtempSync(join(tmpdir(), `kovo-${name}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** `kovo persona test <refs> --json`; `answers` are the server's checks in order (an Error is thrown there). */
async function personaTest(t, personas, refs, answers) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const timeline = []
  const { port } = await listenDisposable(
    t,
    (req, res) => {
      const chunks = []
      req.on('data', chunk => chunks.push(chunk))
      req.on('end', () => {
        const name = names.get(new URL(req.url, 'http://x').pathname.split('/').at(-1))
        let body = { result: { personas } }
        if (name === 'testPersonaAuthAction') {
          const { data } = wire.decodePayload(JSON.parse(Buffer.concat(chunks).toString('utf8')))
          timeline.push(data.personaId.slice(3))
          const answer = answers.shift()
          const persona = personas.find(p => p.id === data.personaId)
          const outcome = answer instanceof Error ? 'failed' : answer.outcome
          persona.signInCheck = { ...working(), outcome }
          body =
            answer instanceof Error
              ? { error: { message: answer.message } }
              : { result: { origin: ORIGIN, path: '/', status: 200, signIn: null, ...answer } }
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(wire.encodePayload(body).t))
      })
    },
    { host: '127.0.0.1' },
  )
  const home = tempDir(t, 'run3')
  let stdout = ''
  const ctx = createContext({
    env: {},
    homedir: home,
    cwd: home,
    sleep: async ms => void timeline.push(ms),
    stdout: text => (stdout += text),
    stderr: () => {},
  })
  const url = `http://127.0.0.1:${port}`
  const flags = { dir: home, url, token: 'a'.repeat(64), project: PROJECT, json: true }
  const code = await cmdPersonaTest(ctx, flags, refs)
  const env = JSON.parse(stdout)
  assert.deepEqual(repeatedFacts(env), [], stdout)
  return { code, env, timeline }
}

const ok = { outcome: 'ok' }
const limited = retryAfterSec => ({ outcome: 'rate_limited', retryAfterSec, status: null })

// --- Known duplicates ---

test('an account that repeats a sign-in email is never signed in, and nothing waits for it', async t => {
  const people = [row('alice'), row('eve', sameEmail(' ALICE@app-a.test')), row('bob')]
  const answers = [limited(5), limited(7), ok]
  const { code, env, timeline } = await personaTest(t, people, ['alice', 'eve', 'bob'], answers)
  assert.equal(code, 1)
  assert.deepEqual(timeline, ['alice', 5_000, 'alice', 7_000, 'bob'])
  const eve = env.data.checks[1]
  assert.deepEqual(
    [eve.status, eve.check.outcome, eve.duplicateOf],
    ['error', 'duplicate', ['alice']],
  )
  assert.match(env.data.message, /did not sign eve in/)
  assert.match(eve.message, /same account as alice \(one sign-in email\)/)
  assert.ok(
    env.remediation.some(r => r.command === `kovo persona remove eve --project ${PROJECT} --json`),
  )
})

test('of two accounts with one email the working one is signed in, whatever the order', async t => {
  const people = [
    row('eve', sameEmail('alice@app-a.test')),
    row('alice', { signInCheck: working() }),
  ]
  const { env, timeline } = await personaTest(t, people, ['eve', 'alice'], [ok])
  assert.deepEqual(timeline, ['alice'])
  assert.deepEqual(
    env.data.checks.map(c => c.check.outcome),
    ['duplicate', 'ok'],
  )
})

test('a duplicate only a sign-in shows is still asked for, and its advice drops the server words', async t => {
  const session = { authKind: 'cookie', loginConfig: null, signInCheck: working('user:u1') }
  const people = [row('ada', session), row('ada-b', session)]
  const refusal = new Error('no request was sent. Re-mint this persona login before scanning.')
  const { env, timeline } = await personaTest(t, people, ['ada-b'], [refusal])
  assert.deepEqual(timeline, ['ada-b'])
  assert.deepEqual(env.data.duplicateOf, ['ada'])
  assert.match(
    env.data.message,
    /^Persona ada-b did not sign in\. ada-b is the same account as ada/,
  )
  assert.doesNotMatch(JSON.stringify(env), /Re-mint|no request was sent/)
})

test('a repeated email is not listed as an account to test', () => {
  const people = [
    row('alice', { signInCheck: working() }),
    row('eve', sameEmail('alice@app-a.test')),
    row('bob', { tenantRef: 'org-b' }),
  ]
  const { accounts } = personaCoverage(people.map(personaView), PROJECT)
  assert.deepEqual(accounts.duplicates, [['alice', 'eve']])
  assert.deepEqual(
    accounts.notWorking.map(p => p.handle),
    ['bob'],
  )
})

// --- Rate limits ---

test('an entry records the rate limit Kovo waited out, and null when there was none', async t => {
  const people = [row('ada'), row('bob')]
  const { code, env, timeline } = await personaTest(
    t,
    people,
    ['ada', 'bob'],
    [ok, limited(300), ok],
  )
  assert.equal(code, 0)
  assert.deepEqual(timeline, ['ada', 'bob', 300_000, 'bob'])
  assert.deepEqual(
    env.data.checks.map(c => [c.check.outcome, c.rateLimit]),
    [
      ['ok', null],
      ['ok', { waitedSec: 300, retried: true }],
    ],
  )
})

// --- The page a failed check names ---

test('a failed sign-in reports the check page as never opened, not with the sign-in page status', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const paths = []
  const { port } = await listenDisposable(
    t,
    (req, res) => {
      paths.push(req.url)
      req.resume()
      res.writeHead(req.url === '/login' ? 401 : 200, { 'content-type': 'application/json' })
      res.end('{"error":"invalid credentials"}')
    },
    { host: '127.0.0.1' },
  )
  const origin = `http://127.0.0.1:${port}`
  const storage = new Store(tempDir(t, 'run3-store'))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Rejected check', seeds: [origin] },
    environment: 'local-lab',
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ originAllowlist: [origin], authKind: 'login', secret: 'wrong-pass-1', canaryMarkers: [] },
    loginConfig: { adapter: 'json', email: 'ada@app-a.test', loginUrl: `${origin}/login` },
  })
  const broker = new RequestBroker()
  t.after(() => broker.closeTransport())
  const path = '/api/v1/profile'
  const check = manager => testPersonaAuth(storage, broker, { projectId, personaId, path }, manager)

  const real = await check(new PersonaAuthManager())
  assert.deepEqual([real.outcome, real.path, real.status], ['rejected', path, null])

  const observation = {
    ...{ step: 'completion', url: `${origin}/login`, httpStatus: 200, inputs: null },
    ...{ errorResponses: [], blockedRequests: [], providerControl: null },
  }
  for (const [outcome, error] of [
    ['rejected', new PersonaAuthError('INVALID_CREDENTIALS', 'refused', observation)],
    ['rate_limited', new PersonaRateLimitedError('throttled', 60, observation)],
    ['blocked', new PersonaAuthError('MFA_REQUIRED', 'code', observation)],
    ['failed', new PersonaAuthError('AUTH_FAILED', 'stopped', observation)],
  ]) {
    const manager = new PersonaAuthManager()
    manager.authenticatePersona = async () => {
      throw error
    }
    const result = await check(manager)
    assert.deepEqual([result.outcome, result.path, result.status], [outcome, path, null])
    assert.deepEqual([result.signIn.url, result.signIn.httpStatus], [`${origin}/login`, 200])
  }
  assert.ok(!paths.includes(path), 'the check page was never opened')
})

test('the message of a refused sign-in does not place it on the check page', async t => {
  const signIn = {
    ...{ step: 'completion', url: `${ORIGIN}/login`, httpStatus: 200 },
    inputs: { identifier: true, password: true, oneTimeCode: false, ssoLink: false },
  }
  const answer = { outcome: 'rejected', path: '/api/v1/profile', status: null, signIn }
  const { env } = await personaTest(t, [row('ada')], ['ada'], [answer])
  assert.deepEqual([env.data.check.path, env.data.check.httpStatus], ['/api/v1/profile', null])
  assert.match(
    env.data.message,
    /did not sign in \(rejected\)\. .* on http:\/\/app-a-web:3000\/login;/,
  )
  assert.doesNotMatch(env.data.message, /api\/v1\/profile|HTTP \?/)
})

// --- Coverage hint ---

test('a covered set calls another account optional; a thin one asks for it', () => {
  const check = { signInCheck: working() }
  const ada = row('ada', { ...check, privilege: 'admin' })
  const bob = row('bob', { ...check, tenantRef: 'org-b' })
  const root = row('root', {
    ...{ ...check, ...sameEmail('bob@app-a.test') },
    ...{ tenantRef: 'org-b', privilege: 'admin' },
  })
  const covered = personaCoverage([ada, row('alice', check), bob, root].map(personaView))
  assert.equal(covered.kind, 'covered')
  assert.match(
    covered.hint,
    /No distinct account has privilege admin in tenant org-b .*: a different user there is optional/,
  )
  assert.match(covered.hint, /bob and root sign in as the same account/)
  assert.doesNotMatch(covered.hint, /\badd a\b/i)
  const thin = personaCoverage([bob, root].map(personaView))
  assert.equal(thin.kind, 'thin')
  assert.match(thin.hint, /add a different user there\./)
})
