/**
 * Accounts are compared by who they are, and a throttled sign-in is never a credential problem (hermetic: the CLI
 * against a fake server function table with a fake clock, and the sign-in adapters' rate-limit reading):
 *   - one email in two spellings is one account, counted once and listed;
 *   - a `429` (or an error with `Retry-After`) is reported with the wait the server asked for;
 *   - `kovo persona test` with several accounts waits exactly that long between sign-ins.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { cmdPersonaTest } from '../packages/cli/src/persona.mjs'
import { personaCoverage, personaView } from '../packages/cli/src/persona-scan.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { jsonLoginStrategy } from '../src/server/boundary/auth/persona-auth-json.ts'
import {
  rateLimitAnswer,
  signInRateLimit,
} from '../src/server/boundary/auth/sign-in-rate-limit.ts'

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'
const row = (handle, tenantRef, email) => ({
  id: `id-${handle}`,
  handle,
  roleLabel: handle,
  tenantRef,
  privilege: 'member',
  authKind: 'login',
  loginConfig: { adapter: 'browser_session', email },
  originAllowlist: [ORIGIN],
  signInCheck: { outcome: 'ok', path: '/', checkedAt: 1, accountKeys: [] },
})

test('one email in another case or with spaces around it is one account, not a second tenant', () => {
  for (const spelling of ['ADA@app-a.test', '  ada@App-A.test ']) {
    const coverage = personaCoverage(
      [row('ada', 'lab-a', 'ada@app-a.test'), row('ada-b', 'lab-b', spelling)].map(personaView),
    )
    assert.equal(coverage.kind, 'thin', spelling)
    assert.deepEqual(coverage.pairs, [])
    assert.deepEqual(coverage.accounts.duplicates, [['ada', 'ada-b']])
  }
  const distinct = personaCoverage(
    [row('ada', 'lab-a', 'ada@app-a.test'), row('bob', 'lab-b', 'BOB@app-a.test')].map(personaView),
  )
  assert.deepEqual([distinct.kind, distinct.accounts.duplicates], ['covered', []])
})

test('a rate limit is read from the status and standard headers, with the wait exactly as asked', () => {
  const now = Date.UTC(2026, 11, 1)
  const read = (status, headers) => rateLimitAnswer(status, Object.entries(headers), now)
  assert.deepEqual(read(429, { 'Retry-After': '3600' }), { status: 429, retryAfterSec: 3600 })
  const date = new Date(now + 90_000).toUTCString()
  assert.deepEqual(read(503, { 'retry-after': date }), { status: 503, retryAfterSec: 90 })
  assert.deepEqual(read(429, {}), { status: 429, retryAfterSec: null })
  assert.equal(read(401, { 'x-ratelimit-reset': '60' }), null)
  assert.equal(read(200, { 'retry-after': '5' }), null)
})

test('the longest wait counts, other origins never do, and a later accepted sign-in is not stopped', () => {
  const exchange = (url, status, headers, value) => ({
    method: 'POST',
    url,
    status,
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: headers,
    requestBody: JSON.stringify({ email: value }),
  })
  const read = exchanges =>
    signInRateLimit({
      exchanges,
      typed: ['ada@app-a.test'],
      responderOf: origin => (origin === ORIGIN ? 'app' : null),
    })
  const throttled = exchange(
    `${ORIGIN}/email-check?x=1`,
    429,
    { 'retry-after': '60' },
    'ada@app-a.test',
  )
  const other = exchange(`${ORIGIN}/config`, 429, { 'retry-after': '5' }, 'x')
  const limit = read([throttled, other])
  assert.deepEqual([limit.retryAfterSec, limit.stoppedSignIn], [60, true])
  assert.match(
    limit.message,
    /POST http:\/\/app-a-web:3000\/email-check with HTTP 429 and asked to wait 60 s/,
  )
  const accepted = exchange(`${ORIGIN}/email-check`, 200, {}, 'ada@app-a.test')
  assert.equal(read([throttled, accepted]).stoppedSignIn, false)
  assert.equal(read([exchange('http://ads.test/x', 429, {}, 'ada@app-a.test')]), null)
})

test('a throttled JSON login is rate limiting, not a failed login', async () => {
  const deps = {
    timeoutMs: 1_000,
    killSwitch: { assertAllowed: () => {} },
    assertCredentialTarget: async url => ({ url: new URL(url), addresses: [] }),
    credentialFetch: async () =>
      new Response('{"error":"slow down"}', { status: 429, headers: { 'retry-after': '30' } }),
    mfaAbortMessage: () => 'mfa',
  }
  const persona = { id: 'p1', handle: 'ada', originAllowlist: [ORIGIN] }
  const config = { adapter: 'json', email: 'ada@app-a.test', loginUrl: `${ORIGIN}/login` }
  await assert.rejects(
    jsonLoginStrategy(deps, persona, config, 'ada@app-a.test', 'made-up', ORIGIN, 'local_lab'),
    error => error.code === 'RATE_LIMITED' && error.retryAfterSec === 30,
  )
})

/** `kovo persona test <refs>` against a fake server that answers each sign-in from `answers`, on a fake clock. */
async function personaTest(t, refs, answers, json = true) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const timeline = []
  const server = createServer((req, res) => {
    const chunks = []
    req.on('data', chunk => chunks.push(chunk))
    req.on('end', () => {
      const name = names.get(new URL(req.url, 'http://x').pathname.split('/').at(-1))
      let result = {
        personas: ['ada', 'alice', 'bob'].map(h => row(h, 'lab-a', `${h}@app-a.test`)),
      }
      if (name === 'testPersonaAuthAction') {
        const { data } = wire.decodePayload(JSON.parse(Buffer.concat(chunks).toString('utf8')))
        timeline.push(data.personaId.slice(3))
        result = { origin: ORIGIN, path: '/', status: 200, signIn: null, ...answers.shift() }
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload({ result }).t))
    })
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  const home = mkdtempSync(join(tmpdir(), 'kovo-rate-limit-'))
  t.after(() => {
    rmSync(home, { recursive: true, force: true })
    server.closeAllConnections()
    return new Promise(done => server.close(done))
  })
  let stdout = ''
  let stderr = ''
  const ctx = createContext({
    env: {},
    homedir: home,
    cwd: home,
    sleep: async ms => void timeline.push(ms),
    stdout: text => (stdout += text),
    stderr: text => (stderr += text),
  })
  const url = `http://127.0.0.1:${server.address().port}`
  const flags = { dir: home, url, token: 'a'.repeat(64), project: PROJECT, json }
  const code = await cmdPersonaTest(ctx, flags, refs)
  return { code, timeline, stdout, stderr }
}

const signedIn = { ok: true, outcome: 'ok', authHint: '' }
const limited = retryAfterSec => ({
  ok: false,
  outcome: 'rate_limited',
  retryAfterSec,
  authHint: 'The app is rate limiting Kovo: it answered POST /email-check with HTTP 429.',
})

test('one throttled account is reported with its wait and never asks for a new secret', async t => {
  const r = await personaTest(t, ['ada'], [limited(60)])
  const env = JSON.parse(r.stdout)
  assert.equal(r.code, 1)
  assert.deepEqual(r.timeline, ['ada'])
  assert.deepEqual([env.data.check.outcome, env.data.check.retryAfterSec], ['rate_limited', 60])
  assert.match(env.data.message, /was not checked \(rate_limited\).*HTTP 429.*Keep the persona/)
  assert.match(env.remediation[0].message, /^Wait 60 seconds, then test again/)
  assert.doesNotMatch(r.stdout, /persona remove|fresh secret/)
  const silent = await personaTest(t, ['ada'], [limited(null)])
  assert.match(
    JSON.parse(silent.stdout).remediation[0].message,
    /^Wait until the app accepts sign-ins/,
  )
})

test('several accounts wait as long as the server asks, then go on', async t => {
  const r = await personaTest(
    t,
    ['ada', 'alice', 'bob', 'ada'],
    [signedIn, limited(3_600), signedIn, signedIn],
  )
  assert.deepEqual(r.timeline, ['ada', 'alice', 3_600_000, 'alice', 'bob'])
  const env = JSON.parse(r.stdout)
  assert.equal(r.code, 0, r.stdout)
  assert.deepEqual(
    env.data.checks.map(c => [c.persona.handle, c.status]),
    [
      ['ada', 'ok'],
      ['alice', 'ok'],
      ['bob', 'ok'],
    ],
  )
  assert.match(r.stderr, /waiting 3600 s as it asked, then testing alice/)
})

test('an account still throttled after the wait it was given is reported, and the next one waits too', async t => {
  const answers = [limited(10), limited(20), signedIn]
  const r = await personaTest(t, ['ada', 'bob'], answers, false)
  assert.deepEqual(r.timeline, ['ada', 10_000, 'ada', 20_000, 'bob'])
  assert.equal(r.code, 1)
  assert.match(
    r.stderr,
    /1 of 2 personas sign in; not ada\.\nPersona ada was not checked \(rate_limited\)/,
  )
})
