/**
 * A page named for one check that refuses the persona's role leaves its last good check in place (loopback app, no
 * Chromium). Only a session the page of that good check still answers proves it was the role: a dead session, a failed
 * sign-in and a persona with no good check before are recorded as they are.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona, listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { scriptedSignInBrowser } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

const load = (file: string) =>
  import(pathToFileURL(join(import.meta.dirname, '..', 'packages', 'cli', 'src', file)).href)
const { runCli } = await load('cli.mjs')
const { personaView } = await load('persona-scan.mjs')
const wire = await load('wire.mjs')

const TOKEN = 'lab-token-of-ada-51c'
const MANAGERS_ONLY = { path: '/reports' }

/** An app whose `/me` any member opens and whose `/reports` only a manager does; Ada is an ordinary member. */
async function app(t: TestContext, authKind: 'login' | 'bearer') {
  /** `refuseAll`: every page answers 403, as some apps do to a dead session; `refuseSignIn`: the password is wrong now. */
  const now = { refuseAll: false, refuseSignIn: false, meStatus: 200, refusal: '{}' }
  let signIns = 0
  const { origin } = await listenDisposable(t, async (req, res) => {
    for await (const _chunk of req);
    const answer = (status: number, body: string) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(body)
    if (req.url === '/auth/sign_in') {
      if (now.refuseSignIn) return void answer(401, '{}')
      signIns += 1
      return void answer(200, '{}')
    }
    // Only a session this app issued: the scripted browser holds one more than the sign-ins counted before it.
    const session = Number(/sid=s(\d+)$/.exec(req.headers.cookie ?? '')?.[1] ?? 0)
    const known =
      (session > 0 && session <= signIns) || req.headers.authorization === `Bearer ${TOKEN}`
    if (now.refuseAll) return void answer(403, '{}')
    if (req.url === '/me')
      return void answer(known ? now.meStatus : 401, known ? '{"id":7,"name":"Ada"}' : '{}')
    if (req.url === '/reports') return void answer(known ? 403 : 401, now.refusal)
    if (req.url === '/billing') return void answer(401, '{}')
    answer(200, '<div id="app"></div>')
  })
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-role-refusal-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Role refusal', seeds: [origin] },
    environment: 'local-lab',
  })
  const login = { adapter: 'browser_session' as const, email: 'ada@app-a.test' }
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ originAllowlist: [origin], authKind, secret: TOKEN, canaryMarkers: [] },
    ...(authKind === 'login' ? { loginConfig: login } : {}),
  })
  const manager = new PersonaAuthManager({
    launchBrowser: scriptedSignInBrowser(origin, {
      signedIn: async () => {},
      get cookies() {
        return now.refuseSignIn ? [] : [{ name: 'sid', value: `s${signIns + 1}` }]
      },
    }),
    timeoutMs: 2_000,
    resolveHost: async () => ['127.0.0.1'],
  })
  const stored = () => listProjectPersonas(storage, projectId).find(p => p.id === personaId)
  return {
    now,
    check: (over: { path?: string; fresh?: boolean }) =>
      testPersonaAuth(
        ...([storage, new RequestBroker({ rejectUnauthorized: false })] as const),
        { projectId, personaId, ...over },
        manager,
      ),
    recorded: () => stored()?.signInCheck,
    stored,
    view: () => personaView(stored()),
  }
}

for (const authKind of ['login', 'bearer'] as const) {
  test(`a page that refuses the role leaves the last good check of a ${authKind} account`, async t => {
    const site = await app(t, authKind)
    const good = await site.check({ path: '/me' })
    assert.equal(good.outcome, 'ok', good.authHint)
    const before = site.recorded()
    const refused = await site.check(MANAGERS_ONLY)
    assert.deepEqual(
      [refused.ok, refused.outcome, refused.status, refused.path, refused.stillGoodAt],
      [false, 'rejected', 403, '/reports', '/me'],
      refused.authHint,
    )
    assert.deepEqual(site.recorded(), before)
    assert.equal(site.view().signIn.state, 'working')
    assert.equal(site.view().verifyPath, '/me', 'the refused page is not saved')
  })

  test(`a ${authKind} account whose session every page refuses is recorded as refused`, async t => {
    const site = await app(t, authKind)
    assert.equal((await site.check({ path: '/me' })).outcome, 'ok')
    site.now.refuseAll = true
    const { outcome, stillGoodAt } = await site.check(MANAGERS_ONLY)
    assert.deepEqual([outcome, stillGoodAt], ['rejected', null])
    assert.equal(site.recorded()?.outcome, 'rejected')
    assert.equal(site.recorded()?.path, '/reports')
  })

  test(`a refused page never makes a ${authKind} account with no good check a working one`, async t => {
    const site = await app(t, authKind)
    for (let i = 0; i < 2; i += 1) {
      const { outcome, stillGoodAt } = await site.check(MANAGERS_ONLY)
      assert.deepEqual([outcome, stillGoodAt], ['rejected', null])
      assert.equal(site.recorded()?.outcome, 'rejected')
    }
  })
}

test('a last good page that cannot be read now proves nothing', async t => {
  const site = await app(t, 'bearer')
  assert.equal((await site.check({ path: '/me' })).outcome, 'ok')
  site.now.meStatus = 500
  assert.equal((await site.check(MANAGERS_ONLY)).stillGoodAt, null)
  assert.equal(site.recorded()?.outcome, 'rejected')
})

test('a 401 on the named page is recorded: it refuses the session, not the role', async t => {
  const site = await app(t, 'login')
  assert.equal((await site.check({ path: '/me' })).outcome, 'ok')
  const { outcome, stillGoodAt } = await site.check({ path: '/billing' })
  assert.deepEqual([outcome, stillGoodAt], ['expired', null])
  assert.equal(site.recorded()?.outcome, 'expired')
})

test('a sign-in that fails after a good check is recorded', async t => {
  const site = await app(t, 'login')
  assert.equal((await site.check({ path: '/me' })).outcome, 'ok')
  site.now.refuseSignIn = true
  const outcome = await site.check({ ...MANAGERS_ONLY, fresh: true }).then(
    r => r.outcome,
    () => 'failed',
  )
  assert.notEqual(outcome, 'ok')
  assert.equal(site.recorded()?.outcome, outcome)
})

test('kovo persona test says the last good check still counts, and never to remove the account', async t => {
  const site = await app(t, 'bearer')
  await site.check({ path: '/me' })
  let result = await site.check(MANAGERS_ONLY)
  const checkId = wire.serverFnId('testPersonaAuthAction')
  const { origin } = await listenDisposable(t, (req, res) => {
    const answer = req.url?.includes(checkId) ? result : { personas: [site.stored()] }
    res.writeHead(200, { 'content-type': 'application/json' })
    req.resume().on('end', () => res.end(JSON.stringify(wire.encodePayload({ result: answer }).t)))
  })
  const home = mkdtempSync(join(tmpdir(), 'kovo-role-refusal-cli-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const at = ['--project', randomUUID(), '--url', origin, '--token', 'a'.repeat(64), '--dir', home]
  const personaTest = async () => {
    let out = ''
    await runCli(['persona', 'test', 'ada', '--verify-path', '/reports', ...at, '--json'], {
      ...{ env: {}, homedir: home, cwd: home, sleep: async () => {} },
      ...{ stdout: (text: string) => (out += text), stderr: () => {} },
    })
    const envelope = JSON.parse(out)
    assert.equal(envelope.data.check.outcome, 'page_refused', out)
    return envelope
  }
  const { data, remediation } = await personaTest()
  assert.match(data.message, /refused this persona \(likely the role\).* on \/me, still passes/)
  assert.doesNotMatch(JSON.stringify(remediation), /remove/)

  // What the app says of its refusal stands in the place of the guess.
  site.now.refusal = '{"message":"You are in no team yet."}'
  result = await site.check(MANAGERS_ONLY)
  const quoted = JSON.stringify(await personaTest())
  assert.match(
    quoted,
    /refused this persona and said \\"You are in no team yet\.\\", so the sign-in/,
  )
  assert.doesNotMatch(quoted, /likely the role|this role/)
})

test('a refusal carries what the app said, without a secret, and nothing for a page or an empty body', async t => {
  const site = await app(t, 'bearer')
  for (const [body, said] of [
    ['{"message":"You are in no team yet."}', 'You are in no team yet.'],
    ['{"error":"You are in no team yet."}', 'You are in no team yet.'],
    ['<!doctype html><title>403</title><p>You are in no team yet.</p>', null],
    ['', null],
    [
      `{"message":"The token ${TOKEN} is in no team."}`,
      /^The token \S*\[\S+\]\S* is in no team\.$/,
    ],
  ] as const) {
    site.now.refusal = body
    const { refusal, authHint, outcome } = await site.check(MANAGERS_ONLY)
    assert.equal(outcome, 'rejected')
    if (said instanceof RegExp) assert.match(refusal ?? '', said)
    else assert.equal(refusal, said, body)
    assert.ok(!`${refusal} ${authHint}`.includes(TOKEN), authHint)
    // Kovo's guess at the cause is only for a refusal without words.
    assert.equal(authHint.includes('verify credentials'), said === null, authHint)
  }
})
