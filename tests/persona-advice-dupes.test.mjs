/**
 * What the CLI says about an account the project already has, a sign-in the API ignored, and an install that skipped
 * newer commits (hermetic: a loopback fake of the server functions, temp dirs):
 *   - a repeated account is told to become a different user, never to get a fresh secret;
 *   - `persona add` answers `data.coverage` and names the account a new email or token repeats;
 *   - a 401 on the checked page after a good sign-in points at token accounts;
 *   - `install.json` `behind` reaches the `kovo status --json` envelope as a typed warning.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { computeCredentialFingerprint } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { repeatedFacts } from './helpers/envelope-repeats.ts'

const ROOT = resolve(import.meta.dirname, '..')
const load = name => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', name)).href)
const { cmdPersonaAdd, cmdPersonaTest } = await load('persona.mjs')
const { sentCredentialKey } = await load('persona-duplicates.mjs')
const { cmdSetupStatus } = await load('setup.mjs')
const { parseInstallMetadata } = await load('version.mjs')
const { createContext } = await load('util.mjs')
const wire = await load('wire.mjs')

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'
const ok = (...accountKeys) => ({ outcome: 'ok', path: '/api/me', checkedAt: 1, accountKeys })
const login = (handle, email, signInCheck = null, tenantRef = 'org-a') => ({
  id: `id-${handle}`,
  handle,
  roleLabel: 'member',
  tenantRef,
  privilege: 'member',
  authKind: 'login',
  loginConfig: { adapter: 'browser_session', email },
  originAllowlist: [ORIGIN],
  signInCheck,
})
const token = (handle, signInCheck) => ({
  ...login(handle, '', signInCheck, 'org-b'),
  authKind: 'header',
  loginConfig: null,
})

/** A fake Kovo: `answer(persona)` is the check result, with `check` the row the server records for it. */
async function kovo(t, personas, answer = () => ({})) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const handlers = {
    projectData: () => ({ assets: [{ origin: ORIGIN, thirdParty: false }], personas }),
    registerPersona: data => {
      personas.push({
        ...login(data.handle, ''),
        ...data,
        id: `id-${data.handle}`,
        signInCheck: null,
      })
      return { id: `id-${data.handle}`, handle: data.handle }
    },
    testPersonaAuthAction: data => {
      const persona = personas.find(p => p.id === data.personaId)
      const { check, error, ...result } = answer(persona)
      persona.signInCheck = check ?? {
        outcome: result.outcome ?? 'failed',
        path: '/',
        checkedAt: 2,
        accountKeys: [],
      }
      if (error) throw new Error(error)
      return { origin: ORIGIN, path: '/api/me', status: 200, signIn: null, ...result }
    },
  }
  const server = createServer((req, res) => {
    const chunks = []
    req.on('data', chunk => chunks.push(chunk))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const raw =
        req.method === 'GET'
          ? url.searchParams.get('payload')
          : Buffer.concat(chunks).toString('utf8')
      const { data } = wire.decodePayload(JSON.parse(raw))
      let body
      try {
        body = { result: handlers[names.get(url.pathname.split('/').at(-1))](data) }
      } catch (error) {
        body = { error: { message: error.message } }
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload(body).t))
    })
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  const home = mkdtempSync(join(tmpdir(), 'kovo-dupes-'))
  t.after(async () => {
    server.closeAllConnections()
    await new Promise(done => server.close(done))
    rmSync(home, { recursive: true, force: true })
  })
  const url = `http://127.0.0.1:${server.address().port}`
  const flags = { dir: home, url, token: 'a'.repeat(64), project: PROJECT, json: true }
  const run = async command => {
    let stdout = ''
    const ctx = createContext({
      env: {},
      homedir: home,
      cwd: home,
      sleep: async () => {},
      stdout: text => (stdout += text),
      stderr: () => {},
    })
    await command(ctx)
    const env = JSON.parse(stdout)
    assert.deepEqual(repeatedFacts(env), [], stdout)
    return env
  }
  return {
    test: (...handles) => run(ctx => cmdPersonaTest(ctx, flags, handles)),
    add: (over, secret) =>
      run(ctx =>
        cmdPersonaAdd(ctx, { ...flags, 'secret-stdin': true, ...over }, [], {
          readStdin: async () => ({ kind: 'text', text: secret }),
          prompt: async () => ({ kind: 'no_tty' }),
          fetch,
        }),
      ),
  }
}

const removeEve = `kovo persona remove eve --project ${PROJECT} --json`

test('an account that repeats a sign-in email is reported without a sign-in and asks for a different user', async t => {
  const people = [
    login('alice', 'alice@app-a.test', ok('credential:c1')),
    login('eve', 'ALICE@app-a.test', null, 'org-b'),
  ]
  const cli = await kovo(t, people, () => assert.fail('no sign-in is asked for'))
  const env = await cli.test('eve')
  assert.equal(env.status, 'error')
  assert.deepEqual(env.data.duplicateOf, ['alice'])
  assert.equal(env.data.check.outcome, 'duplicate')
  assert.match(env.data.message, /already has this account\. eve is the same account as alice/)
  assert.match(env.data.message, /replace eve with a different user/)
  assert.doesNotMatch(JSON.stringify(env), /with a fresh secret/)
  assert.deepEqual(
    env.remediation.map(r => r.command),
    [removeEve],
  )
})

test('a failing account that others repeat keeps its own advice', async t => {
  const people = [login('alice', 'alice@app-a.test'), login('eve', 'alice@app-a.test')]
  const cli = await kovo(t, people, () => ({ error: 'The app is down.' }))
  const env = await cli.test('alice')
  assert.deepEqual(env.data.duplicateOf, ['eve'])
  assert.match(env.data.message, /Fix the cause named above/)
  assert.match(env.data.message, /eve is the same account as alice/)
  assert.equal(env.remediation[0].command, `kovo persona test alice --project ${PROJECT} --json`)
})

test('a distinct account keeps the generic advice and lists no duplicate', async t => {
  const people = [login('alice', 'alice@app-a.test', ok()), login('bob', 'bob@app-a.test')]
  const cli = await kovo(t, people, () => ({ error: 'The app is down.' }))
  const env = await cli.test('bob')
  assert.deepEqual(env.data.duplicateOf, [])
  assert.match(env.data.message, /with a fresh secret/)
})

test('an ok test says when this very check proved the account repeats another', async t => {
  const same = ok('credential:c1', 'user:u1')
  const cli = await kovo(t, [token('api-a', same), token('api-b', null)], () => ({
    outcome: 'ok',
    check: same,
  }))
  const one = await cli.test('api-b')
  assert.equal(one.status, 'ok')
  assert.deepEqual(one.data.duplicateOf, ['api-a'])
  assert.match(one.data.message, /the same credential, the same user id on the checked page/)
  const both = await cli.test('api-a', 'api-b')
  assert.equal(both.status, 'ok')
  assert.match(both.data.message, /Same account as another persona: api-a, api-b\..* data\.checks/)
  assert.deepEqual(
    both.data.checks.map(c => c.duplicateOf),
    [['api-b'], ['api-a']],
  )
  assert.equal(both.remediation.length, 1, 'only the repeated account is to be removed')
})

test('a 401 on the checked page after a good browser sign-in points at token accounts', async t => {
  const people = [login('ada', 'ada@app-a.test'), token('api', null)]
  const cli = await kovo(t, people, () => ({ outcome: 'expired', status: 401 }))
  const signedIn = await cli.test('ada')
  assert.match(signedIn.data.message, /ada signed in, but .* \(HTTP 401\) refused the session/)
  assert.match(signedIn.data.message, /may not read the browser session/)
  assert.doesNotMatch(signedIn.data.message, /--login-url/)
  assert.match(signedIn.remediation[0].message, /Token accounts .*test-accounts\.md/)
  // A token account never signs in, so its 401 keeps the ordinary advice.
  assert.match((await cli.test('api')).data.message, /did not sign in \(expired\)/)
})

test('an expired check that is not a 401 keeps the sign-in page advice', async t => {
  const cli = await kovo(t, [login('ada', 'ada@app-a.test')], () => ({
    outcome: 'expired',
    status: 302,
  }))
  assert.match((await cli.test('ada')).data.message, /--login-url is the absolute URL/)
})

test('persona add answers coverage and names the account a repeated email belongs to', async t => {
  const cli = await kovo(t, [login('alice', 'alice@app-a.test', ok())])
  const flags = { kind: 'login', tenant: 'org-b' }
  const eve = await cli.add({ ...flags, handle: 'eve', email: 'Alice@App-A.test' }, 'pw')
  assert.equal(eve.status, 'ok')
  assert.deepEqual(eve.data.duplicateOf, ['alice'])
  assert.deepEqual(eve.data.coverage.accounts.duplicates, [['alice', 'eve']])
  assert.match(eve.data.message, /eve is the same account as alice \(one sign-in email\)/)
  assert.equal(eve.remediation[0].command, removeEve)
  const bob = await cli.add({ ...flags, handle: 'bob', email: 'bob@app-a.test' }, 'pw')
  assert.deepEqual(bob.data.duplicateOf, [])
  assert.equal(bob.data.coverage.kind, 'thin')
  assert.match(bob.remediation[0].command, /^kovo persona test bob /)
})

test('persona add names the tested account a repeated token belongs to', async t => {
  const key = sentCredentialKey('header', 'X-Api-Key', 'lab-token-1')
  const cli = await kovo(t, [token('api-a', ok(key))])
  const flags = { kind: 'header', 'header-name': 'x-api-key' }
  const same = await cli.add({ ...flags, handle: 'api-b' }, 'lab-token-1\n')
  assert.deepEqual(same.data.duplicateOf, ['api-a'])
  assert.deepEqual(same.data.coverage.accounts.duplicates, [['api-a', 'api-b']])
  assert.doesNotMatch(JSON.stringify(same), /lab-token-1/)
  const other = await cli.add({ ...flags, handle: 'api-c' }, 'lab-token-2')
  assert.deepEqual(other.data.duplicateOf, [])
})

test('the token digest equals the one the server records', () => {
  const server = (name, value) =>
    `credential:${computeCredentialFingerprint({ [name]: value }, [name])}`
  assert.equal(
    sentCredentialKey('bearer', undefined, 'T0k '),
    server('Authorization', 'Bearer T0k'),
  )
  assert.equal(sentCredentialKey('header', 'X-Api-Key', 'T0k'), server('X-Api-Key', 'T0k'))
  assert.equal(
    sentCredentialKey('header', 'Authorization', 'Token T0k'),
    server('Authorization', 'Token T0k'),
  )
  assert.equal(sentCredentialKey('cookie', undefined, 'sid=T0k'), null)
  assert.equal(sentCredentialKey('login', undefined, 'pw'), null)
})

const COMMIT = 'a'.repeat(40)
const NEWEST = 'b'.repeat(40)
const record = {
  ref: 'main',
  commit: COMMIT,
  server: { kind: 'exact', imageTag: `sha-${COMMIT.slice(0, 7)}` },
}
const metadata = json => parseInstallMetadata({ json: JSON.stringify(json), ref: null })

async function status(t, source, platform) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-behind-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  let stdout = ''
  const ctx = createContext({
    env: {},
    homedir: home,
    cwd: home,
    platform,
    stdout: text => (stdout += text),
    stderr: () => {},
  })
  await cmdSetupStatus({ ...ctx, installSource: () => source }, { dir: home, json: true })
  return JSON.parse(stdout)
}

test('an install that skipped newer commits says so in the status envelope', async t => {
  const behind = { newestCommit: NEWEST, skipped: 2 }
  const env = await status(t, metadata({ ...record, behind }), 'linux')
  assert.deepEqual(env.data.install, { ref: 'main', commit: COMMIT, ...behind })
  const warning = env.warnings.find(w => w.code === 'install_behind')
  assert.match(warning.message, /2 newer commit\(s\).*install\.sh \| KOVO_INSTALL_REF=main sh -s/)
  assert.deepEqual(repeatedFacts(env), [])
  const windows = await status(t, metadata({ ...record, behind }), 'win32')
  assert.match(windows.warnings[0].message, /install\.ps1 \| iex$/)
  const current = await status(t, metadata(record), 'linux')
  assert.deepEqual([current.data.install, current.warnings], [undefined, []])
})

test('a malformed skipped-commits record is refused', () => {
  for (const behind of [
    null,
    {},
    { newestCommit: NEWEST, skipped: 0 },
    { newestCommit: 'x', skipped: 1 },
  ])
    assert.throws(
      () => metadata({ ...record, behind }),
      /install record .* is malformed: "behind\./,
    )
})
