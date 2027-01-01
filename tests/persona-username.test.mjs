/**
 * Test accounts of apps that sign in by username (loopback fakes, temp dirs, no Chromium): `kovo persona add --username`
 * marks the name as a username, usernames are one account only by exact match (or one user id), an account added with a
 * username in `--email` keeps working, and the browser sign-in types either name into the same field.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { createPersona, personaSignsInWith, updatePersona } from '../src/domain.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  createProjectPersona,
  readProjectPersonaLoginConfig,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { scriptedSignInBrowser } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const ROOT = resolve(import.meta.dirname, '..')
const load = name => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', name)).href)
const { runCli } = await load('cli.mjs')
const { personaCoverage, personaViews } = await load('persona-scan.mjs')
const wire = await load('wire.mjs')

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'
const PASSWORD = 'lab-pass-83fd'

const login = (handle, loginConfig, signInCheck = null) => ({
  id: `id-${handle}`,
  handle,
  roleLabel: 'member',
  tenantRef: `org-${handle}`,
  privilege: null,
  authKind: 'login',
  loginConfig: { adapter: 'browser_session', ...loginConfig },
  originAllowlist: [ORIGIN],
  signInCheck,
})
const byUsername = (handle, username, check) =>
  login(handle, { email: username, signInWith: 'username' }, check)
const signedInAs = userId => ({
  outcome: 'ok',
  path: '/api/me',
  checkedAt: 1,
  accountKeys: [`user:${userId}`],
})
const duplicates = personas => personaCoverage(personaViews({ personas })).accounts.duplicates

function tempDir(t, prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A fake Kovo that stores what `registerPersona` sent, and the CLI commands run against it. */
async function kovo(t, personas = []) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const calls = []
  const handlers = {
    projectData: () => ({ assets: [{ origin: ORIGIN, thirdParty: false }], personas }),
    registerPersona: data => {
      personas.push({ ...login(data.handle, {}), ...data, id: `id-${data.handle}` })
      return { id: `id-${data.handle}`, handle: data.handle }
    },
    testPersonaAuthAction: () => ({ outcome: 'ok', origin: ORIGIN, path: '/', status: 200 }),
  }
  const { origin: url } = await listenDisposable(t, async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const asked = new URL(req.url, 'http://x')
    const raw =
      req.method === 'GET' ? asked.searchParams.get('payload') : String(Buffer.concat(chunks))
    const { data } = wire.decodePayload(JSON.parse(raw))
    const name = names.get(asked.pathname.split('/').at(-1))
    calls.push({ name, data })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result: handlers[name](data) }).t))
  })
  const home = tempDir(t, 'kovo-username-')
  const run = async (...args) => {
    let stdout = ''
    const code = await runCli(
      ['persona', ...args, '--project', PROJECT, '--url', url, '--token', 'a'.repeat(64), '--json'],
      {
        env: { KOVO_HOME: home, KOVO_DISABLE_UPDATE_CHECK: '1' },
        homedir: home,
        cwd: home,
        platform: 'linux',
        stdout: text => (stdout += text),
        stderr: () => {},
        personaIo: {
          readStdin: async () => ({ kind: 'text', text: PASSWORD }),
          prompt: async () => ({ kind: 'no_tty' }),
          fetch,
        },
      },
    )
    return { code, ...JSON.parse(stdout) }
  }
  return { run, calls, personas }
}

test('persona add --username stores the name as a username and says so without printing it', async t => {
  const { run, calls } = await kovo(t)
  const added = await run(
    ...['add', '--handle', 'ada', '--kind', 'login', '--username', 'Ada_L', '--secret-stdin'],
  )
  assert.equal(added.code, 0, JSON.stringify(added))
  const sent = calls.find(c => c.name === 'registerPersona').data
  assert.deepEqual(sent.loginConfig, {
    adapter: 'browser_session',
    email: 'Ada_L',
    signInWith: 'username',
  })
  assert.equal(added.data.persona.signInWith, 'username')
  assert.match(added.data.message, /Added persona ada \(login by username\)/)
  assert.ok(!JSON.stringify(added).includes('Ada_L'), 'the username stays out of the output')
})

test('persona add takes exactly one of --email and --username, for login accounts only', async t => {
  const { run, calls } = await kovo(t)
  const add = (...args) => run('add', '--handle', 'ada', ...args, '--secret-stdin')
  const name = ['--username', 'ada']
  for (const [args, message] of [
    [['--kind', 'login', ...name, '--email', 'ada@app-a.test'], /either --email or --username/],
    [['--kind', 'login'], /--email, or --username when the app signs in by username/],
    [['--kind', 'cookie', ...name], /--username only applies to --kind login/],
  ]) {
    const refused = await add(...args)
    assert.equal(refused.code, 8, JSON.stringify(refused))
    assert.match(refused.data.message, message)
  }
  assert.deepEqual(calls, [], 'nothing reaches the server')
})

test('without a secret the line the user runs keeps --username', async t => {
  const { run } = await kovo(t)
  const asked = await run('add', '--handle', 'ada', '--kind', 'login', '--username', 'ada')
  assert.equal(asked.status, 'needs_human')
  assert.match(asked.remediation[0].command, /--kind login --username ada .*--secret-prompt$/)
})

test('a repeated username is one account and is not signed in again', async t => {
  const { run, calls } = await kovo(t, [byUsername('ada', 'ada', signedInAs('1'))])
  const again = await run(
    ...['add', '--handle', 'eve', '--kind', 'login', '--username', 'ada', '--secret-stdin'],
  )
  assert.deepEqual(again.data.duplicateOf, ['ada'])
  assert.match(again.data.message, /eve is the same account as ada \(one sign-in username\)/)
  const tested = await run('test', 'eve')
  assert.equal(tested.data.check.outcome, 'duplicate')
  assert.ok(!calls.some(c => c.name === 'testPersonaAuthAction'))
})

test('usernames compare exactly, emails in any case, and one user id joins two usernames', () => {
  assert.deepEqual(duplicates([byUsername('a', 'ada'), byUsername('b', 'ada')]), [['a', 'b']])
  assert.deepEqual(duplicates([byUsername('a', 'ada'), byUsername('b', 'Ada')]), [])
  const emails = [login('a', { email: 'ada@app-a.test' }), login('b', { email: 'ADA@app-a.test ' })]
  assert.deepEqual(duplicates(emails), [['a', 'b']])
  const oneUser = [byUsername('a', 'ada', signedInAs('7')), byUsername('b', 'Ada', signedInAs('7'))]
  assert.deepEqual(duplicates(oneUser), [['a', 'b']])
})

test('an old account with a username in --email still signs in, and repeats the same --username', async t => {
  const old = login('old', { email: 'ada' })
  const { run, calls, personas } = await kovo(t, [old])
  const tested = await run('test', 'old')
  assert.equal(tested.status, 'ok', JSON.stringify(tested))
  assert.ok(calls.some(c => c.name === 'testPersonaAuthAction'))
  assert.equal(personaViews({ personas })[0].signInWith, 'username')
  assert.deepEqual(duplicates([old, byUsername('new', 'ada')]), [['old', 'new']])
  assert.equal(personaSignsInWith(old.loginConfig), 'username')
  assert.equal(personaSignsInWith({ email: 'ada@app-a.test' }), 'email')
})

test('the browser sign-in types a stored username, new or old, into the sign-in field as given', async t => {
  const typed = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    if (req.url === '/auth/sign_in') typed.push(JSON.parse(body))
    res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
  })
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const storage = new Store(tempDir(t, 'kovo-username-store-'))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Username sign-in', seeds: [origin] },
    environment: 'local-lab',
  })
  const manager = new PersonaAuthManager({
    launchBrowser: scriptedSignInBrowser(origin, {
      signedIn: async () => {},
      cookies: [{ name: 'sid', value: 'username-session-5f1c93ab72' }],
    }),
    resolveHost: async () => ['127.0.0.1'],
  })
  const base = { projectId, roleLabel: 'Member', originAllowlist: [origin], authKind: 'login' }
  const stored = id => readProjectPersonaLoginConfig(storage, projectId, id)?.loginConfig
  const ids = []
  for (const [handle, kind] of Object.entries({ ada: { signInWith: 'username' }, old: {} })) {
    const loginConfig = { adapter: 'browser_session', email: 'Ada_L', ...kind }
    const input = { ...base, requestId: randomUUID(), handle, loginConfig, secret: PASSWORD }
    const { id } = createProjectPersona(storage, createPersona.parse(input))
    assert.equal(stored(id)?.signInWith, kind.signInWith)
    succeeded(await manager.authenticatePersona(storage, projectId, id))
    ids.push(id)
  }
  assert.deepEqual(typed, [
    { email: 'Ada_L', password: PASSWORD },
    { email: 'Ada_L', password: PASSWORD },
  ])

  const edit = email =>
    updateProjectPersona(
      storage,
      updatePersona.parse({
        ...base,
        requestId: randomUUID(),
        personaId: ids[0],
        loginConfig: { adapter: 'browser_session', email },
      }),
    )
  edit('Ada_L')
  assert.equal(stored(ids[0])?.signInWith, 'username', 'an edit of another field keeps the kind')
  edit('ada@app-a.test')
  assert.equal(stored(ids[0])?.signInWith, undefined, 'a new name does not keep the old kind')
})
