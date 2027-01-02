/**
 * `kovo persona add|list|remove|test` and `kovo scan --persona` (hermetic: loopback fake Web-RPC server, temp dirs):
 *   - persona secrets come only from stdin or the hidden prompt, never argv, and never reach stdout or errors;
 *   - without a secret source the agent gets `needs_human` with the exact `--secret-prompt` command for the user;
 *   - `--storage-state` registers a browser-session persona and never echoes the file;
 *   - `persona test` maps the server verdict to ok / inconclusive / error with a next step;
 *   - `scan --persona` resolves handles to ids, approves them at create and scope time, and starts at level 3;
 *   - a scan in a lab repo defaults to the lab project and lists its personas in the envelope.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { repeatedFacts } from './helpers/envelope-repeats.ts'
import { withCause } from './helpers/sign-in-cause.ts'

const ROOT = resolve(import.meta.dirname, '..')
const load = (rel: string): Promise<any> =>
  import(pathToFileURL(join(ROOT, 'packages', 'cli', rel)).href)
const { runCli } = await load('src/cli.mjs')
const wire = await load('src/wire.mjs')
const { cmdPersonaAdd } = await load('src/persona.mjs')
const { storedAdd } = await load('src/persona-add-again.mjs')
const { checkAddFlags } = await load('src/persona-add-input.mjs')
const { labProjectName } = await load('src/lab-boot.mjs')
const { createContext } = await load('src/util.mjs')

const TOKEN = 'a'.repeat(64)
const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const RUN_ID = '22222222-2222-4222-8222-222222222222'
const ALICE_ID = '33333333-3333-4333-8333-333333333333'
const BOB_ID = '44444444-4444-4444-8444-444444444444'
const ASSET_ID = '55555555-5555-4555-8555-555555555555'
const LAB_ORIGIN = 'http://shop-0123abcd-web:3000'
const SECRET = 'hunter2-correct-horse'
type T = { after: (fn: () => unknown) => void }
type Call = { name: string; data: any }

const PERSONAS = [
  {
    id: ALICE_ID,
    projectId: PROJECT_ID,
    handle: 'alice',
    roleLabel: 'member',
    tenantRef: 'org-a',
    privilege: 'member',
    originAllowlist: [LAB_ORIGIN],
    authKind: 'login',
    headerName: null,
    loginConfig: { adapter: 'browser_session', email: 'alice@app-a.test' },
    canaryMarkers: [],
    createdAt: 1,
    signInCheck: { outcome: 'ok', path: '/account', checkedAt: 1, accountKeys: [] },
  },
  {
    id: BOB_ID,
    projectId: PROJECT_ID,
    handle: 'bob',
    roleLabel: 'member',
    tenantRef: 'org-b',
    privilege: null,
    originAllowlist: [LAB_ORIGIN],
    authKind: 'cookie',
    headerName: null,
    loginConfig: null,
    canaryMarkers: [],
    createdAt: 2,
    signInCheck: { outcome: 'ok', path: '/account', checkedAt: 1, accountKeys: [] },
  },
]

async function fakeKovo(t: T) {
  const calls: Call[] = []
  const byId = new Map(
    Object.keys(wire.SERVER_FNS).map((name: string) => [wire.serverFnId(name), name]),
  )
  let scoped = false
  // Like the server (custody/vault.ts createProjectPersona): register stores the row and returns only { id, handle }.
  const personas: any[] = [...PERSONAS]
  const store = (row: any) => {
    personas.push(row)
    return { id: row.id, handle: row.handle }
  }
  const handlers: Record<string, (data: any) => unknown> = {
    workspaceData: () => ({ recentRuns: [] }),
    // Kovo has scanned it before: only a first scan asks for its budget.
    projectData: () => ({
      assets: [{ origin: LAB_ORIGIN, thirdParty: false }],
      runs: [{ id: RUN_ID }],
      personas,
    }),
    createRun: () => ({ id: RUN_ID }),
    commandRun: (data: any) => {
      if (data.action === 'scope') scoped = true
      return { ok: true }
    },
    runData: () =>
      scoped
        ? { run: { id: RUN_ID, projectId: PROJECT_ID, status: 'running', phase: 'testing' } }
        : {
            run: {
              id: RUN_ID,
              projectId: PROJECT_ID,
              status: 'waiting',
              phase: 'review',
              scopeRevision: 0,
              candidates: [{ id: ASSET_ID, origin: LAB_ORIGIN, thirdParty: false }],
            },
          },
    registerPersona: (data: any) =>
      store({
        ...PERSONAS[0],
        id: '66666666-6666-4666-8666-666666666666',
        handle: data.handle,
        roleLabel: data.roleLabel,
        tenantRef: data.tenantRef,
        privilege: data.privilege,
        authKind: data.authKind,
        loginConfig: data.loginConfig ?? null,
      }),
    registerBrowserSessionPersona: (data: any) =>
      store({
        ...PERSONAS[1],
        id: '77777777-7777-4777-8777-777777777777',
        handle: data.handle,
        tenantRef: data.tenantRef,
        authKind: 'login',
        loginConfig: { adapter: 'browser_session' },
      }),
    removePersona: () => ({ ok: true }),
    testPersonaAuthAction: () => ({
      ok: true,
      outcome: 'ok',
      origin: LAB_ORIGIN,
      path: '/account',
      status: 200,
      durationMs: 5,
      authHint: '',
    }),
  }
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const name = byId.get(/^\/_serverFn\/([0-9a-f]{64})$/.exec(url.pathname)?.[1] ?? '')
      const handler = name === undefined ? undefined : handlers[name]
      if (!handler) {
        res.writeHead(404)
        return res.end('{}')
      }
      const raw =
        req.method === 'GET'
          ? url.searchParams.get('payload')
          : Buffer.concat(chunks).toString('utf8')
      const data = wire.decodePayload(JSON.parse(raw ?? 'null')).data
      calls.push({ name: name as string, data })
      let body: unknown
      try {
        body = { result: handler(data) }
      } catch (error) {
        body = { error: { message: (error as Error).message } }
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload(body).t))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(
    () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  return { url: `http://127.0.0.1:${(server.address() as { port: number }).port}`, calls, handlers }
}

/** A Kovo home plus a repo that `kovo lab boot` registered (the lab record keyed by the repo path). */
function labRepo(t: T) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-persona-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const home = join(root, 'home')
  const repo = join(root, 'shop')
  mkdirSync(repo, { recursive: true })
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(
    join(home, 'labs', `${labProjectName(repo)}.json`),
    JSON.stringify({ projectId: PROJECT_ID, origin: LAB_ORIGIN, hostPorts: [] }),
  )
  return { root, home, repo }
}

function io(cwd: string) {
  let stdout = ''
  let stderr = ''
  const overrides = {
    env: {},
    homedir: join(tmpdir(), 'kovo-persona-nonexistent-home'),
    cwd,
    sleep: async () => {},
    pollMs: 1,
    now: () => Date.UTC(2026, 11, 1),
    stdout: (s: string) => (stdout += s),
    stderr: (s: string) => (stderr += s),
  }
  return { overrides, out: () => ({ stdout, stderr }) }
}

/** Each fact once: no `--json` envelope repeats a sentence in a second field. */
function onceEach(out: { stdout: string }) {
  assert.deepEqual(repeatedFacts(JSON.parse(out.stdout)), [], out.stdout)
}

async function cli(cwd: string, argv: string[], more: Record<string, unknown> = {}) {
  const sink = io(cwd)
  const code = await runCli(argv, { ...sink.overrides, ...more })
  if (argv.includes('--json')) onceEach(sink.out())
  return { code, ...sink.out() }
}

/** `persona add` called directly with a fake secret source (stdin / hidden prompt). */
async function add(cwd: string, flags: Record<string, unknown>, secretIo: Record<string, unknown>) {
  const sink = io(cwd)
  const code = await cmdPersonaAdd(
    createContext(sink.overrides),
    { json: true, ...flags },
    [],
    secretIo,
  )
  onceEach(sink.out())
  return { code, ...sink.out() }
}

const conn = (home: string, url: string) => [
  '--dir',
  home,
  '--url',
  url,
  '--token',
  TOKEN,
  '--json',
]
const noPrompt = {
  prompt: async () => ({ kind: 'no_tty' }),
  readStdin: async () => ({ kind: 'tty' }),
}

test('persona list in a lab repo shows the lab project personas without credentials', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const r = await cli(repo, ['persona', 'list', ...conn(home, fake.url)])
  assert.equal(r.code, 0, r.stdout)
  const env = JSON.parse(r.stdout)
  assert.equal(env.command, 'persona list')
  assert.equal(env.data.projectId, PROJECT_ID)
  assert.equal(env.data.projectSource, 'lab')
  assert.deepEqual(
    env.data.personas.map((p: any) => [p.handle, p.tenantRef, p.authKind]),
    [
      ['alice', 'org-a', 'login'],
      ['bob', 'org-b', 'cookie'],
    ],
  )
  assert.deepEqual(
    { ...env.data.coverage, hint: undefined },
    {
      kind: 'covered',
      pairs: ['cross_tenant'],
      notApplicable: [],
      accounts: { duplicates: [], unconfirmed: ['bob'], notWorking: [] },
      hint: undefined,
    },
  )
  assert.match(env.data.coverage.hint, /could not confirm that bob is a distinct account/)
  assert.ok(!r.stdout.includes('alice@app-a.test'), 'login emails stay out of the list')
})

test('persona add --secret-stdin registers the login and never prints the secret', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const r = await add(
    repo,
    {
      dir: home,
      url: fake.url,
      token: TOKEN,
      handle: 'carol',
      kind: 'login',
      email: 'carol@app-a.test',
      tenant: 'org-a',
      'secret-stdin': true,
    },
    { ...noPrompt, readStdin: async () => ({ kind: 'text', text: `${SECRET}\n` }) },
  )
  assert.equal(r.code, 0, r.stdout)
  const sent = fake.calls.find(c => c.name === 'registerPersona')?.data
  assert.equal(sent.secret, SECRET, 'one trailing newline is stripped')
  assert.equal(sent.authKind, 'login')
  assert.deepEqual(sent.loginConfig, { adapter: 'browser_session', email: 'carol@app-a.test' })
  assert.deepEqual(sent.originAllowlist, [LAB_ORIGIN], 'defaults to the project origins')
  assert.equal(sent.tenantRef, 'org-a')
  assert.ok(!r.stdout.includes(SECRET) && !r.stderr.includes(SECRET))
  const env = JSON.parse(r.stdout)
  assert.equal(env.status, 'ok')
  assert.match(env.remediation[0].command, /^kovo persona test carol --project 1{8}-/)
  // The register RPC returns only { id, handle }: the envelope shows the stored persona, never a blank one.
  assert.match(env.data.message, /^Added persona carol \(login, tenant org-a\) to project /)
  assert.equal(env.data.persona.id, '66666666-6666-4666-8666-666666666666')
  assert.equal(env.data.persona.authKind, 'login')
  assert.equal(env.data.persona.tenantRef, 'org-a')
  assert.equal(env.data.persona.adapter, 'browser_session')
})

test('persona add refuses a --login-url outside the persona origins and names the lab origin to use', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const flags = {
    dir: home,
    url: fake.url,
    token: TOKEN,
    handle: 'carol',
    kind: 'login',
    email: 'carol@app-a.test',
    tenant: 'org-a',
    'secret-stdin': true,
  }
  const stdin = { ...noPrompt, readStdin: async () => ({ kind: 'text', text: SECRET }) }
  const wrong = await add(repo, { ...flags, 'login-url': 'http://web:3000/account/login' }, stdin)
  assert.equal(wrong.code, 8, wrong.stdout)
  const env = JSON.parse(wrong.stdout)
  assert.match(env.data.message, new RegExp(`not on this persona's origin \\(${LAB_ORIGIN}\\)`))
  assert.ok(env.data.message.includes(`--login-url ${LAB_ORIGIN}/account/login`), env.data.message)
  assert.equal(
    fake.calls.find(c => c.name === 'registerPersona'),
    undefined,
    'refused before registering',
  )
  const right = await add(repo, { ...flags, 'login-url': `${LAB_ORIGIN}/account/login` }, stdin)
  assert.equal(right.code, 0, right.stdout)
  assert.equal(
    fake.calls.find(c => c.name === 'registerPersona')?.data.loginConfig.loginUrl,
    `${LAB_ORIGIN}/account/login`,
  )
})

test('a server error that echoes the secret is scrubbed', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  fake.handlers.registerPersona = () => {
    throw new Error(`Login failed for password ${SECRET}`)
  }
  const r = await add(
    repo,
    {
      dir: home,
      url: fake.url,
      token: TOKEN,
      handle: 'carol',
      kind: 'cookie',
      'secret-prompt': true,
    },
    { ...noPrompt, prompt: async () => ({ kind: 'line', text: SECRET }) },
  )
  assert.equal(r.code, 1)
  assert.ok(!r.stdout.includes(SECRET), r.stdout)
  assert.match(JSON.parse(r.stdout).data.message, /\[redacted\]/)
})

test('persona add without a secret source stops with needs_human and the user command', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  for (const flags of [{}, { 'secret-prompt': true }]) {
    const r = await add(
      repo,
      {
        dir: home,
        url: fake.url,
        token: TOKEN,
        handle: 'dave',
        kind: 'login',
        email: 'dave@app-a.test',
        ...flags,
      },
      noPrompt,
    )
    assert.equal(r.code, 0, r.stdout)
    const env = JSON.parse(r.stdout)
    assert.equal(env.status, 'needs_human')
    const command = env.remediation[0].command
    assert.equal(
      command,
      `~/.kovo/bin/kovo persona add --project ${PROJECT_ID} --handle dave --kind login --email dave@app-a.test --secret-prompt`,
    )
    // The lab's mail catcher lets an account without a password sign in too, with nobody typing anything.
    assert.deepEqual(
      env.remediation.slice(1).map((fix: { command: string }) => fix.command),
      ['mail-link', 'mail-code'].map(
        via =>
          `kovo persona add --project ${PROJECT_ID} --handle dave --kind login --email dave@app-a.test ` +
          `--sign-in-via ${via} --json`,
      ),
    )
  }
  // No mail sign-in for an account that has another way in.
  for (const flags of [
    { kind: 'login', email: 'dave@app-a.test', 'sign-in-via': 'form' },
    { kind: 'login', username: 'dave' },
    { kind: 'bearer' },
  ]) {
    const base = { dir: home, url: fake.url, token: TOKEN, handle: 'dave' }
    const env = JSON.parse((await add(repo, { ...base, ...flags }, noPrompt)).stdout)
    assert.deepEqual(
      [env.status, env.remediation.length],
      ['needs_human', 1],
      JSON.stringify(flags),
    )
  }
  assert.equal(fake.calls.filter(c => c.name === 'registerPersona').length, 0)
})

test('persona add keeps the names of the sign-in fields, and repeats them in the command it prints', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const fields = ['--email-field', 'user[login]', '--password-field', 'secret']
  const carol = ['--handle', 'carol', '--kind', 'login', '--email', 'carol@app-a.test']
  const asked = await cli(repo, ['persona', 'add', ...carol, ...fields, ...conn(home, fake.url)])
  const [byUser, ...byMail] = JSON.parse(asked.stdout).remediation
  assert.match(byUser.command, / --email-field 'user\[login\]' --password-field secret /)
  assert.equal(byMail.length, 2)
  for (const { command } of byMail) {
    assert.match(command, / --email-field 'user\[login\]' .*--sign-in-via mail-/)
    assert.doesNotMatch(command, /--password-field/, 'an account that signs in by mail types none')
  }

  const account = { handle: 'carol', kind: 'login', email: 'carol@app-a.test' }
  const names = { 'email-field': 'user[login]', 'password-field': 'secret' }
  const server = { dir: home, url: fake.url, token: TOKEN }
  const piped = { ...noPrompt, readStdin: async () => ({ kind: 'text', text: SECRET }) }
  await add(repo, { ...server, ...account, ...names, 'secret-stdin': true }, piped)
  assert.deepEqual(fake.calls.find(c => c.name === 'registerPersona')?.data.loginConfig, {
    ...{ adapter: 'browser_session', email: 'carol@app-a.test' },
    ...{ emailField: 'user[login]', passwordField: 'secret' },
  })

  const persona = { handle: 'carol', privilege: null, roleLabel: '', verifyPath: null }
  const login = { email: 'Carol', emailField: 'login', passwordField: 'secret' }
  assert.equal(
    storedAdd({ persona: { ...persona, signInWith: 'username' }, login }, 'p-1').join(' '),
    'persona add --project p-1 --handle carol --kind login --username Carol --email-field login --password-field secret',
  )

  for (const [flags, why] of [
    [{ ...account, 'email-field': ' ' }, /--email-field is the `name` attribute/],
    [{ ...account, 'password-field': 'a\nb' }, /--password-field holds a line break/],
    [{ ...account, kind: 'cookie', email: undefined, ...names }, /--email-field only applies to/],
    [{ ...account, 'sign-in-via': 'mail-link', ...names }, /drop --password-field/],
    [{ handle: 'carol', 'storage-state': 'f.json', ...names }, /--email-field does not apply/],
  ] as const)
    assert.throws(() => checkAddFlags(flags), why)
  assert.equal(checkAddFlags({ 'all-lab-accounts': true, ...names }), 'lab_accounts')
})

test('persona test: a refused password beside a second form names the command that picks that form', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const JOIN = { emailField: 'email', passwordField: 'password', button: 'Join' }
  const START = { emailField: 'login', passwordField: null, button: 'Go on' }
  const refused = (typedInto: object, ...others: object[]) => {
    fake.handlers.testPersonaAuthAction = () => ({
      ...{ ok: false, outcome: 'rejected', origin: LAB_ORIGIN, path: null, status: null },
      authHint: 'Browser login did not complete.',
      signIn: {
        ...withCause({ step: 'completion', url: `${LAB_ORIGIN}/login` }),
        ...{ cause: { kind: 'credentials_refused' }, forms: { typedInto, others } },
      },
    })
  }
  const tested = async (...handles: string[]) =>
    JSON.parse((await cli(repo, ['persona', 'test', ...handles, ...conn(home, fake.url)])).stdout)
  const again = (options: string) =>
    `kovo persona add --project ${PROJECT_ID} --handle alice --kind login --email alice@app-a.test ${options} ` +
    '--tenant org-a --privilege member --secret-stdin --json'

  refused(JOIN, START)
  const env = await tested('alice')
  assert.deepEqual(env.data.check.signIn.forms, { typedInto: JOIN, others: [START] })
  const [remove, add, ...more] = env.remediation
  assert.deepEqual(more, [], 'the account is removed once')
  assert.match(remove.command, /^kovo persona remove alice /)
  assert.match(
    add.message,
    /^If the secret is right and alice signs in at the form with "login" and the button "Go on"/,
  )
  assert.equal(add.command, again('--email-field login'))

  refused(JOIN, { emailField: 'login', passwordField: 'secret', button: null })
  const both = (await tested('alice')).remediation[1]
  assert.equal(both.command, again('--email-field login --password-field secret'))

  refused(JOIN, { ...START, emailField: 'email' })
  const sameName = (await tested('alice')).remediation[1]
  assert.equal(
    sameName.command,
    again("--email-field email --password-field '<name of its password field>'"),
  )
  assert.match(sameName.message, /it helps only when that is not "password"/)

  refused(JOIN, { ...JOIN, button: 'Sign in' })
  const alike = (await tested('alice')).remediation[1]
  assert.equal(alike.command ?? null, null)
  assert.match(alike.message, /--login-url <absolute URL of a page that shows only that form>/)
  refused(JOIN, { emailField: '', passwordField: '', button: 'Sign in' })
  assert.match((await tested('alice')).remediation[1].message, /signs in at the form without names/)
})

test('a secret on argv is refused by the parser', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const r = await cli(repo, [
    'persona',
    'add',
    '--handle',
    'x',
    '--kind',
    'bearer',
    '--secret',
    SECRET,
    ...conn(home, fake.url),
  ])
  assert.equal(r.code, 8)
  assert.equal(JSON.parse(r.stdout).status, 'usage')
  assert.equal(fake.calls.length, 0)
})

test('persona add --storage-state registers a browser session and never echoes the file', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const state = JSON.stringify({
    cookies: [{ name: 'sid', value: SECRET, domain: 'shop' }],
    origins: [],
  })
  writeFileSync(join(repo, 'erin.json'), state)
  const r = await add(
    repo,
    {
      dir: home,
      url: fake.url,
      token: TOKEN,
      handle: 'erin',
      tenant: 'org-b',
      'storage-state': 'erin.json',
      'verify-path': '/account',
    },
    noPrompt,
  )
  assert.equal(r.code, 0, r.stdout)
  const sent = fake.calls.find(c => c.name === 'registerBrowserSessionPersona')?.data
  assert.equal(sent.storageState, state)
  assert.equal(sent.verifyPath, '/account')
  assert.ok(!r.stdout.includes(SECRET))
  const env = JSON.parse(r.stdout)
  assert.match(env.data.message, /^Added persona erin \(login, tenant org-b\)/)
  assert.equal(env.data.persona.adapter, 'browser_session')

  writeFileSync(join(repo, 'bad.json'), `{"token": "${SECRET}"`)
  const bad = await add(
    repo,
    { dir: home, url: fake.url, token: TOKEN, handle: 'erin', 'storage-state': 'bad.json' },
    noPrompt,
  )
  assert.equal(bad.code, 8)
  assert.ok(!bad.stdout.includes(SECRET), 'an invalid file is never quoted')
})

test('persona test maps the server verdict to ok, inconclusive and error', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const ok = await cli(repo, [
    'persona',
    'test',
    'alice',
    '--verify-path',
    '/account',
    ...conn(home, fake.url),
  ])
  assert.equal(ok.code, 0, ok.stdout)
  assert.deepEqual(
    fake.calls.find(c => c.name === 'testPersonaAuthAction'),
    {
      name: 'testPersonaAuthAction',
      data: { projectId: PROJECT_ID, personaId: ALICE_ID, path: '/account' },
    },
  )
  fake.handlers.testPersonaAuthAction = () => ({
    ok: false,
    outcome: 'inconclusive',
    origin: LAB_ORIGIN,
    path: '/',
    status: 200,
  })
  const unsure = await cli(repo, ['persona', 'test', 'alice', ...conn(home, fake.url)])
  assert.equal(unsure.code, 7)
  assert.equal(JSON.parse(unsure.stdout).status, 'inconclusive')
  fake.handlers.testPersonaAuthAction = () => ({
    ok: false,
    outcome: 'rejected',
    origin: LAB_ORIGIN,
    path: '/',
    status: 401,
    authHint: 'Session cookie was refused.',
  })
  const bad = await cli(repo, ['persona', 'test', 'bob', ...conn(home, fake.url)])
  assert.equal(bad.code, 1)
  const env = JSON.parse(bad.stdout)
  assert.equal(env.data.check.outcome, 'rejected')
  assert.equal(env.remediation[0].command, `kovo persona remove bob --project ${PROJECT_ID} --json`)
})

test('persona test: a policy refusal never blames the secret; a thrown sign-in error drops the RPC name', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const policy =
    'Browser login URL must use HTTPS; credentials are never sent over plaintext HTTP. Plaintext sign-in is ' +
    'allowed only on a local-lab project for a lab origin (localhost, a private IP, or a lab service name such as ' +
    'http://app:3000); otherwise serve the app over HTTPS.'
  fake.handlers.testPersonaAuthAction = () => ({
    ok: false,
    outcome: 'refused',
    origin: 'http://app-a.example',
    path: '/',
    status: 0,
    durationMs: 0,
    authHint: policy,
  })
  const refused = await cli(repo, ['persona', 'test', 'alice', ...conn(home, fake.url)])
  assert.equal(refused.code, 1)
  const env = JSON.parse(refused.stdout)
  assert.equal(env.status, 'error')
  assert.equal(env.data.check.outcome, 'refused')
  assert.match(env.data.message, /secret was never sent and is not the problem/)
  assert.ok(env.data.message.includes(policy), env.data.message)
  assert.equal(env.remediation[0].command, `kovo persona test alice --project ${PROJECT_ID} --json`)
  assert.doesNotMatch(JSON.stringify(env), /persona remove/)

  fake.handlers.testPersonaAuthAction = () => {
    throw new Error('JSON login failed (401): invalid credentials')
  }
  const failed = await cli(repo, ['persona', 'test', 'alice', ...conn(home, fake.url)])
  assert.equal(failed.code, 1)
  const thrown = JSON.parse(failed.stdout)
  assert.equal(thrown.data.check.outcome, 'failed')
  assert.match(
    thrown.data.message,
    /^Persona alice did not sign in: JSON login failed \(401\): invalid credentials/,
  )
  assert.doesNotMatch(JSON.stringify(thrown), /testPersonaAuthAction/)
  assert.equal(
    thrown.remediation[0].command,
    `kovo persona test alice --project ${PROJECT_ID} --json`,
    'a failure that is not a credential refusal is fixed and tested again, never removed',
  )
})

test("persona test: a browser sign-in that stopped on a step shows what Kovo saw and names that step's fix", async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const failedAt =
    (signIn: Record<string, unknown>, outcome = 'failed') =>
    () => ({
      ok: false,
      outcome,
      origin: LAB_ORIGIN,
      path: '/',
      status: typeof signIn.httpStatus === 'number' ? signIn.httpStatus : 0,
      durationMs: 0,
      authHint: `Could not locate an email/username or password input on ${LAB_ORIGIN}/sign-in.`,
      signIn: withCause(signIn),
    })
  const none = { identifier: false, password: false, oneTimeCode: false, ssoLink: false }
  fake.handlers.testPersonaAuthAction = failedAt({
    step: 'open_sign_in',
    url: `${LAB_ORIGIN}/sign-in`,
    httpStatus: 200,
    inputs: none,
  })
  const r = await cli(repo, ['persona', 'test', 'alice', ...conn(home, fake.url)])
  assert.equal(r.code, 1)
  const env = JSON.parse(r.stdout)
  assert.deepEqual(env.data.check.signIn, {
    step: 'open_sign_in',
    url: `${LAB_ORIGIN}/sign-in`,
    httpStatus: 200,
    pageLoad: null,
    inputs: none,
    errorResponses: [],
    blockedRequests: [],
    providerControl: null,
    notRunning: null,
    cause: 'no_form',
  })
  assert.equal(env.data.check.httpStatus, 200)
  assert.match(
    env.data.message,
    /stopped opening the sign-in page on http:\/\/[^ ]+\/sign-in \(the sign-in page answered HTTP 200\); inputs found: none\./,
  )
  assert.doesNotMatch(env.data.message, /observed above/)
  assert.match(env.remediation[0].message, /--login-url <absolute URL of that page>/)
  assert.equal(
    env.remediation[0].command,
    `kovo persona remove alice --project ${PROJECT_ID} --json`,
  )
  assert.notEqual(
    env.remediation[0].command,
    `kovo persona test alice --project ${PROJECT_ID} --json`,
  )

  fake.handlers.testPersonaAuthAction = failedAt({
    step: 'identifier',
    url: `${LAB_ORIGIN}/sign-in`,
    httpStatus: 200,
    inputs: { ...none, identifier: true },
  })
  const step = JSON.parse(
    (await cli(repo, ['persona', 'test', 'alice', ...conn(home, fake.url)])).stdout,
  )
  assert.match(step.data.message, /at the email\/username step .*inputs found: email\/username\./)
  assert.match(step.remediation[0].message, /no password or one-time-code field followed/)

  // The completion check is the app refusing the credentials: the `rejected` fix applies, with what Kovo saw.
  fake.handlers.testPersonaAuthAction = failedAt(
    {
      step: 'completion',
      url: `${LAB_ORIGIN}/sign-in`,
      httpStatus: 200,
      inputs: { ...none, password: true },
    },
    'rejected',
  )
  const refused = JSON.parse(
    (await cli(repo, ['persona', 'test', 'bob', ...conn(home, fake.url)])).stdout,
  )
  assert.match(refused.data.message, /checking the sign-in completed .*inputs found: password\./)
  assert.equal(
    refused.remediation[0].command,
    `kovo persona remove bob --project ${PROJECT_ID} --json`,
  )
})

test('persona test: an accepted password is never said to be refused, and the lab says what its app asked in vain', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const answer = {
    ...{ responder: 'app', method: 'POST', url: `${LAB_ORIGIN}/api/session`, status: 401 },
    ...{ codes: [], message: 'This token has no email' },
  }
  fake.handlers.testPersonaAuthAction = () => ({
    ...{ ok: false, outcome: 'failed', origin: LAB_ORIGIN, path: '/', status: 0, durationMs: 0 },
    authHint: 'Firebase accepted the password, and the app did not finish its sign-in.',
    signIn: {
      ...{
        step: 'completion',
        url: `${LAB_ORIGIN}/sign-in`,
        httpStatus: 200,
        pageLoad: 'finished',
      },
      ...{ inputs: null, errorResponses: [answer], blockedRequests: [], providerControl: null },
      ...{ notRunning: null },
      cause: {
        ...{ kind: 'app_did_not_finish', service: 'Firebase', took: 'password', answer },
        missingHosts: [],
      },
    },
  })
  const asked: string[] = []
  const gate = `${JSON.stringify({ kovoEgress: 'blocked', phase: 'runtime', host: 'firestore.googleapis.com', via: 'dns' })}\n`
  const runner = async (_command: string, args: string[]) => {
    asked.push(args.join(' '))
    const stdout = args.includes('logs') ? gate : args.includes('ps') ? 'gate-1\n' : ''
    return { code: 0, stdout, stderr: '' }
  }
  const test = ['persona', 'test', 'alice', ...conn(home, fake.url)]
  const r = await cli(repo, test, { runner })
  assert.equal(r.code, 1)
  const env = JSON.parse(r.stdout)
  assert.equal(env.data.check.signIn.cause, 'app_did_not_finish')
  assert.match(env.data.message, /Firebase accepted the password/)
  assert.match(
    env.data.message,
    /the app's server asked for firestore\.googleapis\.com, which this/,
  )
  assert.doesNotMatch(r.stdout, /refused these credentials|persona remove/)
  assert.match(env.remediation[0].message, /^Firebase accepted the password, so do not change/)
  assert.match(
    env.remediation[1].message,
    /firestore\.googleapis\.com is the app's database: turn it on in the lab, as "Firestore" in `kovo guide firebase` says/,
  )
  assert.ok(asked.some(args => args.includes('logs --since 2026-12-01T00:00:00.000Z gate-1')))

  // Without the gate's log the verdict stands, and says what is missing.
  const broken = async () => ({ code: 1, stdout: '', stderr: 'Cannot connect to the engine' })
  const without = JSON.parse((await cli(repo, test, { runner: broken })).stdout)
  assert.match(
    without.data.message,
    /Kovo could not read which outside hosts the app's server asked/,
  )
  assert.equal(without.remediation[0].message, env.remediation[0].message)
})

test("persona test: an identity provider's error answer to the sign-in names its owner's fix, never the secret", async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const none = { identifier: false, password: false, oneTimeCode: false, ssoLink: false }
  const refusedWith = (errorResponse: Record<string, unknown>) => () => ({
    ok: false,
    outcome: 'rejected',
    origin: LAB_ORIGIN,
    path: '/',
    status: 0,
    durationMs: 0,
    authHint: 'Browser login did not complete.',
    signIn: withCause({
      step: 'completion',
      url: `${LAB_ORIGIN}/sign-in`,
      httpStatus: 200,
      inputs: { ...none, identifier: true },
      errorResponses: [errorResponse],
    }),
  })
  // Synthetic body words in the shape of an identity provider refusing an outdated client SDK.
  const outdated = {
    responder: 'identity_provider',
    method: 'POST',
    url: 'https://app-a.clerk.accounts.dev/v1/client/sign_ins',
    status: 403,
    codes: ['action_blocked', 'clerk_js_outdated'],
    message: 'This app uses an outdated version of Clerk, so signing in is not available right now',
  }
  fake.handlers.testPersonaAuthAction = refusedWith(outdated)
  const env = JSON.parse(
    (await cli(repo, ['persona', 'test', 'alice', ...conn(home, fake.url)])).stdout,
  )
  assert.deepEqual(env.data.check.signIn.errorResponses, [outdated])
  assert.match(
    env.data.message,
    /identity provider app-a\.clerk\.accounts\.dev answered POST \/v1\/client\/sign_ins with HTTP 403 \(action_blocked, clerk_js_outdated; its message is in data\.check\.signIn\.errorResponses\)/,
  )
  assert.match(env.remediation[0].message, /the app's Clerk SDK is too old for a new Clerk app/i)
  assert.equal(env.remediation[0].command, 'kovo lab vendor clerk --use test --json')
  assert.doesNotMatch(JSON.stringify(env.remediation), /persona remove/)

  // Any other error answer is the answerer's to fix: the step's fix names it, then tests again.
  fake.handlers.testPersonaAuthAction = refusedWith({
    responder: 'app',
    method: 'POST',
    url: `${LAB_ORIGIN}/api/sign-in`,
    status: 429,
    codes: ['rate_limited'],
    message: 'Too many attempts',
  })
  const limited = JSON.parse(
    (await cli(repo, ['persona', 'test', 'alice', ...conn(home, fake.url)])).stdout,
  )
  assert.match(
    limited.data.message,
    /the app answered POST \/api\/sign-in with HTTP 429 \(rate_limited; its message is in data\.check\.signIn\.errorResponses\)/,
  )
  assert.match(
    limited.remediation[0].message,
    /The HTTP 429 is the app's answer to what Kovo typed/,
  )
  assert.equal(
    limited.remediation[0].command,
    `kovo persona test alice --project ${PROJECT_ID} --json`,
  )
})

test('persona remove resolves the handle to its id; an unknown handle is a usage envelope', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const r = await cli(repo, ['persona', 'remove', 'bob', ...conn(home, fake.url)])
  assert.equal(r.code, 0, r.stdout)
  assert.equal(fake.calls.find(c => c.name === 'removePersona')?.data.personaId, BOB_ID)
  const missing = await cli(repo, ['persona', 'remove', 'zed', ...conn(home, fake.url)])
  assert.equal(missing.code, 8)
  assert.equal(
    JSON.parse(missing.stdout).remediation[0].command,
    `kovo persona list --project ${PROJECT_ID} --json`,
  )
})

test('scan --persona approves the personas at create and scope time and starts at level 3', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const r = await cli(repo, [
    'scan',
    '--persona',
    'alice',
    '--persona',
    BOB_ID,
    '--persona',
    'alice',
    '--no-wait',
    ...conn(home, fake.url),
  ])
  assert.equal(r.code, 0, r.stdout)
  const run = fake.calls.find(c => c.name === 'createRun')?.data
  assert.deepEqual(run.approvedPersonaIds, [ALICE_ID, BOB_ID])
  assert.equal(run.capabilityTier, 3)
  const scope = fake.calls.find(c => c.name === 'commandRun' && c.data.action === 'scope')?.data
  assert.deepEqual(scope.approvedPersonaIds, [ALICE_ID, BOB_ID])
  assert.equal(scope.capabilityTier, 3)
  assert.deepEqual([run.maxRpsPerOrigin, scope.maxRpsPerOrigin], [5, 5])
  const env = JSON.parse(r.stdout)
  assert.deepEqual(env.data.personas.approved, ['alice', 'bob'])
  assert.equal(env.data.personas.coverage.kind, 'covered')
  assert.deepEqual(env.data.personas.coverage.pairs, ['cross_tenant'])
  assert.match(env.data.message, /signed in as alice, bob/)
  assert.equal(r.stdout.split('This scan changes data in the lab, never outside it').length, 2)
  // An agent shows the user at once that the scan has started.
  assert.match(env.data.overview, /^Kovo scan [0-9a-f]{8} {2}at work/)
  assert.equal(env.data.overviewChanged, true)
})

test('scan with a thin persona set still runs and names the missing pair', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const r = await cli(repo, ['scan', '--persona', 'alice', '--no-wait', ...conn(home, fake.url)])
  assert.equal(r.code, 0, r.stdout)
  assert.deepEqual(fake.calls.find(c => c.name === 'createRun')?.data.approvedPersonaIds, [
    ALICE_ID,
  ])
  const env = JSON.parse(r.stdout)
  assert.equal(env.data.personas.coverage.kind, 'thin')
  assert.deepEqual(env.data.personas.coverage.missing, ['cross_tenant'])
  // The note is said once, in data.personas.coverage.hint; the message points there.
  assert.match(env.data.personas.coverage.hint, /Add a test account in another tenant/)
  assert.match(env.data.message, /Coverage is thin: read data\.personas\.coverage\.hint\./)
})

test('scan --persona refuses an unknown persona or a signed-out tier before creating anything', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const unknown = await cli(repo, [
    'scan',
    '--persona',
    'zed',
    '--no-wait',
    ...conn(home, fake.url),
  ])
  assert.equal(unknown.code, 8, unknown.stdout)
  assert.match(JSON.parse(unknown.stdout).data.message, /Unknown persona zed .*alice, bob/)
  const low = await cli(repo, [
    'scan',
    '--persona',
    'alice',
    '--tier',
    '1',
    '--no-wait',
    ...conn(home, fake.url),
  ])
  assert.equal(low.code, 8, low.stdout)
  assert.equal(fake.calls.filter(c => c.name === 'createRun').length, 0)
})

test('scan in a lab repo defaults to the lab project and lists its personas for the agent', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const r = await cli(repo, ['scan', '--no-wait', ...conn(home, fake.url)])
  assert.equal(r.code, 0, r.stdout)
  const env = JSON.parse(r.stdout)
  assert.equal(env.data.projectId, PROJECT_ID)
  assert.deepEqual(env.data.personas.approved, [])
  assert.deepEqual(
    env.data.personas.available.map((p: any) => p.handle),
    ['alice', 'bob'],
  )
  assert.match(env.data.message, /--persona <handle>/)
  assert.equal(fake.calls.find(c => c.name === 'createRun')?.data.approvedPersonaIds, undefined)
})

test('persona test names the calls of the Auth0 tenant that the lab does not have', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  mkdirSync(join(repo, '.kovo'))
  const auth0 = {
    domain: 'app-a.eu.auth0.com',
    clients: [{ name: 'web', redirectUris: ['/auth/callback'] }],
  }
  const accounts = [{ email: 'alice@app-a.test', password: 'lab-alice' }]
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify({ signIn: { auth0, accounts } }))
  const at = 'kovo-ext: Auth0 stand-in: '
  const log = [
    `${at}GET /api/v2/users/auth0%7Calice/organizations is not in the lab (404)`,
    `${at}GET /api/v2/users/auth0%7Cbob/organizations is not in the lab (404)`,
    `${at}GET /authorize refused (302 login_required)`,
  ]
  let answer = { code: 0, stdout: `${log.join('\n')}\n`, stderr: '' }
  const asked: string[] = []
  const runner = async (_cmd: string, args: string[]) => {
    if (args.includes('logs')) {
      asked.push(args.join(' '))
      return answer
    }
    return { code: 0, stdout: args.includes('ps') ? 'c-ext\n' : '', stderr: '' }
  }
  const test = async () =>
    JSON.parse(
      (await cli(repo, ['persona', 'test', 'alice', ...conn(home, fake.url)], { runner })).stdout,
    )
  const named = await test()
  assert.equal(named.status, 'ok')
  assert.deepEqual(named.data.missingTenantCalls, ['GET /api/v2/users/<id>/organizations'])
  assert.match(named.data.message, /does not have: GET \/api\/v2\/users\/<id>\/organizations\. /)
  assert.match(asked[0] ?? '', /logs --since 2026-12-01T00:00:00\.000Z c-ext$/)

  answer = { code: 1, stdout: '', stderr: 'Cannot connect to the Docker daemon' }
  const unread = await test()
  assert.match(unread.data.message, /could not read which calls .* \(Cannot connect to the Docker/)
})

test('persona test says which name a server of the app has to use for another one', async t => {
  const { home, repo } = labRepo(t)
  const fake = await fakeKovo(t)
  const slug = labProjectName(repo).replace('kovo-lab-', '')
  const host = `orders.${slug}.localhost`
  const record = (origin: string) =>
    writeFileSync(
      join(home, 'labs', `${labProjectName(repo)}.json`),
      JSON.stringify({ projectId: PROJECT_ID, origin, hostPorts: [] }),
    )
  const failed = `Failed to connect to ${host} port 3000 after 0 ms: Couldn't connect to server\n`
  let log = { code: 0, stdout: '', stderr: failed }
  const asked: string[] = []
  const runner = async (_cmd: string, args: string[]) => {
    if (args.includes('logs')) {
      asked.push(args.slice(args.indexOf('logs')).join(' '))
      return args.at(-1) === 'c-web' ? log : { code: 0, stdout: '', stderr: '' }
    }
    const rows = 'c-web web Up 1 minute\nc-orders orders Up 1 minute\nc-ext kovo-ext Up 1 minute\n'
    return { code: 0, stdout: args.includes('ps') ? rows : '', stderr: '' }
  }
  const said = async (): Promise<string> => {
    const args = ['persona', 'test', 'alice', ...conn(home, fake.url)]
    const env = JSON.parse((await cli(repo, args, { runner })).stdout)
    assert.equal(env.status, 'ok')
    return env.data.message
  }
  record(`http://web.${slug}.localhost:3000`)
  assert.ok((await said()).includes(`write \`http://orders:3000\` instead of \`${host}\``))
  const since = 'logs --since 2026-12-01T00:00:00.000Z'
  assert.deepEqual(asked.splice(0).sort(), [`${since} c-orders`, `${since} c-web`])
  log = { code: 0, stdout: `GET http://${host}:3000/ 200\n`, stderr: '' }
  assert.doesNotMatch(await said(), /Between containers|could not read/)
  log = { code: 1, stdout: '', stderr: 'no such container' }
  assert.match(await said(), /could not read what the app logged meanwhile \(no such container\)/)
  // A lab without such names is not asked.
  asked.length = 0
  record(LAB_ORIGIN)
  await said()
  assert.deepEqual(asked, [])
})
