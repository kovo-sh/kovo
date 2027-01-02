// A lab whose app signs in with Clerk runs `vendors.clerk` `use: 'test'` against a Clerk development app Kovo creates
// with no Clerk account (`packages/cli/src/lab-clerk.mjs`): once per lab project, reused, never shown, user keys first.
// Fakes only: Clerk is a fake `fetch`, the engine a recording fake, Kovo's server a loopback RPC fake; temp dirs only.
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const load = rel => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', rel)).href)
const clerk = await load('lab-clerk.mjs')
const vendors = await load('lab-vendors.mjs')
const lab = await load('lab-boot.mjs')
const { runCli } = await load('cli.mjs')
const wire = await load('wire.mjs')

/** Made-up development keys: the publishable key encodes a made-up Frontend API host, as Clerk's do. */
const FAPI = 'happy-lab-12.clerk.accounts.dev'
const PK = `pk_test_${Buffer.from(`${FAPI}$`).toString('base64')}`
const SK = 'sk_test_KovoLabFakeSecretA1b2C3d4E5f6G7h8'
const CLAIM = 'https://dashboard.clerk.com/apps/claim?token=made-up-claim-token'
const USER_FAPI = 'own-keys-34.clerk.accounts.dev'
const USER_PK = `pk_test_${Buffer.from(`${USER_FAPI}$`).toString('base64')}`
const USER_SK = 'sk_test_UserOwnFakeSecretZ9y8X7w6V5u4'
const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const PERSONA_ID = '66666666-6666-4666-8666-666666666666'
const TOKEN = 'b'.repeat(64)
const ORIGIN = 'http://web:3000'

function labRepo(t, clerkEntry, env) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-clerk-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const home = join(root, 'home')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(home)
  writeFileSync(
    join(repo, '.kovo', 'lab.json'),
    `${JSON.stringify({ vendors: { clerk: clerkEntry } })}\n`,
  )
  if (env !== undefined) writeFileSync(join(repo, '.kovo', '.env'), env, { mode: 0o600 })
  return { repo, home, project: lab.labProjectName(repo) }
}

const testMode = uses => ({ uses, use: 'test', decidedBy: 'user' })

/** Clerk as a recording fake `fetch`: the accountless create, organization settings, the Frontend API environment. */
function fakeClerk({ password = true } = {}) {
  const calls = []
  const fetch = async (url, init) => {
    const call = { url, method: init.method, headers: { ...init.headers }, body: init.body ?? null }
    calls.push(call)
    const json = (status, body) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json' },
      })
    if (url === 'https://api.clerk.com/v1/accountless_applications')
      return json(200, {
        object: 'accountless_application',
        publishable_key: PK,
        secret_key: SK,
        claim_url: CLAIM,
      })
    if (url === 'https://api.clerk.com/v1/instance/organization_settings')
      return json(200, { object: 'organization_settings', enabled: true })
    if (url === `https://${FAPI}/v1/environment`)
      return json(200, {
        user_settings: {
          attributes: {
            email_address: { enabled: true, used_for_first_factor: true },
            password: { enabled: password },
          },
        },
      })
    return json(404, { errors: [{ code: 'resource_not_found', message: 'not found' }] })
  }
  return { fetch, calls }
}

const settled = async repo => {
  const s = await vendors.settleLabVendors(repo)
  assert.equal(s.kind, 'settled', JSON.stringify(s))
  return s.vendors
}

test('Kovo creates one accountless Clerk app per lab with the pinned CLI call, stores it mode 600, and reuses it', async t => {
  const { repo, home, project } = labRepo(t, testMode(['users', 'frontend_api', 'organizations']))
  const clerkApi = fakeClerk()
  const port = { fetch: clerkApi.fetch, now: () => Date.UTC(2026, 0, 2) }
  const reports = await settled(repo)

  const first = await clerk.prepareLabClerk(port, { home, project, repo, vendors: reports })
  assert.equal(first.kind, 'kovo_app')
  assert.equal(first.created, true)
  assert.equal(first.frontendHost, FAPI)
  const create = clerkApi.calls.filter(c => c.url.endsWith('/v1/accountless_applications'))
  assert.equal(create.length, 1)
  assert.equal(create[0].method, 'POST')
  assert.equal(create[0].headers['Content-Type'], 'application/x-www-form-urlencoded')
  assert.equal(create[0].body, 'source=kovo-lab')
  assert.equal(
    create[0].headers.Authorization,
    undefined,
    'the create call signs in to no Clerk account',
  )
  const orgs = clerkApi.calls.find(c => c.url.endsWith('/organization_settings'))
  assert.equal(orgs?.method, 'PATCH')
  assert.equal(orgs.headers.Authorization, `Bearer ${SK}`)
  assert.deepEqual(JSON.parse(orgs.body), { enabled: true })

  const file = join(home, 'labs', `${project}.clerk`, 'app.json')
  assert.equal(first.dir, join(home, 'labs', `${project}.clerk`))
  if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600)
  const stored = JSON.parse(readFileSync(file, 'utf8'))
  assert.deepEqual(stored, {
    publishableKey: PK,
    secretKey: SK,
    claimUrl: CLAIM,
    createdAt: '2026-01-02T00:00:00.000Z',
    organizations: true,
  })
  assert.ok(!existsSync(join(repo, '.kovo', '.env')), "the repo's .env files are never written")

  const again = await clerk.prepareLabClerk(port, { home, project, repo, vendors: reports })
  assert.equal(again.kind, 'kovo_app')
  assert.equal(again.created, false)
  assert.equal(
    clerkApi.calls.filter(c => c.url.endsWith('/v1/accountless_applications')).length,
    1,
    'reused, not re-created',
  )
  assert.equal(
    clerkApi.calls.filter(c => c.url.endsWith('/organization_settings')).length,
    1,
    'organizations set once',
  )

  const created = clerk.labClerkWiring(first, reports, []).vendors.find(v => v.vendor === 'clerk')
  assert.match(
    created.note,
    /^Clerk: Kovo created a Clerk development app for this lab \(no Clerk account needed\)/,
  )
  assert.ok(created.note.includes(first.dir))
  assert.match(created.note, /kovo lab vendor clerk --use test/)
  const reused = clerk.labClerkWiring(again, reports, []).vendors.find(v => v.vendor === 'clerk')
  assert.match(reused.note, /^Clerk: using the Clerk development app Kovo created for this lab/)
  for (const note of [created.note, reused.note])
    for (const key of [PK, SK, CLAIM]) assert.ok(!note.includes(key))
})

test("a Clerk app without email + password sign-in says it needs claiming, and a Clerk webhook says it can't be delivered", async t => {
  const { repo, home, project } = labRepo(t, testMode(['users', 'webhooks']))
  const result = await clerk.prepareLabClerk(
    { fetch: fakeClerk({ password: false }).fetch, now: () => 0 },
    {
      home,
      project,
      repo,
      vendors: await settled(repo),
    },
  )
  assert.equal(result.kind, 'kovo_app')
  const notes = result.notes.join('\n')
  assert.match(notes, /has password off, and Clerk changes sign-in methods only on a claimed app/)
  assert.match(notes, /claim link in .*app\.json \(`claimUrl`\)/)
  assert.ok(!notes.includes(CLAIM), 'the claim link itself is never shown')
  assert.match(notes, /Clerk cannot deliver webhooks into the lab/)
})

test("the user's own keys in .kovo/.env win: no Clerk call, no compose env, egress from their publishable key", async t => {
  const env = `CLERK_SECRET_KEY=${USER_SK}\nNEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=${USER_PK}\n`
  const { repo, home, project } = labRepo(t, testMode(['users', 'frontend_api']), env)
  const port = {
    fetch: async url => assert.fail(`no Clerk call with the user's keys: ${url}`),
    now: () => 0,
  }
  const reports = await settled(repo)
  const result = await clerk.prepareLabClerk(port, { home, project, repo, vendors: reports })
  assert.deepEqual(result, {
    kind: 'user_keys',
    frontendHost: USER_FAPI,
    publishableKey: USER_PK,
    notes: [],
  })
  assert.deepEqual(clerk.clerkSignIn(result), { publishableKey: USER_PK, devApp: 'user' })
  const wired = clerk.labClerkWiring(result, reports, [])
  assert.deepEqual(wired.env, {}, 'compose reads them from .kovo/.env itself')
  assert.deepEqual(
    wired.externalServices.map(s => s.host),
    ['api.clerk.com', USER_FAPI],
  )
  assert.match(
    wired.vendors.find(v => v.vendor === 'clerk').note,
    /^Clerk: using your Clerk development keys from \.kovo\/\.env/,
  )
  assert.ok(!existsSync(join(home, 'labs', `${project}.clerk`)), 'no app is created')
})

test('kovo lab vendor clerk --use test needs no key; typed keys are saved for the lab and win', async t => {
  const { repo } = labRepo(t, { uses: ['users', 'frontend_api'] })
  const noTty = await vendors.chooseVendor(repo, 'clerk', 'test', async () => ({ kind: 'no_tty' }))
  assert.equal(noTty.kind, 'recorded')
  assert.match(
    noTty.message,
    /local env files .*without any, Kovo creates a Clerk development app for this lab \(no Clerk account needed\)/,
  )
  const manifest = JSON.parse(readFileSync(join(repo, '.kovo', 'lab.json'), 'utf8'))
  assert.deepEqual(manifest.vendors.clerk, {
    uses: ['users', 'frontend_api'],
    use: 'test',
    decidedBy: 'user',
  })
  assert.deepEqual(manifest.externalServices, [
    { name: 'Clerk', host: 'api.clerk.com', mode: 'test' },
  ])
  assert.ok(!existsSync(join(repo, '.kovo', '.env')))

  const prompts = []
  const typed = [USER_SK, USER_PK]
  const own = await vendors.chooseVendor(repo, 'clerk', 'test', async prompt => {
    prompts.push(prompt)
    return { kind: 'line', text: typed.shift() }
  })
  assert.equal(own.kind, 'recorded')
  assert.match(
    prompts[0],
    /^Clerk secret key \(sk_test_\.\.\.; press Enter to use the app's own development keys, or an app Kovo creates\): $/,
  )
  assert.ok(!own.message.includes(USER_SK) && !own.message.includes(USER_PK))
  const saved = readFileSync(join(repo, '.kovo', '.env'), 'utf8')
  assert.equal(saved, `CLERK_SECRET_KEY=${USER_SK}\nNEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=${USER_PK}\n`)

  const live = await vendors.chooseVendor(repo, 'clerk', 'test', async () => ({
    kind: 'line',
    text: `sk_live_${'A1b2'.repeat(6)}`,
  }))
  assert.equal(live.kind, 'needs_human')
  const question = (await vendors.settleLabVendors(labRepo(t, { uses: ['frontend_api'] }).repo))
    .questions[0]
  assert.match(
    question.options.find(o => o.use === 'test').text,
    /Kovo creates a Clerk development app for this lab/,
  )
})

test('a boot gives compose both keys as process env only: never argv, never the result, scrubbed from log tails', async t => {
  const { repo, home } = labRepo(t, testMode(['users', 'frontend_api']))
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services: {}\n')
  const compose = []
  const engine = {
    kovoProject: 'kovo',
    // Only the question a failed boot asks: is the engine alive?
    docker: async args =>
      args[0] === 'version'
        ? { code: 0, stdout: '29.1.3\n', stderr: '' }
        : assert.fail(`no docker call: ${args.join(' ')}`),
    compose: async (args, options) => {
      if (args[0] === 'version') {
        assert.ok(!JSON.stringify([args, options]).includes(SK), 'the version check gets no key')
        return { code: 0, stdout: '5.8.1\n', stderr: '' }
      }
      compose.push({ args, env: options?.env })
      // Compose echoing an interpolated value into its error: the boot result must not carry it.
      return {
        code: 1,
        stdout: '',
        stderr: `service web: invalid build arg ${PK}\ninvalid environment ${SK}`,
      }
    },
  }
  const ctx = {
    cwd: repo,
    now: () => 0,
    sleep: async () => {},
    runner: async () => ({ code: 128, stdout: '', stderr: 'fatal: not a git repository' }),
  }
  const result = await lab.labBoot(ctx, {
    repo,
    labSource: async () => ({ kind: 'host', path: repo }),
    composeFile: join('.kovo', 'lab.compose.yml'),
    service: null,
    port: null,
    engine,
    rpc: async () => assert.fail('no rpc'),
    home,
    enableLocalLab: async () => assert.fail('no consent'),
    onProgress: () => {},
    knownProjectId: null,
    fetch: fakeClerk().fetch,
  })
  assert.equal(result.kind, 'failed')
  assert.ok(compose.length > 0)
  for (const call of compose) {
    assert.deepEqual(call.env, { NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: PK, CLERK_SECRET_KEY: SK })
    for (const arg of call.args)
      for (const key of [PK, SK]) assert.ok(!arg.includes(key), `argv carries a key: ${arg}`)
  }
  const shown = JSON.stringify(result)
  for (const key of [PK, SK, CLAIM])
    assert.ok(!shown.includes(key), 'the boot result carries no key')
  assert.match(shown, /\[NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY from Kovo's Clerk app keys\]/)
})

test("lab compose's process env is the engine's own variables plus Kovo's keys, forwarded into the WSL distro", async t => {
  const { home } = labRepo(t, testMode(['users']))
  const runs = []
  const ctx = {
    env: { PATH: '/usr/bin', HOME: home, AWS_SECRET_ACCESS_KEY: 'host-secret-never-forwarded' },
    cwd: home,
    platform: 'win32',
    stackRuntime: {
      engine: 'wsl-kovo',
      composeArgv: args => ['wsl.exe', 'docker', 'compose', ...args],
      dockerArgv: args => ['wsl.exe', 'docker', ...args],
    },
    runner: async (command, args, options) => {
      runs.push({ command, args, env: options.env })
      return { code: 0, stdout: '', stderr: '' }
    },
  }
  const engine = lab.labEngine(ctx, home)
  await engine.compose(['config'], {
    env: { NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: PK, CLERK_SECRET_KEY: SK },
  })
  await engine.compose(['ps'])
  const [keyed, plain] = runs
  assert.equal(keyed.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY, PK)
  assert.equal(keyed.env.CLERK_SECRET_KEY, SK)
  assert.deepEqual(keyed.env.WSLENV.split(':').sort(), [
    'CLERK_SECRET_KEY',
    'NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY',
  ])
  assert.equal(keyed.env.AWS_SECRET_ACCESS_KEY, undefined)
  assert.equal(plain.env.CLERK_SECRET_KEY, undefined)
  for (const run of runs) assert.ok(!run.args.some(a => a.includes(SK) || a.includes(PK)))
})

test('the lab may reach api.clerk.com and the Frontend API host its publishable key encodes, nothing listed by hand', () => {
  const app = (pk, host) => ({
    kind: 'kovo_app',
    keys: { publishableKey: pk, secretKey: SK },
    frontendHost: host,
    created: false,
    dir: '/x',
    notes: [],
  })
  const other = 'quiet-owl-07.clerk.accounts.dev'
  const otherPk = `pk_test_${Buffer.from(`${other}$`).toString('base64')}`
  const listed = [{ name: 'Clerk', host: 'api.clerk.com', mode: 'test' }]
  assert.deepEqual(clerk.labClerkWiring(app(PK, FAPI), [], listed).externalServices, [
    ...listed,
    { name: 'Clerk Frontend API', host: FAPI, mode: 'test' },
  ])
  assert.deepEqual(
    clerk.labClerkWiring(app(otherPk, other), [], []).externalServices.map(s => s.host),
    ['api.clerk.com', other],
  )
  assert.deepEqual(clerk.labClerkWiring({ kind: 'off' }, [], listed).externalServices, listed)
})

test('createClerkUser creates the user through the Backend API with the lab key, or re-keys an existing email', async () => {
  const calls = []
  const answers = [
    new Response(
      JSON.stringify({ errors: [{ code: 'form_identifier_exists', message: 'taken' }] }),
      { status: 422 },
    ),
    new Response(JSON.stringify([{ id: 'user_2abc' }]), { status: 200 }),
    new Response('{}', { status: 200 }),
  ]
  const fetch = async (url, init) => {
    calls.push({ url, ...init, body: init.body === undefined ? null : JSON.parse(init.body) })
    return answers.shift()
  }
  const password = clerk.newClerkPassword()
  assert.match(password, /^[A-Za-z0-9_-]{32}$/)
  const existing = await clerk.createClerkUser(fetch, SK, 'ada@app-a.test', password)
  assert.equal(existing.kind, 'ready')
  assert.equal(existing.created, false)
  assert.deepEqual(
    calls.map(c => `${c.method} ${c.url}`),
    [
      'POST https://api.clerk.com/v1/users',
      'GET https://api.clerk.com/v1/users?email_address=ada%40app-a.test',
      'PATCH https://api.clerk.com/v1/users/user_2abc',
    ],
  )
  for (const c of calls) assert.equal(c.headers.Authorization, `Bearer ${SK}`)
  assert.deepEqual(calls[0].body, {
    email_address: ['ada@app-a.test'],
    password,
    skip_password_checks: true,
  })
  assert.deepEqual(calls[2].body, { password, skip_password_checks: true })

  const refused = await clerk.createClerkUser(
    async (_url, init) =>
      new Response(
        JSON.stringify({
          errors: [{ code: 'form_password_pwned', message: JSON.parse(init.body).password }],
        }),
        { status: 422 },
      ),
    SK,
    'bob@app-a.test',
    clerk.newClerkPassword(),
  )
  assert.equal(refused.kind, 'failed')
  assert.match(
    refused.reason,
    /^Clerk refused to create bob@app-a\.test: HTTP 422 \(form_password_pwned: \[password\]\)$/,
  )
})

async function fakeKovo(t, handlers) {
  const byId = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const calls = []
  const server = createServer((req, res) => {
    const chunks = []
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
      calls.push({ name, data })
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload({ result: handler(data) }).t))
    })
  })
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  t.after(
    () =>
      new Promise(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  return { url: `http://127.0.0.1:${server.address().port}`, calls }
}

async function cli(cwd, home, argv, extra = {}) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: { KOVO_HOME: home, KOVO_DISABLE_UPDATE_CHECK: '1' },
    homedir: home,
    cwd,
    sleep: async () => {},
    pollMs: 1,
    runner: async () => ({ code: 127, stdout: '', stderr: 'not installed (test runner)' }),
    setup: {},
    stdout: s => (stdout += s),
    stderr: s => (stderr += s),
    ...extra,
  })
  return { code, stdout, stderr }
}

test('kovo persona add --create-in-clerk registers the lab sign-in provider and the persona, then the Clerk test user', async t => {
  const { repo, home, project } = labRepo(t, testMode(['users', 'frontend_api']))
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(
    join(home, 'labs', `${project}.json`),
    JSON.stringify({ projectId: PROJECT_ID, origin: ORIGIN, restore: null, hostPorts: [] }),
  )
  await clerk.prepareLabClerk(
    { fetch: fakeClerk().fetch, now: () => 0 },
    { home, project, repo, vendors: await settled(repo) },
  )
  const persona = {
    id: PERSONA_ID,
    handle: 'ada',
    authKind: 'login',
    tenantRef: 'org-a',
    roleLabel: 'ada',
  }
  const fake = await fakeKovo(t, {
    projectData: () => ({ assets: [{ origin: ORIGIN, thirdParty: false }], personas: [persona] }),
    registerLabSignInProvider: () => ({ id: PROJECT_ID, origin: `https://${FAPI}` }),
    registerPersona: data => ({ id: PERSONA_ID, handle: data.handle }),
  })
  const clerkCalls = []
  const r = await cli(
    repo,
    home,
    [
      'persona',
      'add',
      '--handle',
      'ada',
      '--tenant',
      'org-a',
      '--kind',
      'login',
      '--email',
      'ada@example.com',
      '--create-in-clerk',
      '--url',
      fake.url,
      '--token',
      TOKEN,
      '--json',
    ],
    {
      personaIo: {
        readStdin: async () => assert.fail('no secret is read'),
        prompt: async () => assert.fail('no secret is prompted'),
        fetch: async (url, init) => {
          clerkCalls.push({ url, ...init })
          return new Response(JSON.stringify({ id: 'user_1' }), { status: 200 })
        },
      },
    },
  )
  assert.equal(r.code, 0, r.stdout + r.stderr)
  assert.equal(JSON.parse(r.stdout).status, 'ok')
  assert.equal(clerkCalls.length, 1)
  assert.equal(clerkCalls[0].url, 'https://api.clerk.com/v1/users')
  assert.equal(clerkCalls[0].headers.Authorization, `Bearer ${SK}`)
  const { password } = JSON.parse(clerkCalls[0].body)
  assert.deepEqual(JSON.parse(clerkCalls[0].body).email_address, ['ada+clerk_test@example.com'])
  // The provider first (the server derives its origin from the key), then the persona, then the Clerk user.
  assert.deepEqual(
    fake.calls.map(c => c.name).filter(n => n !== 'projectData'),
    ['registerLabSignInProvider', 'registerPersona'],
  )
  const provider = fake.calls.find(c => c.name === 'registerLabSignInProvider').data
  assert.deepEqual(
    { ...provider, requestId: undefined },
    {
      requestId: undefined,
      projectId: PROJECT_ID,
      vendor: 'clerk',
      publishableKey: PK,
      devApp: 'kovo',
      assetHosts: ['cdn.protect.clerk.com'],
    },
  )
  const registered = fake.calls.find(c => c.name === 'registerPersona')?.data
  assert.equal(registered.secret, password)
  assert.deepEqual(
    registered.originAllowlist,
    [ORIGIN],
    'the Clerk Frontend API is never a persona origin',
  )
  assert.equal(registered.loginConfig.email, 'ada+clerk_test@example.com')
  assert.equal(
    registered.loginConfig.idpOrigins,
    undefined,
    'the server attaches the registered provider itself',
  )
  assert.match(JSON.parse(r.stdout).data.message ?? r.stdout, /ada\+clerk_test@example\.com/)
  for (const value of [password, SK, PK])
    assert.ok(!r.stdout.includes(value) && !r.stderr.includes(value))
})

test('kovo persona add --create-in-clerk removes the persona again when Clerk refuses the user, and refuses .test', async t => {
  const { repo, home, project } = labRepo(t, testMode(['users', 'frontend_api']))
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(
    join(home, 'labs', `${project}.json`),
    JSON.stringify({ projectId: PROJECT_ID, origin: ORIGIN, restore: null, hostPorts: [] }),
  )
  await clerk.prepareLabClerk(
    { fetch: fakeClerk().fetch, now: () => 0 },
    { home, project, repo, vendors: await settled(repo) },
  )
  const fake = await fakeKovo(t, {
    projectData: () => ({ assets: [{ origin: ORIGIN, thirdParty: false }], personas: [] }),
    registerLabSignInProvider: () => ({ id: PROJECT_ID, origin: `https://${FAPI}` }),
    registerPersona: data => ({ id: PERSONA_ID, handle: data.handle }),
    removePersona: data => ({ id: data.personaId }),
  })
  const argv = email => [
    'persona',
    'add',
    '--handle',
    'ada',
    '--kind',
    'login',
    '--email',
    email,
    '--create-in-clerk',
    '--url',
    fake.url,
    '--token',
    TOKEN,
    '--json',
  ]
  const refusing = {
    readStdin: async () => assert.fail('no secret is read'),
    prompt: async () => assert.fail('no secret is prompted'),
    fetch: async () =>
      new Response(
        JSON.stringify({ errors: [{ code: 'form_param_format_invalid', message: 'bad' }] }),
        { status: 422 },
      ),
  }
  const r = await cli(repo, home, argv('ada@example.com'), { personaIo: refusing })
  assert.equal(r.code, 1, r.stdout + r.stderr)
  assert.match(
    JSON.parse(r.stdout).data.message,
    /Clerk refused to create ada\+clerk_test@example\.com.*Kovo removed the persona/,
  )
  assert.deepEqual(fake.calls.find(c => c.name === 'removePersona')?.data.personaId, PERSONA_ID)

  const usage = await cli(repo, home, argv('ada@app-a.test'), { personaIo: refusing })
  assert.equal(usage.code, 8)
  assert.match(JSON.parse(usage.stdout).data.message, /Clerk refuses ada@app-a\.test.*example\.com/)

  // A live key put into `.kovo/.env` while the lab ran: the same words as a boot, and no call to Clerk or Kovo's server.
  const live = `sk_${'live'}_${'A1b2'.repeat(6)}`
  writeFileSync(join(repo, '.kovo', '.env'), `CLERK_SECRET_KEY=${live}\n`)
  const before = fake.calls.length
  const refused = await cli(repo, home, argv('ada@example.com'), {
    personaIo: { ...refusing, fetch: async () => assert.fail('Clerk is not asked') },
  })
  assert.equal(refused.code, 1)
  assert.match(
    JSON.parse(refused.stdout).data.message,
    /^\.kovo\/\.env:1 sets CLERK_SECRET_KEY to a live key\. A scan changes data/,
  )
  assert.ok(!(refused.stdout + refused.stderr).includes(live))
  assert.deepEqual(
    fake.calls.slice(before).filter(c => c.name !== 'projectData'),
    [],
  )
})

test('kovo lab down --purge deletes the stored Clerk keys; a plain down keeps them for the next boot', async t => {
  const { repo, home, project } = labRepo(t, testMode(['users']))
  await clerk.prepareLabClerk(
    { fetch: fakeClerk().fetch, now: () => 0 },
    { home, project, repo, vendors: await settled(repo) },
  )
  const dir = join(home, 'labs', `${project}.clerk`)
  const setup = {
    labEngine: () => ({}),
    labDown: async (_engine, _home, p) => ({ kind: 'down', project: p, removed: [] }),
  }
  const plain = await cli(repo, home, ['lab', 'down', '--json', '--repo', repo], { setup })
  assert.equal(plain.code, 0, plain.stdout + plain.stderr)
  assert.ok(existsSync(dir))
  const purged = await cli(repo, home, ['lab', 'down', '--purge', '--json', '--repo', repo], {
    setup,
  })
  assert.equal(purged.code, 0, purged.stdout + purged.stderr)
  assert.match(
    JSON.parse(purged.stdout).data.message,
    /Deleted the keys of the Clerk development app Kovo created for this lab/,
  )
  assert.ok(!existsSync(dir))
  assert.equal(clerk.purgeLabClerk(home, project), false)
})
