// A lab running Clerk in test mode uses the app's own development keys from its local env files, with nothing typed
// (`packages/cli/src/lab-clerk-local-keys.mjs`): after keys typed into `.kovo/.env`, before an app Kovo creates.
// Fakes only: a fake `fetch` and `git`, a recording engine, a loopback RPC fake; temp dirs only.
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const load = rel => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', rel)).href)
const clerk = await load('lab-clerk.mjs')
const vendors = await load('lab-vendors.mjs')
const lab = await load('lab-boot.mjs')
const { parseDotenv } = await load('dotenv-read.mjs')
const { runCli } = await load('cli.mjs')
const wire = await load('wire.mjs')

const keyPair = name => ({
  host: `${name}.clerk.accounts.dev`,
  pk: `pk_test_${Buffer.from(`${name}.clerk.accounts.dev$`).toString('base64')}`,
  sk: `sk_test_MadeUp${name.replaceAll('-', '')}A1b2C3d4E5f6`,
})
const APP = keyPair('app-own-11')
const OTHER = keyPair('other-own-22')
const TYPED = keyPair('typed-33')
const KOVO = keyPair('kovo-made-44')
const LIVE_SK = `sk_live_${'A1b2'.repeat(6)}`
const LIVE_PK = `pk_live_${Buffer.from('clerk.app-a.example$').toString('base64')}`
const env = ({ pk, sk }, name = 'NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY') =>
  `${name}=${pk}\nCLERK_SECRET_KEY=${sk}\n`

function labRepo(t, files, entry = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-clerk-local-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const home = join(root, 'home')
  mkdirSync(home)
  const manifest = {
    vendors: { clerk: { uses: ['users'], use: 'test', decidedBy: 'user', ...entry } },
  }
  const all = { '.kovo/lab.json': JSON.stringify(manifest), ...files }
  for (const [rel, text] of Object.entries(all)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  return { root, repo, home, project: lab.labProjectName(repo) }
}

/** Clerk answering only the accountless create; every other call is a 404 the boot reports as a note. */
function fakeClerk() {
  const calls = []
  const fetch = async url => {
    calls.push(url)
    if (!url.endsWith('/v1/accountless_applications')) return new Response('{}', { status: 404 })
    const app = {
      publishable_key: KOVO.pk,
      secret_key: KOVO.sk,
      claim_url: 'https://claim.example',
    }
    return new Response(JSON.stringify(app), { status: 200 })
  }
  return { fetch, calls }
}

async function prepare({ repo, home, project }, git = async () => assert.fail('not a git repo')) {
  const settled = await vendors.settleLabVendors(repo)
  assert.equal(settled.kind, 'settled', JSON.stringify(settled))
  const api = fakeClerk()
  const lab = { home, project, repo, vendors: settled.vendors }
  const result = await clerk.prepareLabClerk({ fetch: api.fetch, now: () => 0, git }, lab)
  return { result, lab, calls: api.calls, wired: clerk.labClerkWiring(result, settled.vendors, []) }
}

const allFiles = dir =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter(e => e.isFile())
    .map(e => join(e.parentPath, e.name))

test('keys typed into .kovo/.env win, then the local env files, then an app Kovo creates', async t => {
  const typed = await prepare(labRepo(t, { '.kovo/.env': env(TYPED), '.env.local': env(APP) }))
  assert.equal(typed.result.kind, 'user_keys')
  assert.equal(typed.result.publishableKey, TYPED.pk)

  const local = await prepare(labRepo(t, { '.env.local': env(APP) }))
  assert.equal(local.result.kind, 'local_keys')
  assert.deepEqual(local.calls, [], 'no Clerk call: no app is created')
  assert.deepEqual(local.wired.env, {
    NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: APP.pk,
    CLERK_SECRET_KEY: APP.sk,
  })
  assert.deepEqual(
    local.wired.externalServices.map(s => s.host),
    ['api.clerk.com', APP.host],
  )
  assert.deepEqual(clerk.clerkSignIn(local.result), { publishableKey: APP.pk, devApp: 'user' })

  const none = await prepare(labRepo(t, { 'package.json': '{}' }))
  assert.equal(none.result.kind, 'kovo_app')
})

test('the file that wins in local development wins, and a pair may be split over two files', async t => {
  const { result } = await prepare(
    labRepo(t, {
      '.env': env(OTHER),
      '.env.development': `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY="${APP.pk}" # shared\n`,
      '.env.local': `export CLERK_SECRET_KEY='${APP.sk}'\r\n`,
      '.env.production': env(TYPED),
      '.env.example': env(TYPED),
    }),
  )
  assert.deepEqual(result.keys, { publishableKey: APP.pk, secretKey: APP.sk })
  assert.deepEqual(result.files, ['.env.local', '.env.development'])
})

test("a monorepo's app folder is found through git, and the boot names the file and how to choose otherwise", async t => {
  const app = labRepo(t, {
    'apps/web/package.json': '{}',
    'apps/web/.env.local': env(APP),
    'ignored/dep/.env': env(OTHER),
  })
  mkdirSync(join(app.repo, '.git'))
  const git = async () => ({ code: 0, stdout: 'apps/web/package.json\0', stderr: '' })
  const { result, wired } = await prepare(app, git)
  assert.deepEqual(result.files, ['apps/web/.env.local'])
  const { note } = wired.vendors.find(v => v.vendor === 'clerk')
  assert.match(note, /^Clerk: using your Clerk development keys from apps\/web\/\.env\.local\./)
  assert.match(note, /kovo lab vendor clerk --use test/)
  assert.match(note, /"keysFrom": "kovo"/)
  for (const key of [APP.pk, APP.sk]) assert.ok(!JSON.stringify(wired.vendors).includes(key))
})

test('framework-prefixed publishable names count; an unknown name does not', async t => {
  for (const prefix of ['', 'VITE_', 'PUBLIC_', 'EXPO_PUBLIC_', 'NUXT_PUBLIC_']) {
    const text = env(APP, `${prefix}CLERK_PUBLISHABLE_KEY`)
    const { result } = await prepare(labRepo(t, { '.env': text }))
    assert.equal(result.kind, 'local_keys', prefix)
  }
  const { result } = await prepare(
    labRepo(t, { '.env': env(APP, 'STAGING_CLERK_PUBLISHABLE_KEY') }),
  )
  assert.equal(result.kind, 'kovo_app')
})

test('live keys, placeholders and keys of a host outside Clerk development are never used', async t => {
  const live = await prepare(labRepo(t, { '.env.local': env({ pk: LIVE_PK, sk: LIVE_SK }) }))
  assert.equal(live.result.kind, 'kovo_app')
  assert.equal(live.wired.env.CLERK_SECRET_KEY, KOVO.sk)
  const { note } = live.wired.vendors[0]
  assert.match(note, /Only live Clerk keys are in \.env\.local, and a lab never uses live keys/)
  assert.ok(!note.includes(LIVE_SK) && !note.includes(LIVE_PK))

  const both = await prepare(
    labRepo(t, { '.env.local': env({ pk: LIVE_PK, sk: LIVE_SK }), '.env': env(APP) }),
  )
  assert.deepEqual(both.result.files, ['.env'])

  const foreign = `pk_test_${Buffer.from('collector.example$').toString('base64')}`
  for (const pk of [foreign, 'pk_test_...']) {
    const { result } = await prepare(labRepo(t, { '.env': env({ pk, sk: APP.sk }) }))
    assert.equal(result.kind, 'kovo_app', pk)
  }
})

test('folders with different pairs are ambiguous until keysFrom names one; "kovo" always creates an app', async t => {
  const files = { 'apps/admin/.env.local': env(OTHER), 'apps/web/.env.local': env(APP) }
  const ambiguous = await prepare(labRepo(t, files))
  assert.equal(ambiguous.result.kind, 'kovo_app')
  assert.match(
    ambiguous.result.notes[0],
    /different Clerk development keys \(apps\/admin\/\.env\.local, apps\/web\/\.env\.local\).*"keysFrom"/,
  )
  const named = await prepare(labRepo(t, files, { keysFrom: 'apps/web' }))
  assert.equal(named.result.keys.secretKey, APP.sk)
  const kovo = await prepare(labRepo(t, { '.env.local': env(APP) }, { keysFrom: 'kovo' }))
  assert.equal(kovo.result.kind, 'kovo_app')

  for (const keysFrom of ['../elsewhere', '/etc', 'C:\\app', '', 7]) {
    const settled = await vendors.settleLabVendors(labRepo(t, {}, { keysFrom }).repo)
    assert.equal(settled.kind, 'invalid', String(keysFrom))
    assert.match(settled.reason, /vendors\.clerk\.keysFrom must be "kovo"/)
  }
})

test(
  'an env file that links outside the repo is not read',
  { skip: process.platform === 'win32' },
  async t => {
    const app = labRepo(t, { 'package.json': '{}' })
    writeFileSync(join(app.root, 'outside.env'), env(APP))
    symlinkSync(join(app.root, 'outside.env'), join(app.repo, '.env.local'))
    const { result } = await prepare(app)
    assert.equal(result.kind, 'kovo_app')
    assert.match(result.notes[0], /did not read \.env\.local \(it links outside the repo\)/)
  },
)

test('a fake or off Clerk reads no env file and lists no folder', async t => {
  for (const use of ['fake', 'off']) {
    const app = labRepo(t, {})
    // Reading a directory named like an env file would be reported; listing the repo would call git.
    mkdirSync(join(app.repo, '.git'))
    mkdirSync(join(app.repo, '.env.local'))
    const git = async () => assert.fail('the repo is not listed')
    const reports = [{ vendor: 'clerk', use }]
    const where = { home: app.home, project: app.project, repo: app.repo, vendors: reports }
    const port = { fetch: async () => assert.fail('no Clerk call'), now: () => 0, git }
    assert.deepEqual(await clerk.prepareLabClerk(port, where), { kind: 'off' })
    assert.deepEqual(clerk.storedLabClerk(where), { kind: 'off' })
  }
  const off = labRepo(t, { '.env.local': env(APP) }, { use: 'off' })
  assert.deepEqual(clerk.personaClerk(off.home, off.project, off.repo), { kind: 'none' })
})

test('Kovo keeps only the folder; a restore re-reads the keys and says when they are gone', async t => {
  const app = labRepo(t, { 'apps/web/.env.local': env(APP) })
  const { lab: where } = await prepare(app)
  for (const file of [...allFiles(app.home), ...allFiles(join(app.repo, '.kovo'))])
    for (const key of [APP.pk, APP.sk]) assert.ok(!readFileSync(file, 'utf8').includes(key), file)
  const again = clerk.storedLabClerk(where)
  assert.equal(again.kind, 'local_keys')
  assert.equal(again.keys.secretKey, APP.sk)

  rmSync(join(app.repo, 'apps/web/.env.local'))
  const gone = clerk.storedLabClerk(where)
  assert.equal(gone.kind, 'failed')
  assert.match(gone.reason, /no longer in the env files of apps\/web.*kovo lab boot --json/)
  assert.equal(clerk.purgeLabClerk(app.home, app.project), false, 'Kovo created no app to report')
  assert.ok(!existsSync(join(app.home, 'labs', `${app.project}.clerk`)))
})

test('a boot passes the keys as compose process env only: never argv, output or the result', async t => {
  const app = labRepo(t, { '.env.local': env(APP), '.kovo/lab.compose.yml': 'services: {}\n' })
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
        assert.ok(
          !JSON.stringify([args, options]).includes(APP.sk),
          'the version check gets no key',
        )
        return { code: 0, stdout: '5.8.1\n', stderr: '' }
      }
      compose.push({ args, env: options?.env })
      return { code: 1, stdout: '', stderr: `invalid build arg ${APP.pk}\ninvalid value ${APP.sk}` }
    },
  }
  const progress = []
  const ctx = {
    cwd: app.repo,
    now: () => 0,
    sleep: async () => {},
    runner: async () => ({ code: 128, stdout: '', stderr: 'fatal: not a git repository' }),
  }
  const result = await lab.labBoot(ctx, {
    repo: app.repo,
    labSource: async () => ({ kind: 'host', path: app.repo }),
    composeFile: join('.kovo', 'lab.compose.yml'),
    service: null,
    port: null,
    engine,
    rpc: async () => assert.fail('no rpc'),
    home: app.home,
    enableLocalLab: async () => assert.fail('no consent'),
    onProgress: p => progress.push(p),
    knownProjectId: null,
    fetch: async () => assert.fail('no Clerk call'),
  })
  assert.equal(result.kind, 'failed')
  assert.ok(compose.length > 0)
  for (const call of compose) assert.equal(call.env.CLERK_SECRET_KEY, APP.sk)
  const shown = JSON.stringify([result, progress, compose.map(c => c.args)])
  for (const key of [APP.pk, APP.sk]) assert.ok(!shown.includes(key))
  assert.match(shown, /\[NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY from \.env\.local\]/)
})

test("persona add --create-in-clerk creates the test user in the user's own instance and says so", async t => {
  const app = labRepo(t, { 'apps/web/.env.local': env(APP) })
  await prepare(app)
  const projectId = '11111111-1111-4111-8111-111111111111'
  const personaId = '66666666-6666-4666-8666-666666666666'
  const origin = 'http://web:3000'
  const record = { projectId, origin, restore: null, hostPorts: [] }
  writeFileSync(join(app.home, 'labs', `${app.project}.json`), JSON.stringify(record))
  const persona = { id: personaId, handle: 'ada', authKind: 'login', roleLabel: 'ada' }
  const registered = []
  const handlers = {
    projectData: () => ({ assets: [{ origin, thirdParty: false }], personas: [persona] }),
    registerLabSignInProvider: data => {
      registered.push(data)
      return { id: projectId, origin: `https://${APP.host}` }
    },
    registerPersona: data => ({ id: personaId, handle: data.handle }),
  }
  const byPath = new Map(
    Object.entries(handlers).map(([name, fn]) => [`/_serverFn/${wire.serverFnId(name)}`, fn]),
  )
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    let body = ''
    for await (const chunk of req) body += chunk
    const raw = req.method === 'GET' ? url.searchParams.get('payload') : body
    const { data } = wire.decodePayload(JSON.parse(raw ?? 'null'))
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result: byPath.get(url.pathname)(data) }).t))
  })
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const clerkCalls = []
  let out = ''
  const argv = [
    'persona',
    'add',
    '--handle',
    'ada',
    '--kind',
    'login',
    '--email',
    'ada@example.com',
  ]
  const url = `http://127.0.0.1:${server.address().port}`
  const code = await runCli(
    [...argv, '--create-in-clerk', '--url', url, '--token', 'b'.repeat(64), '--json'],
    {
      env: { KOVO_HOME: app.home, KOVO_DISABLE_UPDATE_CHECK: '1' },
      homedir: app.home,
      cwd: app.repo,
      sleep: async () => {},
      runner: async () => ({ code: 127, stdout: '', stderr: '' }),
      setup: {},
      stdout: s => (out += s),
      stderr: s => (out += s),
      personaIo: {
        readStdin: async () => assert.fail('no secret is read'),
        prompt: async () => assert.fail('no secret is prompted'),
        fetch: async (to, init) => {
          clerkCalls.push({ to, auth: init.headers.Authorization })
          return new Response('{"id":"user_1"}', { status: 200 })
        },
      },
    },
  )
  assert.equal(code, 0, out)
  assert.deepEqual(clerkCalls, [{ to: 'https://api.clerk.com/v1/users', auth: `Bearer ${APP.sk}` }])
  assert.equal(registered[0].publishableKey, APP.pk)
  assert.equal(registered[0].devApp, 'user')
  assert.match(out, /ada\+clerk_test@example\.com.*in your own Clerk development instance/)
  // An app that lists its admins by Clerk user id needs it.
  assert.equal(JSON.parse(out).data.clerkUserId, 'user_1')
  assert.match(out, /Kovo answers its email-code step with Clerk's fixed development code/)
  for (const key of [APP.pk, APP.sk]) assert.ok(!out.includes(key))
})

test('the dotenv reader expands and executes nothing', () => {
  const text = '# A=1\nA=$(id)\nexport B="${A} # kept"\nC=x # note\n  D = \'y\' \nnot a line\n'
  assert.deepEqual(parseDotenv(text), [
    { name: 'A', value: '$(id)' },
    { name: 'B', value: '${A} # kept' },
    { name: 'C', value: 'x' },
    { name: 'D', value: 'y' },
  ])
})
