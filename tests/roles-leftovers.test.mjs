/**
 * Account roles, the lab address before the first boot, and `persona test` with several accounts (hermetic: a loopback
 * fake Web-RPC server, a fake lab engine, temp dirs):
 *   - a role label defaults to the privilege, else stays empty and the envelope says so; it is never the handle
 *   - the server's persona schemas accept that empty label
 *   - `kovo lab boot --plan` needs no engine and no lab file, and names the origin the real boot then reports
 *   - `kovo persona test a b` reaches the check through `runCli`, as its help says
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { createBrowserSessionPersonaSchema } from '../src/actions-auth-capture.ts'
import { createPersona } from '../src/domain.ts'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'

function sandbox(t) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-roles-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const home = join(root, 'home')
  const repo = join(root, 'app-a')
  mkdirSync(home)
  mkdirSync(repo)
  return { home, repo }
}

async function cli({ home, repo }, argv, extra = {}) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: { KOVO_HOME: home, KOVO_DISABLE_UPDATE_CHECK: '1' },
    homedir: home,
    cwd: repo,
    sleep: async () => {},
    runner: async () => ({ code: 127, stdout: '', stderr: 'not installed (test runner)' }),
    stdout: s => (stdout += s),
    stderr: s => (stderr += s),
    ...extra,
  })
  return { code, stdout, stderr }
}

/** A fake server that stores what `registerPersona` sends, as the real one does. */
async function fakeKovo(t) {
  const personas = []
  const registered = []
  const handlers = {
    projectData: () => ({ assets: [{ origin: ORIGIN, thirdParty: false }], personas }),
    registerPersona: data => {
      registered.push(data)
      const id = `66666666-6666-4666-8666-66666666666${personas.length}`
      personas.push({ ...data, id, canaryMarkers: [], createdAt: 1 })
      return { id, handle: data.handle }
    },
    testPersonaAuthAction: () => ({
      ok: true,
      outcome: 'ok',
      origin: ORIGIN,
      path: '/me',
      status: 200,
      durationMs: 5,
      authHint: '',
    }),
  }
  const byId = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const name = byId.get(url.pathname.split('/').pop())
    const raw =
      req.method === 'GET'
        ? url.searchParams.get('payload')
        : Buffer.concat(chunks).toString('utf8')
    const result = handlers[name](wire.decodePayload(JSON.parse(raw ?? 'null')).data)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result }).t))
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const conn = [
    '--url',
    `http://127.0.0.1:${server.address().port}`,
    '--token',
    'b'.repeat(64),
    '--project',
    PROJECT,
    '--json',
  ]
  return { registered, conn }
}

const personaIo = { readStdin: async () => ({ kind: 'text', text: 'lab-password-not-real\n' }) }
const addArgs = (handle, ...flags) => [
  'persona',
  'add',
  '--handle',
  handle,
  '--kind',
  'login',
  '--email',
  `${handle}@app-a.test`,
  '--secret-stdin',
  ...flags,
]

test('the role label is --role, else the privilege, else empty and said so; never the handle', async t => {
  const where = sandbox(t)
  const { registered, conn } = await fakeKovo(t)
  const messages = []
  for (const [handle, ...flags] of [
    ['ada', '--privilege', 'admin'],
    ['bob', '--privilege', 'member', '--role', 'Billing agent'],
    ['cleo'],
  ]) {
    const out = await cli(where, [...addArgs(handle, ...flags), ...conn], { personaIo })
    assert.equal(out.code, 0, out.stdout + out.stderr)
    messages.push(JSON.parse(out.stdout).data.message)
  }
  assert.deepEqual(
    registered.map(r => r.roleLabel),
    ['admin', 'Billing agent', ''],
  )
  assert.deepEqual(
    messages.map(m => m.includes('It has no role label')),
    [false, false, true],
  )
})

test('persona add takes --sign-in-via on the command line, as its help says', async t => {
  const where = sandbox(t)
  const { registered, conn } = await fakeKovo(t)
  assert.match((await cli(where, ['persona', '--help'])).stdout, /--sign-in-via <v> +sso /)
  for (const [handle, via] of [
    ['ada', 'sso'],
    ['bob', 'form'],
  ]) {
    const argv = [...addArgs(handle, '--sign-in-via', via), ...conn]
    const out = await cli(where, argv, { personaIo })
    assert.equal(out.code, 0, out.stdout + out.stderr)
  }
  assert.deepEqual(
    registered.map(r => r.loginConfig.signInVia),
    ['sso', undefined],
  )
  const wrong = await cli(where, [...addArgs('cleo', '--sign-in-via', 'saml'), ...conn], {
    personaIo,
  })
  assert.equal(wrong.code, 8)
})

test('the server accepts an account without a role label', () => {
  const base = {
    requestId: '22222222-2222-4222-8222-222222222222',
    projectId: PROJECT,
    handle: 'cleo',
    roleLabel: '',
    tenantRef: null,
    privilege: null,
    originAllowlist: ['https://app-a.example.com'],
    canaryMarkers: [],
  }
  const login = { ...base, authKind: 'cookie', secret: 'sid=not-real' }
  assert.equal(createPersona.parse(login).roleLabel, '')
  const storageState = { cookies: [], origins: [] }
  assert.equal(createBrowserSessionPersonaSchema.parse({ ...base, storageState }).roleLabel, '')
})

test('persona test takes several accounts through the command line, as its help says', async t => {
  const where = sandbox(t)
  const { conn } = await fakeKovo(t)
  const help = await cli(where, ['persona', '--help'])
  assert.match(help.stdout, /kovo persona test <handle\|id>\.\.\. /)
  for (const handle of ['ada', 'bob', 'cleo'])
    await cli(where, [...addArgs(handle), ...conn], { personaIo })
  const out = await cli(where, ['persona', 'test', 'ada', 'bob', 'cleo', ...conn])
  assert.equal(out.code, 0, out.stdout + out.stderr)
  assert.deepEqual(
    JSON.parse(out.stdout).data.checks.map(c => c.persona.handle),
    ['ada', 'bob', 'cleo'],
  )
  const removed = await cli(where, ['persona', 'remove', 'ada', 'bob', ...conn])
  assert.equal(removed.code, 8, 'only `test` takes several')
})

/** Really boot `repo`'s lab on a fake engine whose compose model declares `service` on `port`. */
function bootOnFakeEngine({ home, repo }, service, port) {
  const project = labProjectName(repo)
  const model = {
    name: project,
    services: {
      [service]: { image: 'app:1', expose: [String(port)], networks: { default: null } },
    },
    networks: { default: { name: `${project}_default` } },
  }
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const engine = {
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      return ok(
        args.includes('ps')
          ? JSON.stringify({ Service: service, State: 'running', Health: '' })
          : '',
      )
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{"kovo_default":{}}')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  }
  const answers = {
    workspaceData: { projects: [] },
    projectData: { assets: [] },
    createProject: { id: 'project-new' },
    addProjectAsset: { ok: true },
    registerLabVendorRoutes: { hosts: [] },
  }
  let clock = 0
  const ctx = {
    cwd: repo,
    now: () => clock,
    sleep: async ms => {
      clock += ms
    },
    runner: async () => assert.fail('a plain folder never runs git'),
  }
  return labBoot(ctx, {
    repo,
    labSource: async () => ({ kind: 'host', path: repo }),
    composeFile: LAB_COMPOSE_FILE,
    service: null,
    port: null,
    engine: withEgressFakes(engine),
    rpc: async name => answers[name] ?? assert.fail(name),
    home,
    enableLocalLab: async () => assert.fail('consent given'),
    onProgress: () => {},
    knownProjectId: null,
    fetch: async () => assert.fail('no network'),
  })
}

test('--plan names the origin before a lab file exists, and the first boot reports the same one', async t => {
  const long = 'a-service-name-long-enough-that-the-lab-name-has-to-be-shortened'
  for (const [service, port] of [
    ['web', 3000],
    ['Rails_App', 8080],
    [long, 80],
  ]) {
    const where = sandbox(t)
    const setup = { labBoot: async () => assert.fail('--plan starts nothing') }
    const flags = ['--service', service, '--port', String(port), '--repo', where.repo]
    const out = await cli(where, ['lab', 'boot', '--plan', '--json', ...flags], { setup })
    assert.equal(out.code, 0, out.stdout)
    const { data, remediation } = JSON.parse(out.stdout)
    assert.deepEqual([data.kind, data.service, data.port], ['plan', service, port])
    assert.ok(data.message.includes(data.origin))
    assert.match(
      remediation[0].command,
      new RegExp(`^kovo lab boot --repo .* --service ${service} --port ${port}$`),
    )
    assert.equal(existsSync(join(where.repo, '.kovo')), false, 'nothing is written')

    mkdirSync(join(where.repo, '.kovo'))
    writeFileSync(
      join(where.repo, LAB_COMPOSE_FILE),
      `services:\n  ${service}:\n    image: app:1\n`,
    )
    const booted = await bootOnFakeEngine(where, service, port)
    assert.equal(booted.kind, 'ready', JSON.stringify(booted))
    assert.equal(data.origin, booted.origin)
  }
})

test('--plan without a service and port, or with a name Compose refuses, is a usage error', async t => {
  const where = sandbox(t)
  for (const flags of [
    [],
    ['--service', 'web'],
    ['--port', '3000'],
    ['--service', 'web; id', '--port', '3000'],
  ]) {
    const out = await cli(where, [
      'lab',
      'boot',
      '--plan',
      '--json',
      '--repo',
      where.repo,
      ...flags,
    ])
    assert.equal(out.code, 8, out.stdout)
    assert.equal(JSON.parse(out.stdout).status, 'usage')
  }
})
