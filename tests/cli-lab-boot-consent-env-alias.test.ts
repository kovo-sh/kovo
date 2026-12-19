/**
 * `@kovo-sh/cli` lab boot follow-ups (hermetic): local-lab consent is enabled once through the CLI-managed compose
 * overlay, lab compose never sees the host environment, and two labs with the same service name get distinct
 * hostnames on the Kovo container. No Docker, WSL, server or network is touched.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_SRC, rel)).href)
const lab = await load('lab-boot.mjs')
const stack = await load('stack.mjs')
const doctor = await load('doctor.mjs')

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
const PROJECT_ID = '00000000-0000-4000-8000-000000000002'
const CONSENT = 'KOVO_ALLOW_LOCAL_LAB=1'

function tempDir(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-followup-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function repoAt(user: string, name: string) {
  const repo = join(user, name)
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    image: nginx:1\n')
  return repo
}

const model = (project: string) => ({
  name: project,
  services: { web: { image: 'nginx:1', expose: ['3000'], networks: { default: null } } },
  networks: { default: { name: `${project}_default` } },
})

/**
 * Fake engine with a mutable Kovo server: `containers` lists the server ids in order (a recreate moves to the next),
 * `envs` their env, and `networks` the Kovo container's endpoints.
 */
function fakeEngine(
  project: string,
  opts: { envs: string[][]; networks?: Record<string, unknown> },
) {
  const log: string[] = []
  const composeArgs: string[][] = []
  const composeInputs: string[] = []
  let current = 0
  const engine = {
    kovoProject: 'kovo',
    recreate: () => {
      current += 1
    },
    compose: async (args: string[], options?: { input?: Buffer }) => {
      composeArgs.push(args)
      if (options?.input) composeInputs.push(String(options.input))
      const rest: string[] = []
      for (let i = 4; i < args.length; i++) {
        if (args[i] === '--env-file') i++
        else rest.push(args[i])
      }
      log.push(`compose ${rest.join(' ')}`)
      if (rest[0] === 'config') return ok(JSON.stringify(model(project)))
      if (rest[0] === 'ps')
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async (args: string[]) => {
      const cmd = args.join(' ')
      log.push(
        `docker ${args[0] === 'exec' && args[2] === 'node' ? `exec ${args[1]} probe ${args[5]}` : cmd}`,
      )
      const id = `kovo${current}`
      if (args[0] === 'ps') return ok(`${id}\n`)
      if (cmd === `inspect --format {{json .Config.Env}} ${id}`)
        return ok(JSON.stringify(opts.envs[current]))
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${id}`)
        return ok(JSON.stringify(opts.networks ?? { kovo_default: {} }))
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      if (['network', 'exec', 'cp'].includes(args[0])) return ok()
      assert.fail(`unexpected docker ${cmd}`)
    },
  }
  return { engine, log, composeArgs, composeInputs }
}

function labCtx(cwd: string) {
  let clock = 0
  return {
    cwd,
    now: () => clock,
    sleep: async (ms: number) => {
      clock += ms
    },
    runner: async (command: string, args: string[]) => {
      assert.equal(command, 'git')
      return args.includes('ls-files') ? ok('.kovo/lab.compose.yml\0') : ok()
    },
  }
}

function boot(repo: string, home: string, engine: unknown, enableLocalLab: () => Promise<unknown>) {
  const calls: Array<{ name: string; data: any }> = []
  const rpc = async (name: string, data: any) => {
    calls.push({ name, data })
    if (name === 'createProject') return { id: PROJECT_ID }
    if (name === 'workspaceData') return { projects: [{ id: PROJECT_ID }] }
    if (name === 'projectData') return { assets: [] }
    if (name === 'addProjectAsset') return {}
    throw new Error(`unexpected rpc ${name}`)
  }
  const run = lab.labBoot(labCtx(repo), {
    repo,
    labRoot: repo,
    composeFile: lab.LAB_COMPOSE_FILE,
    service: null,
    port: null,
    engine,
    rpc,
    home,
    enableLocalLab,
    onProgress: () => {},
    knownProjectId: null,
  })
  return { run, calls }
}

test('labBoot enables local-lab consent once when the running server lacks it, then registers on the new server', async t => {
  const user = tempDir(t)
  const repo = repoAt(user, 'shop')
  const project = lab.labProjectName(repo)
  const { engine, log } = fakeEngine(project, { envs: [['PATH=/bin'], ['PATH=/bin', CONSENT]] })
  let enabled = 0
  const { run, calls } = boot(repo, join(user, '.kovo'), engine, async () => {
    enabled += 1
    engine.recreate()
    return { kind: 'enabled' }
  })
  const result = await run
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.equal(enabled, 1)
  assert.deepEqual(
    calls.map(c => c.name),
    ['createProject'],
  )
  // Everything after the consent check targets the recreated server container.
  const recreatedAt = log.indexOf('docker inspect --format {{json .Config.Env}} kovo1')
  assert.ok(recreatedAt > log.indexOf('docker inspect --format {{json .Config.Env}} kovo0'))
  assert.ok(log.slice(recreatedAt + 1).every(line => !line.includes('kovo0')))

  // A second boot finds the consent already on the server and never recreates it.
  const again = fakeEngine(project, { envs: [['PATH=/bin', CONSENT]] })
  const second = boot(repo, join(user, '.kovo'), again.engine, async () =>
    assert.fail('consent already granted'),
  )
  assert.equal((await second.run).kind, 'ready')
})

test('labBoot fails closed when enabling consent fails or the recreated server still lacks it', async t => {
  const user = tempDir(t)
  const repo = repoAt(user, 'shop')
  const project = lab.labProjectName(repo)
  const refused = boot(
    repo,
    join(user, '.kovo'),
    fakeEngine(project, { envs: [[]] }).engine,
    async () => ({
      kind: 'failed',
      reason: 'Kovo could not restart with local labs enabled: boom.',
    }),
  )
  const r1 = await refused.run
  assert.deepEqual(
    [r1.kind, r1.stage, r1.fixBy, r1.hint],
    ['failed', 'register', 'kovo', 'Kovo could not restart with local labs enabled: boom.'],
  )
  assert.equal(refused.calls.length, 0, 'nothing is registered without consent')

  const fake = fakeEngine(project, { envs: [[], ['KOVO_ALLOW_LOCAL_LAB=0']] })
  const overridden = boot(repo, join(user, '.kovo'), fake.engine, async () => {
    fake.engine.recreate()
    return { kind: 'enabled' }
  })
  const r2 = await overridden.run
  assert.equal(r2.stage, 'register')
  assert.match(r2.hint, /still runs without KOVO_ALLOW_LOCAL_LAB=1/)
  assert.equal(overridden.calls.length, 0)
})

test('enableLocalLab writes the CLI consent overlay (never compose.override.yml), recreates via up and waits for /health', async t => {
  const home = join(tempDir(t), 'stack')
  mkdirSync(home, { recursive: true })
  const userOverride = join(home, 'compose.override.yml')
  writeFileSync(userOverride, '# mine\n')
  assert.equal(stack.localLabConsent(home).kind, 'not_enabled')
  assert.match(doctor.localLabCheck(home).detail, /^not enabled/)
  assert.equal(doctor.localLabCheck(home).status, 'PASS')

  const calls: Array<{ args: string[]; env: Record<string, string> }> = []
  let healthChecks = 0
  const ctx = {
    env: {},
    platform: 'linux',
    homedir: join(home, 'nonexistent-home'),
    cwd: home,
    now: () => 0,
    sleep: async () => {},
    pollMs: 1,
    readTextFile: (path: string) => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
    request: async () => {
      healthChecks += 1
      return { status: 200, text: '{"status":"ok"}' }
    },
    runner: async (_command: string, args: string[], options: any = {}) => {
      calls.push({ args, env: options.env })
      if (args[0] === 'version')
        return ok(JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }))
      if (args[0] === 'compose' && args[1] === 'version') return ok('2.30.0')
      return ok()
    },
    out: () => {},
    err: () => {},
  }
  const result = await stack.enableLocalLab(ctx, home)
  assert.deepEqual(result, { kind: 'enabled' })
  assert.equal(readFileSync(userOverride, 'utf8'), '# mine\n', 'the user override is never edited')
  const overlay = readFileSync(join(home, stack.LOCAL_LAB_FILE), 'utf8')
  assert.match(overlay, /services:\n {2}kovo:\n {4}environment:\n {6}KOVO_ALLOW_LOCAL_LAB: "1"\n/)
  assert.ok(!overlay.includes('docker-proxy'), 'only the kovo service is touched')
  const up = calls.find(c => c.args[0] === 'compose' && c.args.includes('up'))
  assert.ok(up, 'the kovo service is recreated through compose up')
  const files = up.args.filter((_a, i) => up.args[i - 1] === '-f')
  assert.deepEqual(
    files.map(f => f.slice(home.length + 1)),
    ['docker-compose.yml', 'compose.kovo-cli.yml', stack.LOCAL_LAB_FILE, 'compose.override.yml'],
  )
  assert.ok(healthChecks >= 1, 'waits for /health before returning')
  assert.equal(stack.localLabConsent(home).kind, 'enabled')
  assert.match(doctor.localLabCheck(home).detail, /^enabled by consent/)
  assert.equal(doctor.localLabCheck(home).status, 'PASS')

  // A failed restart is a typed failure, not a throw.
  const broken = await stack.enableLocalLab(
    { ...ctx, runner: async () => ({ code: 1, stdout: '', stderr: 'no compose' }) },
    home,
  )
  assert.equal(broken.kind, 'failed')
  assert.match(broken.reason, /could not restart with local labs enabled/)
})

test('lab compose runs with a minimal env: host variables never reach the lab, repo env files do', async t => {
  const user = tempDir(t)
  const home = join(user, '.kovo')
  const runs: Array<{ command: string; args: string[]; env: Record<string, string> }> = []
  const ctx = {
    env: {
      PATH: '/usr/bin',
      HOME: '/home/dev',
      DOCKER_CONFIG: '/home/dev/.docker',
      HOST_SECRET: 'sk-host-only-value',
      OPENROUTER_API_KEY: 'sk-or-host',
      WSLENV: 'HOST_SECRET/u',
    },
    platform: 'linux',
    stackRuntime: {
      kind: 'ready',
      engine: 'rootless-docker',
      dockerHost: 'unix:///run/user/1000/docker.sock',
      composeArgv: (a: string[]) => ['docker', 'compose', ...a],
      dockerArgv: (a: string[]) => ['docker', ...a],
    },
    runner: async (command: string, args: string[], options: any = {}) => {
      runs.push({ command, args, env: options.env })
      return ok('[]')
    },
  }
  const bound = lab.labEngine(ctx, home)
  await bound.compose(['-p', 'kovo-lab-x', '-f', '/repo/.kovo/lab.compose.yml', 'up', '-d'])
  const env = runs[0].env
  assert.equal(env.HOST_SECRET, undefined, 'a host variable is not visible to lab compose')
  assert.equal(env.OPENROUTER_API_KEY, undefined)
  assert.equal(env.WSLENV ?? '', '', 'nothing is forwarded into a WSL distro either')
  assert.deepEqual(
    {
      PATH: env.PATH,
      HOME: env.HOME,
      DOCKER_CONFIG: env.DOCKER_CONFIG,
      DOCKER_HOST: env.DOCKER_HOST,
    },
    {
      PATH: '/usr/bin',
      HOME: '/home/dev',
      DOCKER_CONFIG: '/home/dev/.docker',
      DOCKER_HOST: 'unix:///run/user/1000/docker.sock',
    },
  )
  // Engine commands that do not interpolate keep the stack's normal env.
  await bound.docker(['ps'])
  assert.equal(runs[1].env.HOST_SECRET, 'sk-host-only-value')

  // labBoot passes the repo's own env files (.env wins over .env.example) and nothing else.
  const repo = repoAt(user, 'shop')
  writeFileSync(join(repo, '.env.example'), 'DATABASE_URL=postgres://example\n')
  writeFileSync(join(repo, '.env'), 'DATABASE_URL=postgres://local\n')
  const project = lab.labProjectName(repo)
  const fake = fakeEngine(project, { envs: [[CONSENT]] })
  assert.equal(
    (await boot(repo, home, fake.engine, async () => assert.fail('no consent change')).run).kind,
    'ready',
  )
  for (const args of fake.composeArgs) {
    assert.deepEqual(args.slice(4, 8), [
      '--env-file',
      join(repo, '.env.example'),
      '--env-file',
      join(repo, '.env'),
    ])
  }
})

test('two labs with a service named web get distinct hostnames, each aliased on its own app service', async t => {
  const user = tempDir(t)
  const home = join(user, '.kovo')
  const origins: string[] = []
  const aliases: string[] = []
  for (const parent of ['a', 'b']) {
    const repo = repoAt(join(user, parent), 'shop')
    const project = lab.labProjectName(repo)
    const fake = fakeEngine(project, { envs: [[CONSENT]] })
    const { run, calls } = boot(repo, home, fake.engine, async () =>
      assert.fail('no consent change'),
    )
    const result = await run
    assert.equal(result.kind, 'ready')
    origins.push(result.origin)
    assert.deepEqual(calls[0].data.seeds, [result.origin])
    assert.ok(
      !fake.log.some(line => line.includes('--alias')),
      'the Kovo container never takes a lab alias',
    )
    aliases.push(...JSON.parse(fake.composeInputs[0]).services.web.networks.default.aliases)
  }
  assert.notEqual(origins[0], origins[1])
  for (const origin of origins) assert.match(origin, /^http:\/\/shop-[0-9a-f]{8}-web:3000$/)
  assert.deepEqual(
    aliases,
    origins.map(o => new URL(o).hostname),
  )
})

test('labBoot drops a stale lab alias an older Kovo put on its own container; a plain attachment is kept', async t => {
  const user = tempDir(t)
  const repo = repoAt(user, 'shop')
  const project = lab.labProjectName(repo)
  const alias = lab.labAlias(project, 'web')
  const stale = fakeEngine(project, {
    envs: [[CONSENT]],
    networks: {
      kovo_default: {},
      [`${project}_default`]: { Aliases: [alias], DNSNames: [alias, 'kovo0'] },
    },
  })
  assert.equal(
    (await boot(repo, join(user, '.kovo'), stale.engine, async () => ({})).run).kind,
    'ready',
  )
  assert.deepEqual(
    stale.log.filter(line => line.startsWith('docker network')),
    [
      `docker network disconnect ${project}_default kovo0`,
      `docker network connect ${project}_default kovo0`,
    ],
  )
  const kept = fakeEngine(project, {
    envs: [[CONSENT]],
    networks: { [`${project}_default`]: { Aliases: null, DNSNames: ['kovo0'] } },
  })
  assert.equal(
    (await boot(repo, join(user, '.kovo'), kept.engine, async () => ({})).run).kind,
    'ready',
  )
  assert.deepEqual(
    kept.log.filter(line => line.startsWith('docker network')),
    [],
  )
})

test('labAlias stays a valid, unique DNS label for long repo and service names', () => {
  const project = lab.labProjectName(`/tmp/${'x'.repeat(80)}`)
  const a = lab.labAlias(project, `Service_${'y'.repeat(70)}`)
  const b = lab.labAlias(project, `Service_${'y'.repeat(71)}`)
  for (const alias of [a, b]) {
    assert.ok(alias.length <= 63, alias)
    assert.match(alias, /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/)
  }
  assert.notEqual(a, b)
  assert.ok(!existsSync(join(tmpdir(), 'x'.repeat(80))))
})
