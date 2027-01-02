/**
 * `@kovo-sh/cli` lab setup that lives in the user's repo (hermetic): `.kovo/.gitignore` upkeep, `.kovo/.env` passed
 * to compose but never copied, the leaked-value refusal, secret scrubbing, the Emulate `strict_scopes` gate and the
 * `.kovo/lab.json` external services. Fake engine, fake git, fake RPC, temp dirs only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { givenInput } from './helpers/given-input.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ROOT = resolve(import.meta.dirname, '..')
const PKG_SRC = join(ROOT, 'packages', 'cli', 'src')
const lab: any = await import(pathToFileURL(join(PKG_SRC, 'lab-boot.mjs')).href)
const copy: any = await import(pathToFileURL(join(PKG_SRC, 'lab-repo-copy.mjs')).href)
const config: any = await import(pathToFileURL(join(PKG_SRC, 'lab-repo-config.mjs')).href)
const emulate: any = await import(pathToFileURL(join(PKG_SRC, 'lab-emulate.mjs')).href)

const PROJECT_ID = '00000000-0000-4000-8000-000000000002'
const KOVO_ID = 'kovo0000c0ffee'
const SECRET = 'sk_test_51LabOnlyValue'

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
const noGit = async () => assert.fail('a plain folder never runs git')

function fixture(t: test.TestContext, files: Record<string, string> = {}) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-repo-config-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'shop')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  const all = {
    '.kovo/lab.compose.yml': 'services:\n  web:\n    build: ..\n    env_file: .env\n',
    ...files,
  }
  for (const [rel, body] of Object.entries(all)) {
    mkdirSync(join(repo, ...rel.split('/').slice(0, -1)), { recursive: true })
    writeFileSync(join(repo, ...rel.split('/')), body)
  }
  return { repo, home: join(user, '.kovo-home'), project: lab.labProjectName(repo) }
}

function model(repo: string, project: string, extra: Record<string, unknown> = {}) {
  return {
    name: project,
    services: {
      web: { build: { context: repo }, expose: ['3000'], networks: { default: null } },
      ...extra,
    },
    networks: { default: { name: `${project}_default` } },
  }
}

/** Fake engine recording every compose / docker call; `compose` handlers see args after `-p`, `-f` and env files. */
function fakeEngine(
  m: unknown,
  compose: (rest: string[]) => Res | undefined = () => undefined,
  egress: Parameters<typeof withEgressFakes>[1] = {},
) {
  const calls: string[][] = []
  const tars: Buffer[] = []
  const engine = {
    kovoProject: 'kovo',
    compose: async (args: string[]) => {
      calls.push(args)
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      const custom = compose(rest)
      if (custom) return custom
      if (rest[0] === 'config') return ok(JSON.stringify(m))
      if (rest[0] === 'build' || rest[0] === 'up') return ok()
      if (rest[0] === 'ps')
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async (args: string[], options?: Parameters<typeof givenInput>[0]) => {
      const input = givenInput(options)
      if (input) tars.push(input)
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`)
        return ok('{"kovo_default":{}}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      if (args[0] === 'network' || args[0] === 'cp' || args[0] === 'exec' || args[0] === 'volume')
        return ok()
      if (cmd.startsWith('ps -aq --filter label=com.docker.compose.project=')) return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
  return { engine: withEgressFakes(engine, egress), calls, tars }
}

function boot(
  f: ReturnType<typeof fixture>,
  engine: unknown,
  git: (args: string[]) => Promise<Res> = noGit,
  onRpc: (name: string, data: any) => void = () => undefined,
) {
  return lab.labBoot(
    {
      cwd: f.repo,
      now: () => 0,
      sleep: async () => {},
      runner: async (_cmd: string, args: string[]) => git(args),
    },
    {
      repo: f.repo,
      labSource: async () => ({ kind: 'host', path: f.repo }),
      composeFile: lab.LAB_COMPOSE_FILE,
      service: null,
      port: null,
      engine,
      rpc: async (name: string, data: unknown) => {
        onRpc(name, data)
        return name === 'createProject'
          ? { id: PROJECT_ID }
          : name === 'registerLabVendorRoutes'
            ? { hosts: [] }
            : name === 'workspaceData'
              ? { projects: [] }
              : assert.fail(name)
      },
      home: f.home,
      enableLocalLab: async () => assert.fail('consent already given'),
      onProgress: () => {},
      knownProjectId: null,
    },
  )
}

/** Entry names of a ustar stream (short names only, enough for these fixtures). */
const tarNames = (buf: Buffer) => {
  const names: string[] = []
  for (let at = 0; at + 512 <= buf.length;) {
    const header = buf.subarray(at, at + 512)
    if (header.every(b => b === 0)) break
    names.push(header.subarray(0, 100).toString('latin1').replace(/\0.*$/s, ''))
    at += 512 + Math.ceil(parseInt(header.subarray(124, 136).toString('latin1'), 8) / 512) * 512
  }
  return names
}

test('lab boot writes .kovo/.gitignore with .env, appends to one without it, and never touches the root .gitignore', async t => {
  const fresh = fixture(t, { '.gitignore': 'node_modules\n' })
  await boot(fresh, fakeEngine(model(fresh.repo, fresh.project)).engine)
  assert.equal(readFileSync(join(fresh.repo, '.kovo', '.gitignore'), 'utf8'), '.env\nruns/\n')
  assert.equal(readFileSync(join(fresh.repo, '.gitignore'), 'utf8'), 'node_modules\n')

  const custom = fixture(t, { '.kovo/.gitignore': 'tmp/' })
  await boot(custom, fakeEngine(model(custom.repo, custom.project)).engine)
  assert.equal(
    readFileSync(join(custom.repo, '.kovo', '.gitignore'), 'utf8'),
    'tmp/\n.env\nruns/\n',
  )

  const done = fixture(t, { '.kovo/.gitignore': 'tmp/\n.env\nruns/\n' })
  await boot(done, fakeEngine(model(done.repo, done.project)).engine)
  assert.equal(readFileSync(join(done.repo, '.kovo', '.gitignore'), 'utf8'), 'tmp/\n.env\nruns/\n')
})

test('.kovo/.env reaches compose as the last --env-file but never the code snapshot', async t => {
  const f = fixture(t, {
    '.env': 'PORT=3000\n',
    '.kovo/.env': `STRIPE_SECRET_KEY=${SECRET}\n`,
    'src/app.js': '1\n',
  })
  const { engine, calls, tars } = fakeEngine(model(f.repo, f.project))
  const result = await boot(f, engine)
  assert.equal(result.kind, 'ready')
  const head = calls[0].slice(0, calls[0].indexOf('config'))
  assert.deepEqual(head.slice(4), [
    '--env-file',
    join(f.repo, '.env'),
    '--env-file',
    join(f.repo, '.kovo', '.env'),
  ])
  const names = tarNames(tars[0])
  assert.ok(names.includes('shop/.kovo/lab.compose.yml') && names.includes('shop/.kovo/.gitignore'))
  assert.ok(!names.some(n => n.endsWith('.kovo/.env')), 'the snapshot drops .kovo/.env')
  assert.ok(!tars[0].includes(SECRET), 'no secret byte in the tar')

  mkdirSync(join(f.repo, '.git'))
  const listed = await copy.listRepoFiles(f.repo, async () =>
    ok('.kovo/.env\0.kovo/lab.compose.yml\0src/app.js\0'),
  )
  assert.deepEqual(listed, { kind: 'files', files: ['.kovo/lab.compose.yml', 'src/app.js'] })
})

test('lab boot refuses a committable .kovo file holding a .kovo/.env value, naming the variable but never the value', async t => {
  const f = fixture(t, {
    '.kovo/.env': `# test keys\nexport STRIPE_SECRET_KEY="${SECRET}" \nEMPTY=\n`,
    '.kovo/seed.sql': `insert into keys values ('${SECRET}');\n`,
  })
  const { engine, calls } = fakeEngine(model(f.repo, f.project))
  const result = await boot(f, engine)
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'validate')
  assert.equal(result.fixBy, 'compose_file')
  assert.match(
    result.hint,
    /\.kovo\/seed\.sql contains the value of STRIPE_SECRET_KEY from \.kovo\/\.env/,
  )
  // A fake key in a JSON seed cannot reference a variable: the hint must offer keeping the value and dropping it
  // from .kovo/.env instead of only `${NAME}`.
  assert.match(
    result.hint,
    /If it is not a secret .*delete STRIPE_SECRET_KEY from \.kovo\/\.env and keep the value/,
  )
  assert.ok(!JSON.stringify(result).includes(SECRET))
  assert.equal(calls.length, 0, 'nothing reaches the engine')
})

test('lab boot only checks what git would commit, and refuses a tracked .kovo/.env', async t => {
  const f = fixture(t, { '.kovo/.env': `KEY=${SECRET}\n`, '.kovo/scratch.txt': SECRET })
  mkdirSync(join(f.repo, '.git'))
  const gitArgs: string[][] = []
  const listing = (stdout: string) => async (args: string[]) => {
    gitArgs.push(args)
    return ok(stdout)
  }
  // scratch.txt is gitignored: not committable, so not a leak.
  const clean = await boot(
    f,
    fakeEngine(model(f.repo, f.project)).engine,
    listing('.kovo/lab.compose.yml\0.kovo/.gitignore\0'),
  )
  assert.equal(clean.kind, 'ready')
  assert.deepEqual(gitArgs[0], [
    '-C',
    f.repo,
    'ls-files',
    '-z',
    '--cached',
    '--others',
    '--exclude-standard',
    '--',
    '.kovo',
  ])

  const tracked = await boot(
    f,
    fakeEngine(model(f.repo, f.project)).engine,
    listing('.kovo/.env\0.kovo/lab.compose.yml\0'),
  )
  assert.equal(tracked.kind, 'failed')
  assert.match(tracked.hint, /git tracks \.kovo\/\.env.*git rm --cached \.kovo\/\.env/)
})

test('failure log tails and hints carry no .kovo/.env value', async t => {
  const f = fixture(t, { '.kovo/.env': `STRIPE_SECRET_KEY=${SECRET}\n` })
  const m = model(f.repo, f.project)
  const { engine } = fakeEngine(m, rest =>
    rest[0] === 'build'
      ? { code: 1, stdout: '', stderr: `step 3: curl -u ${SECRET}: failed\n` }
      : undefined,
  )
  const result = await boot(f, engine)
  assert.equal(result.stage, 'build')
  assert.ok(!JSON.stringify(result).includes(SECRET))
  assert.ok(
    result.services[0].logTail.some((l: string) =>
      l.includes('[STRIPE_SECRET_KEY from .kovo/.env]'),
    ),
  )
})

test("a lab builder failure is Kovo's build environment (fixBy kovo) with Docker's lines; a Dockerfile error stays the lab file's", async t => {
  const f = fixture(t)
  const m = model(f.repo, f.project)
  const failingBuild = (stderr: string) => (rest: string[]) =>
    rest[0] === 'build' ? { code: 1, stdout: '', stderr: `${stderr}\n` } : undefined

  // compose could not see the builder `docker buildx create` made (a DOCKER_CONFIG split between the two clients).
  const notFound = `ERROR: no builder "${f.project}-build" found`
  const missing = await boot(f, fakeEngine(m, failingBuild(notFound)).engine)
  assert.equal(missing.stage, 'build')
  assert.equal(missing.fixBy, 'kovo')
  assert.match(missing.hint, /failed in Kovo's build environment, not in the lab file/)
  assert.ok(
    missing.services.some((s: any) => s.name === 'kovo-builder' && s.logTail.includes(notFound)),
  )

  // The builder itself is broken: the engine says so through `docker buildx inspect --bootstrap`.
  const bootstrap = 'ERROR: failed to bootstrap builder: container exited with code 1'
  const broken = await boot(
    f,
    fakeEngine(m, failingBuild('#5 ERROR: rpc error: code = Unavailable'), {
      builderInspect: { code: 1, stdout: '', stderr: `${bootstrap}\n` },
    }).engine,
  )
  assert.equal(broken.fixBy, 'kovo')
  assert.ok(
    broken.services.some((s: any) => s.name === 'kovo-builder' && s.logTail.includes(bootstrap)),
  )

  // A failing Dockerfile step with a usable builder is the lab file's to fix.
  const step = await boot(
    f,
    fakeEngine(m, failingBuild('#7 ERROR: process "/bin/sh -c npm ci" did not complete')).engine,
  )
  assert.equal(step.fixBy, 'compose_file')
  assert.ok(!step.services.some((s: any) => s.name === 'kovo-builder'))
})

const SEED_OK = {
  tokens: { lab_token: { login: 'alice', scopes: ['repo'] } },
  github: { port: 4001, baseUrl: 'http://emulate:4001', strict_scopes: true },
  stripe: {
    port: 4009,
    baseUrl: 'http://emulate:4009',
    strict_scopes: true,
    api_keys: ['sk_test_emulated'],
  },
}

function emulateService(repo: string, command: string[], mount = true) {
  return {
    build: { context: join(repo, '.kovo', 'emulate') },
    command,
    networks: { default: null },
    volumes: mount
      ? [
          {
            type: 'bind',
            source: join(repo, '.kovo', 'emulate.config.json'),
            target: '/cfg/seed.json',
            read_only: true,
          },
        ]
      : [],
  }
}
const GOOD_COMMAND = [
  'start',
  '--host',
  '0.0.0.0',
  '--seed',
  '/cfg/seed.json',
  '--service',
  'github,stripe',
]

test('Emulate: a strict seed passes; a service without strict_scopes, stripe without api_keys, or a missing one is refused', t => {
  const f = fixture(t, { '.kovo/emulate.config.json': JSON.stringify(SEED_OK) })
  const check = (svc: unknown) =>
    emulate.checkEmulateLab(
      { services: { mock: svc }, networks: { default: { name: 'lab_default' } } },
      { root: f.repo, hostRoot: f.repo, text: '' },
    ).violations
  assert.deepEqual(check(emulateService(f.repo, GOOD_COMMAND)), [])

  const loose = {
    ...SEED_OK,
    github: { ...SEED_OK.github, strict_scopes: false },
    stripe: { ...SEED_OK.stripe, api_keys: [] },
  }
  writeFileSync(join(f.repo, '.kovo', 'emulate.config.json'), JSON.stringify(loose))
  assert.deepEqual(
    check(emulateService(f.repo, [...GOOD_COMMAND.slice(0, -1), 'github,stripe,slack'])).map(
      (v: any) => v.path,
    ),
    [
      '.kovo/emulate.config.json github.strict_scopes',
      '.kovo/emulate.config.json slack',
      '.kovo/emulate.config.json stripe.api_keys',
    ],
  )
})

test('Emulate: the command must listen on 0.0.0.0, name its services and read the read-only JSON seed', t => {
  const f = fixture(t, { '.kovo/emulate.config.json': JSON.stringify(SEED_OK) })
  const check = (svc: unknown) =>
    emulate.checkEmulateLab(
      { services: { emulate: svc }, networks: { default: { name: 'lab_default' } } },
      { root: f.repo, hostRoot: f.repo, text: '' },
    ).violations
  const problems = check({
    ...emulateService(f.repo, ['start', '--seed', '/cfg/seed.json']),
    build: undefined,
  })
  assert.deepEqual(
    problems.map((v: any) => v.problem),
    [
      'runs Emulate listening on 127.0.0.1 (the default)',
      'runs Emulate without `--service`, which starts every service unseeded',
    ],
  )
  const yamlSeed = check(emulateService(f.repo, GOOD_COMMAND, false))
  assert.equal(
    yamlSeed[0].problem,
    'does not seed Emulate from .kovo/emulate.config.json mounted read-only',
  )
  rmSync(join(f.repo, '.kovo', 'emulate.config.json'))
  assert.equal(
    check(emulateService(f.repo, GOOD_COMMAND))[0].problem,
    '.kovo/emulate.config.json does not exist',
  )
})

test('lab boot refuses a permissive Emulate seed before building anything', async t => {
  const loose = { github: { ...SEED_OK.github, strict_scopes: false } }
  const f = fixture(t, { '.kovo/emulate.config.json': JSON.stringify(loose) })
  const m = model(f.repo, f.project, {
    emulate: emulateService(f.repo, [...GOOD_COMMAND.slice(0, -1), 'github']),
  })
  const { engine, calls } = fakeEngine(m)
  const result = await boot(f, engine)
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'validate')
  assert.equal(result.fixBy, 'compose_file')
  assert.match(result.hint, /github does not set `strict_scopes: true`/)
  assert.ok(calls.every(c => !c.includes('build') && !c.includes('up')))
})

test('.kovo/lab.json external services reach the ready result and the server; a non-test mode or a URL host is refused', async t => {
  const services = [{ name: 'Maps', host: 'Maps.Example.com', mode: 'test' }]
  const f = fixture(t, { '.kovo/lab.json': JSON.stringify({ externalServices: services }) })
  const listed: string[][] = []
  const { engine } = fakeEngine(model(f.repo, f.project))
  const ready = await boot(f, engine, noGit, (name, data) => {
    if (name === 'registerLabVendorRoutes') listed.push(data.listedHosts)
  })
  assert.deepEqual(ready.externalServices, [
    { name: 'Maps', host: 'maps.example.com', mode: 'test' },
  ])
  assert.deepEqual(listed, [['maps.example.com']], 'its sign-in browser loads page parts there')

  for (const bad of [
    { ...services[0], mode: 'live' },
    { ...services[0], host: 'https://maps.example.com/v1' },
  ]) {
    writeFileSync(join(f.repo, '.kovo', 'lab.json'), JSON.stringify({ externalServices: [bad] }))
    const refused = await boot(f, fakeEngine(model(f.repo, f.project)).engine)
    assert.equal(refused.kind, 'failed')
    assert.match(refused.hint, /^\.kovo\/lab\.json externalServices\[0\]/)
  }
  assert.deepEqual(config.readLabManifest(fixture(t).repo), {
    kind: 'manifest',
    externalServices: [],
    buildHosts: { kind: 'unrecorded' },
    notCovered: [],
  })
})

test('install guide: secrets only in .kovo/.env, the external-services ladder, Emulate strict scopes, ask before committing', () => {
  // The guide names reference pages beside it; each pin lives on the page that teaches it.
  const page = (name: string) =>
    readFileSync(join(ROOT, 'docs', ...name.split('/')), 'utf8').replace(/\s+/g, ' ')
  const pins: Record<string, string[]> = {
    'llms-install/guide.md': ['Secrets go only in `.kovo/.env`'],
    'llms-install/lab-file.md': [
      '## The lab lives in the repo',
      'Put secrets only in `.kovo/.env` and reference them from the lab file: `env_file: .env`',
      'Use test-mode keys only',
      'writes `.kovo/.gitignore` with `.env` and `runs/` lines if they are missing',
      'contains a value from `.kovo/.env`',
      '`git rm --cached .kovo/.env`',
    ],
    'llms-install/external-services.md': [
      "**Sign-in and email: Kovo's own fakes.**",
      'issuer `http://mock-idp:8080`',
      'SMTP `mock-smtp:2525`',
      'one fake per service',
      '**Other vendor APIs: Emulate.**',
      'emulate@0.15.0',
      '**every service sets `"strict_scopes": true`**',
      'Stripe also needs `api_keys`',
      'A fake key that only Emulate accepts is not a secret',
      'They are up before the app starts and stay up with the lab',
      'the app reaches them under these names',
      'stripe-node has no base-URL env var',
      '**Last resort: the real service in test mode.**',
      '`.kovo/lab.json`',
      '`data.externalServices`',
      "service, the only way out and the lab's name server",
      'forwards HTTPS by its TLS name and plain HTTP by its Host header',
      'instead of building with open network access',
      '`data.blockedHosts`',
      'Point the build at the fakes too',
      'never encode a real Clerk host',
    ],
    'llms-install/test-accounts.md': [
      'mark the accounts verified',
      'also pass `--repo <path>` to `kovo lab boot`',
    ],
    'llms-install/test-accounts-more.md': ['`kovo persona add --kind cookie`'],
  }
  for (const [name, list] of Object.entries(pins))
    for (const pin of list) assert.ok(page(name).includes(pin), `${name} pins: ${pin}`)
})
