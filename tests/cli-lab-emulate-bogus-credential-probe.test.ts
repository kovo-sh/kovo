/**
 * `@kovo-sh/cli` lab boot proves every Emulate service refuses a credential Kovo never seeded (a `strict_scopes` seed
 * flag is a claim, not proof), refuses Emulate services it cannot probe, and refuses public-DNS-shaped lab names.
 * Fake engine, fake RPC, temp dirs only: no Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ROOT = resolve(import.meta.dirname, '..')
const PKG_SRC = join(ROOT, 'packages', 'cli', 'src')
const lab: any = await import(pathToFileURL(join(PKG_SRC, 'lab-boot.mjs')).href)
const emulate: any = await import(pathToFileURL(join(PKG_SRC, 'lab-emulate.mjs')).href)
const policy: any = await import(pathToFileURL(join(PKG_SRC, 'lab-compose-policy.mjs')).href)

const PROJECT_ID = '00000000-0000-4000-8000-000000000003'
const KOVO_ID = 'kovo0000c0ffee'
const EMULATE_ID = 'emu00000beef'
const EMULATE_IP = '172.30.0.5'

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
type Answer = { status: number; ok?: boolean; error?: string } | 'unreachable'
type Probe = { url: string; method: string; credential: string }

const SEED = {
  github: { port: 4001, baseUrl: 'http://emulate:4001', strict_scopes: true },
  stripe: {
    port: 4009,
    baseUrl: 'http://emulate:4009',
    strict_scopes: true,
    api_keys: ['sk_test_emulated'],
  },
  slack: { port: 4003, baseUrl: 'http://emulate:4003', strict_scopes: true },
  clerk: { port: 4011, baseUrl: 'http://emulate:4011', strict_scopes: true },
}

function fixture(t: test.TestContext, services: string) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-emulate-probe-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'shop')
  mkdirSync(join(repo, '.kovo', 'emulate'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    build: ..\n')
  writeFileSync(join(repo, '.kovo', 'emulate', 'Dockerfile'), 'FROM scratch\n')
  writeFileSync(join(repo, '.kovo', 'emulate.config.json'), JSON.stringify(SEED))
  const project = lab.labProjectName(repo)
  const model = {
    name: project,
    services: {
      web: { build: { context: repo }, expose: ['3000'], networks: { default: null } },
      emulate: {
        build: { context: join(repo, '.kovo', 'emulate') },
        command: ['start', '--host', '0.0.0.0', '--seed', '/cfg/seed.json', '--service', services],
        networks: { default: null },
        volumes: [
          {
            type: 'bind',
            source: join(repo, '.kovo', 'emulate.config.json'),
            target: '/cfg/seed.json',
            read_only: true,
          },
        ],
      },
    },
    networks: { default: { name: `${project}_default` } },
  }
  return { repo, home: join(user, '.kovo-home'), project, model }
}

/** Fake engine: the app answers 200 on its origin; each Emulate port answers what `answers` says for it. */
function fakeEngine(
  f: ReturnType<typeof fixture>,
  answers: (port: number, attempt: number) => Answer,
) {
  const probes: Probe[] = []
  const attempts = new Map<number, number>()
  const engine = {
    kovoProject: 'kovo',
    compose: async (args: string[]) => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (rest[0] === 'config') return ok(JSON.stringify(f.model))
      if (rest[0] === 'build' || rest[0] === 'up') return ok()
      if (rest[0] === 'ps')
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      if (rest[0] === 'logs') return ok('emulate listening\n')
      return assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async (args: string[]) => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter') && cmd.endsWith('service=emulate'))
        return ok(`${EMULATE_ID}\n`)
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`)
        return ok('{}\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${EMULATE_ID}`)
        return ok(JSON.stringify({ [`${f.project}_default`]: { IPAddress: EMULATE_IP } }))
      if (
        args[0] === 'exec' &&
        args[2] === 'node' &&
        args[5]?.startsWith(`http://${EMULATE_IP}:`)
      ) {
        const [url, method, credential] = args.slice(5, 8)
        probes.push({ url, method, credential })
        const port = Number(new URL(url).port)
        const attempt = (attempts.get(port) ?? 0) + 1
        attempts.set(port, attempt)
        const answer = answers(port, attempt)
        if (answer === 'unreachable') return { code: 1, stdout: '', stderr: 'ECONNREFUSED\n' }
        return ok(
          `${JSON.stringify({ status: answer.status, ok: answer.ok ?? null, error: answer.error ?? null })}\n`,
        )
      }
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      if (['network', 'cp', 'exec', 'volume'].includes(args[0])) return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
  return { engine: withEgressFakes(engine), probes }
}

function boot(f: ReturnType<typeof fixture>, engine: unknown, now: () => number = () => 0) {
  return lab.labBoot(
    {
      cwd: f.repo,
      now,
      sleep: async () => {},
      runner: async () => assert.fail('a plain folder never runs git'),
    },
    {
      repo: f.repo,
      labRoot: f.repo,
      composeFile: lab.LAB_COMPOSE_FILE,
      service: 'web',
      port: 3000,
      engine,
      rpc: async (name: string) =>
        name === 'createProject'
          ? { id: PROJECT_ID }
          : name === 'registerLabVendorRoutes'
            ? { hosts: [] }
            : name === 'workspaceData'
              ? { projects: [] }
              : assert.fail(name),
      home: f.home,
      enableLocalLab: async () => assert.fail('consent already given'),
      onProgress: () => {},
      knownProjectId: null,
    },
  )
}

test('an Emulate service answering 2xx to a never-seeded credential fails the boot, naming the service', async t => {
  const f = fixture(t, 'github,clerk')
  // Emulate 0.15.0: github honours strict_scopes (401); clerk has no strict mode and answers 200 to any key.
  const { engine, probes } = fakeEngine(f, port => ({ status: port === 4011 ? 200 : 401 }))
  const result = await boot(f, engine)
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'health')
  assert.equal(result.fixBy, 'compose_file')
  assert.match(
    result.hint,
    /^Emulate's clerk \(service emulate\) answered GET \/v1\/users on port 4011 with 200/,
  )
  assert.match(result.hint, /would be fabricated/)
  assert.deepEqual(result.services, [
    { name: 'emulate', healthy: false, logTail: ['emulate listening'] },
  ])
  assert.equal(readRecord(f), null, 'a refused lab is never registered')

  const clerk = probes.find(p => p.url.endsWith(':4011/v1/users'))
  assert.ok(clerk, 'clerk probed at its seeded port and authenticated route')
  assert.match(
    clerk.credential,
    /^sk_test_kovo_bogus_[0-9a-f]{36}$/,
    'shaped like a Clerk secret key',
  )
  const seeded = readFileSync(join(f.repo, '.kovo', 'emulate.config.json'), 'utf8')
  for (const p of probes)
    assert.ok(!seeded.includes(p.credential), 'the credential is never seeded')
})

test('401 and 403 from every Emulate service pass, and each probe sends a fresh random credential', async t => {
  const f = fixture(t, 'github,stripe')
  const { engine, probes } = fakeEngine(f, port => ({ status: port === 4001 ? 401 : 403 }))
  const result = await boot(f, engine)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual(
    probes.map(p => [p.method, p.url]),
    [
      ['GET', `http://${EMULATE_IP}:4001/user`],
      ['GET', `http://${EMULATE_IP}:4009/v1/customers`],
    ],
  )
  assert.match(probes[0].credential, /^ghp_kovo_bogus_/)
  assert.match(probes[1].credential, /^sk_test_kovo_bogus_/)

  const again = fakeEngine(f, () => ({ status: 401 }))
  await boot(f, again.engine)
  assert.notEqual(again.probes[0].credential, probes[0].credential)
})

test('Slack passes only with invalid_auth: ok:true is a 2xx acceptance, another error is unproven', async t => {
  const f = fixture(t, 'slack')
  const verdict = async (answer: Answer) => boot(f, fakeEngine(f, () => answer).engine)
  assert.equal((await verdict({ status: 200, ok: false, error: 'invalid_auth' })).kind, 'ready')
  const accepted = await verdict({ status: 200, ok: true })
  assert.equal(accepted.kind, 'failed')
  assert.match(accepted.hint, /slack .*answered POST \/api\/auth\.test on port 4003 with 200/)
  const odd = await verdict({ status: 200, ok: false, error: 'ratelimited' })
  assert.match(odd.hint, /could not prove that Emulate's slack .* refuses bogus credentials/)
})

test('any other answer, or none by the deadline, fails closed; a late listener is retried', async t => {
  const f = fixture(t, 'github')
  const notFound = await boot(f, fakeEngine(f, () => ({ status: 404 })).engine)
  assert.equal(notFound.kind, 'failed')
  assert.match(notFound.hint, /could not prove .* answered 404, not 401 or 403/)

  const late = fakeEngine(f, (_port, attempt) => (attempt < 3 ? 'unreachable' : { status: 401 }))
  assert.equal((await boot(f, late.engine)).kind, 'ready')
  assert.equal(late.probes.length, 3)

  let clock = 0
  const silent = await boot(f, fakeEngine(f, () => 'unreachable').engine, () => (clock += 10_000))
  assert.equal(silent.kind, 'failed')
  assert.match(silent.hint, /got no HTTP answer/)
})

test('an Emulate service Kovo has no probe for is refused before the lab starts', async t => {
  const f = fixture(t, 'github,linear')
  const { engine, probes } = fakeEngine(f, () => ({ status: 401 }))
  writeFileSync(
    join(f.repo, '.kovo', 'emulate.config.json'),
    JSON.stringify({
      ...SEED,
      linear: { port: 4012, baseUrl: 'http://emulate:4012', strict_scopes: true },
    }),
  )
  const result = await boot(f, engine)
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'validate')
  assert.match(
    result.hint,
    /runs Emulate's linear, which Kovo cannot check for accepting bogus credentials/,
  )
  assert.match(result.hint, /Remove linear from `--service`/)
  assert.equal(probes.length, 0)

  const check = emulate.checkEmulateLab(f.model, { root: f.repo, hostRoot: f.repo, text: '' })
  assert.deepEqual(
    check.probes.map((p: any) => [p.composeService, p.service, p.port, p.network.name]),
    [['emulate', 'github', 4001, `${f.project}_default`]],
  )
})

test('dotted lab names are refused unless they end in .test, .internal or .localhost', () => {
  const project = 'kovo-lab-shop-0123abcd'
  const names = (svc: Record<string, unknown>, name = 'emulate') =>
    policy
      .labComposeViolations(
        { services: { [name]: svc }, networks: { default: { name: `${project}_default` } } },
        { root: '/repo', hostRoot: '/repo', project, text: '' },
      )
      .map((v: any) => [v.path, v.problem.split(' on the lab network')[0]])
  assert.deepEqual(
    names({
      hostname: 'github.com',
      container_name: 'API.Stripe.com.',
      networks: {
        default: {
          aliases: ['api.stripe.com', 'shop.clerk.accounts.dev', 'stripe', 'stripe.lab.test'],
        },
      },
    }),
    [
      ['services.emulate.container_name', 'gives a container the name API.Stripe.com.'],
      ['services.emulate.hostname', 'gives a container the name github.com'],
      ['services.emulate.networks.default.aliases', 'gives a container the name api.stripe.com'],
      [
        'services.emulate.networks.default.aliases',
        'gives a container the name shop.clerk.accounts.dev',
      ],
    ],
  )
  assert.deepEqual(names({}, 'api.github.com'), [
    ['services.api.github.com', 'gives a container the name api.github.com'],
  ])
  assert.deepEqual(names({ hostname: 'mail', domainname: 'example.com' }), [
    ['services.emulate.domainname', 'gives a container the name mail.example.com'],
  ])
  assert.deepEqual(
    names({
      hostname: 'emulate',
      networks: {
        default: { aliases: ['github.lab.test', 'stripe.internal', 'api.localhost', 'mock-idp'] },
      },
    }),
    [],
  )
})

function readRecord(f: ReturnType<typeof fixture>) {
  try {
    return readFileSync(join(f.home, 'labs', `${f.project}.json`), 'utf8')
  } catch {
    return null
  }
}

test('a renamed or prebuilt Emulate sidecar is still gated; unrelated services are not', t => {
  const f = fixture(t, 'github')
  const sidecar = f.model.services.emulate
  const unseeded = { networks: { default: null } }
  const checkOf = (svc: Record<string, unknown>) =>
    emulate.checkEmulateLab(
      { ...f.model, services: { web: f.model.services.web, 'vendor-fake': svc } },
      { root: f.repo, hostRoot: f.repo, text: '' },
    )
  const sidecars = {
    'renamed, Kovo build context': sidecar,
    'renamed, Dockerfile under .kovo/emulate': {
      ...sidecar,
      build: { context: join(f.repo, '.kovo'), dockerfile: 'emulate/Dockerfile' },
    },
    'seed-mounting prebuilt image': { ...sidecar, build: undefined, image: 'node:22' },
    'Emulate image, unseeded': { ...unseeded, image: 'ghcr.io/acme/emulate:0.15.0' },
    'npx Emulate CLI, unseeded': {
      ...unseeded,
      image: 'node:22',
      command: ['sh', '-c', 'npx -y emulate@0.15.0 start --service github'],
    },
  }
  for (const [label, svc] of Object.entries(sidecars)) {
    const check = checkOf(svc)
    assert.ok(
      check.probes.some((p: any) => p.composeService === 'vendor-fake') ||
        check.violations.some((v: any) => v.service === 'vendor-fake'),
      label,
    )
  }
  // The seeded renamed sidecar passes the gate and is probed under its own compose name.
  assert.deepEqual(checkOf(sidecar).violations, [])
  assert.deepEqual(
    checkOf(sidecar).probes.map((p: any) => [p.composeService, p.service]),
    [['vendor-fake', 'github']],
  )
  // An unseeded Emulate image fails the read-only seed rule.
  assert.match(
    checkOf(sidecars['Emulate image, unseeded'])
      .violations.map((v: any) => v.problem)
      .join('\n'),
    /does not seed Emulate from \.kovo\/emulate\.config\.json mounted read-only/,
  )
  // A service that merely mentions `emulate` as an argument is not a sidecar.
  const unrelated = checkOf({ ...unseeded, image: 'node:22', command: ['npm', 'run', 'emulate'] })
  assert.deepEqual([unrelated.violations, unrelated.probes], [[], []])
})
