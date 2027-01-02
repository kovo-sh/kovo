/**
 * `@kovo-sh/cli` lab boot proves every Emulate service refuses a credential Kovo never seeded (a `strict_scopes` seed
 * flag is a claim, not proof), refuses Emulate services it cannot probe, and refuses public-DNS-shaped lab names. The
 * routed sign-in hosts get the same proof through the lab gate (`lab-idp.mjs` `probeLabIdp`): its real probe script runs
 * here against the real provider, and against fronts that accept a forged credential.
 * Fake engine, fake RPC, temp dirs only: no Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type http from 'node:http'
import https from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { listenDisposable } from './helpers/disposable.ts'
import { KOVO_IMAGE, withEgressFakes } from './helpers/lab-egress-engine.ts'
import { connectGate, labIdpCli, startIdpLab } from './helpers/lab-idp-lab.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const PKG_SRC = join(ROOT, 'packages', 'cli', 'src')
const lab: any = await import(pathToFileURL(join(PKG_SRC, 'lab-boot.mjs')).href)
const emulate: any = await import(pathToFileURL(join(PKG_SRC, 'lab-emulate.mjs')).href)
const policy: any = await import(pathToFileURL(join(PKG_SRC, 'lab-compose-policy.mjs')).href)
const labCa: any = await import(pathToFileURL(join(PKG_SRC, 'lab-ca.mjs')).href)

const PROJECT_ID = '00000000-0000-4000-8000-000000000003'
const KOVO_ID = 'kovo0000c0ffee'
const EMULATE_ID = 'emu00000beef'
const EMULATE_IP = '172.30.0.5'

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
type Answer = { status: number; ok?: boolean; error?: string } | 'unreachable'
type Probe = { url: string; method: string; credential: string; headers: Record<string, string> }

const SEED = {
  github: { port: 4001, baseUrl: 'http://emulate:4001', strict_scopes: true },
  stripe: {
    port: 4009,
    baseUrl: 'http://emulate:4009',
    strict_scopes: true,
    api_keys: ['sk_test_emulated'],
  },
  slack: { port: 4003, baseUrl: 'http://emulate:4003', strict_scopes: true },
  aws: {
    port: 4007,
    baseUrl: 'http://emulate:4007',
    strict_scopes: true,
    s3: { buckets: [{ name: 'app-a-uploads' }] },
  },
  clerk: { port: 4011, baseUrl: 'http://emulate:4011', strict_scopes: true },
  resend: { port: 4008, baseUrl: 'http://emulate:4008', strict_scopes: true },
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
  /** The starts and stops of the lab. */
  const verbs: string[] = []
  const attempts = new Map<number, number>()
  const engine = {
    kovoProject: 'kovo',
    compose: async (args: string[]) => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (rest[0] === 'config') return ok(JSON.stringify(f.model))
      if (rest[0] === 'up' || rest[0] === 'down') verbs.push(rest[0])
      if (rest[0] === 'build' || rest[0] === 'up' || rest[0] === 'down') return ok()
      // A lab that is down has no containers, and so no logs.
      if (verbs.at(-1) === 'down') return ok()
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
        const [url, method] = args.slice(5, 7)
        const headers = JSON.parse(args[7])
        const credential = String(headers.authorization).replace(/^Bearer /, '')
        probes.push({ url, method, credential, headers })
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
      if (cmd.startsWith('ps -aq --filter label=com.docker.compose.project=')) return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
  return { engine: withEgressFakes(engine), probes, verbs }
}

/** The boot stopped the lab because a stand-in accepts made-up credentials, and says so. */
function isStopped(result: any, verbs: string[]) {
  assert.deepEqual(verbs, ['up', 'down'])
  assert.match(
    result.hint,
    /Kovo stopped the lab; the data in its volumes stays\. Nothing of the lab runs now\./,
  )
}
/** The boot failed, and what runs of the lab goes on. */
function goesOn(result: any, verbs: string[]) {
  assert.deepEqual(verbs, ['up'])
  assert.doesNotMatch(result.hint, /Kovo stopped the lab/)
  assert.match(result.hint, /What runs of the lab goes on running \(web\)/)
}

function boot(
  f: ReturnType<typeof fixture>,
  engine: unknown,
  now: () => number = () => 0,
  onRpc: (name: string, data: unknown) => Promise<void> = async () => {},
) {
  return lab.labBoot(
    {
      cwd: f.repo,
      now,
      sleep: async () => {},
      runner: async () => assert.fail('a plain folder never runs git'),
    },
    {
      repo: f.repo,
      labSource: async () => ({ kind: 'host', path: f.repo }),
      composeFile: lab.LAB_COMPOSE_FILE,
      service: 'web',
      port: 3000,
      engine,
      rpc: async (name: string, data: unknown) => {
        await onRpc(name, data)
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

test('an Emulate service answering 2xx to a never-seeded credential fails the boot, naming the service', async t => {
  const f = fixture(t, 'github,clerk')
  // Emulate 0.15.0: github honours strict_scopes (401); clerk has no strict mode and answers 200 to any key.
  const { engine, probes, verbs } = fakeEngine(f, port => ({ status: port === 4011 ? 200 : 401 }))
  const result = await boot(f, engine)
  isStopped(result, verbs)
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'health')
  assert.equal(result.fixBy, 'compose_file')
  assert.deepEqual(result.credentialChecks, [
    { service: 'github', tried: 'a made-up key: GET /user on port 4001', result: 'refused' },
    { service: 'clerk', tried: 'a made-up key: GET /v1/users on port 4011', result: 'accepted' },
  ])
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

test('S3 is asked with a made-up access key, then the lab key id signed with a made-up secret', async t => {
  const f = fixture(t, 'aws')
  const refused = await boot(f, fakeEngine(f, () => ({ status: 403 })).engine)
  assert.equal(refused.kind, 'failed')
  assert.equal(refused.stage, 'validate')
  assert.match(
    refused.hint,
    /runs Emulate's aws without KOVO_S3_ACCESS_KEY_ID and KOVO_S3_SECRET_ACCESS_KEY/,
  )

  const environment = { KOVO_S3_ACCESS_KEY_ID: 'KOVOFAKELAB', KOVO_S3_SECRET_ACCESS_KEY: 'x' }
  Object.assign(f.model.services.emulate, { environment })
  const { engine, probes } = fakeEngine(f, () => ({ status: 403 }))
  assert.equal((await boot(f, engine)).kind, 'ready')
  const ids = probes.map(
    p => /^AWS4-HMAC-SHA256 Credential=([^/]+)\/\d{8}\/us-east-1\/s3\//.exec(p.credential)?.[1],
  )
  assert.equal(ids.length, 2)
  assert.match(String(ids[0]), /^kovo_bogus_/)
  assert.equal(ids[1], 'KOVOFAKELAB')
  for (const p of probes) assert.ok(p.headers['x-amz-date'] && p.headers['x-amz-content-sha256'])

  // Checking only the key id is not enough: the second probe is accepted, and the boot fails.
  const idOnly = fakeEngine(f, (_port, attempt) => ({ status: attempt === 1 ? 403 : 200 }))
  const accepted = await boot(f, idOnly.engine)
  assert.equal(accepted.kind, 'failed')
  assert.match(accepted.hint, /Emulate's aws .* answered GET \/ on port 4007 with 200/)
})

test('Resend is asked to send with a made-up key, then with no key, and both must be refused', async t => {
  const f = fixture(t, 'resend')
  const keyless = await boot(f, fakeEngine(f, () => ({ status: 401 })).engine)
  assert.equal(keyless.kind, 'failed')
  assert.equal(keyless.stage, 'validate')
  assert.match(keyless.hint, /runs Emulate's resend without KOVO_RESEND_API_KEY/)
  assert.match(keyless.hint, /`KOVO_RESEND_API_KEY: \$\{KOVO_RESEND_API_KEY\}`/)

  Object.assign(f.model.services.emulate, { environment: { KOVO_RESEND_API_KEY: 're_lab' } })
  const { engine, probes } = fakeEngine(f, () => ({ status: 401 }))
  const ready = await boot(f, engine)
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  assert.deepEqual(ready.credentialChecks, [
    { service: 'resend', tried: 'a made-up key: POST /emails on port 4008', result: 'refused' },
    { service: 'resend', tried: 'no key: POST /emails on port 4008', result: 'refused' },
  ])
  assert.match(probes[0].credential, /^re_kovo_bogus_[0-9a-f]{36}$/)
  assert.deepEqual(probes[1].headers, {})

  const open = fakeEngine(f, (_port, attempt) => ({ status: attempt === 1 ? 401 : 200 }))
  const accepted = await boot(f, open.engine)
  assert.equal(accepted.kind, 'failed')
  assert.match(accepted.hint, /Emulate's resend .* answered POST \/emails on port 4008 with 200/)
})

test('any other answer, or none by the deadline, fails closed; a late listener is retried', async t => {
  const f = fixture(t, 'github')
  const missing = fakeEngine(f, () => ({ status: 404 }))
  const notFound = await boot(f, missing.engine)
  assert.equal(notFound.kind, 'failed')
  goesOn(notFound, missing.verbs)
  assert.match(notFound.hint, /could not prove .* answered 404, not 401 or 403/)

  const late = fakeEngine(f, (_port, attempt) => (attempt < 3 ? 'unreachable' : { status: 401 }))
  assert.equal((await boot(f, late.engine)).kind, 'ready')
  assert.equal(late.probes.length, 3)

  let clock = 0
  const mute = fakeEngine(f, () => 'unreachable')
  const silent = await boot(f, mute.engine, () => (clock += 10_000))
  assert.equal(silent.kind, 'failed')
  goesOn(silent, mute.verbs)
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

const SIGN_IN = {
  google: { redirectUris: ['/auth/google/callback'] },
  microsoft: { redirectUris: ['/auth/microsoft/callback'] },
  oidc: { redirectUris: ['/auth/oidc/callback'] },
  accounts: [{ email: 'ada@app-a.test', password: 'lab-ada-1' }],
}

/** An engine whose `docker exec -i <kovo> node -e <script>` runs the script here, on the same stdin. */
const scriptEngine = (t: test.TestContext, seen: string[][]) => ({
  docker: async (args: string[], options: { input: Buffer }): Promise<Res> => {
    seen.push(args)
    assert.deepEqual(args.slice(0, 5), ['exec', '-i', KOVO_ID, 'node', '-e'])
    const ran = await spawnAsync(t, process.execPath, args.slice(4), {
      cwd: ROOT,
      env: {},
      input: options.input,
      signal: t.signal,
    })
    return { code: ran.status ?? 1, stdout: ran.stdout, stderr: ran.stderr }
  },
})

test('every routed sign-in endpoint refuses forged tokens, codes, clients and redirect URIs', async t => {
  // The server comes first and signs nobody in, so the sign-in checks have to take the other one.
  const clients = [
    { name: 'server', management: ['read:users'] },
    { name: 'web', redirectUris: ['/auth/callback'] },
  ]
  const apis = [{ audience: 'https://api.app-a.test', permissions: ['read:users'] }]
  const auth0 = { domain: 'app-a.eu.auth0.com', clients, apis }
  const lab = await startIdpLab(t, { ...SIGN_IN, auth0 }, ['http://web:3000'])
  const seen: string[][] = []
  const where = { kovoId: KOVO_ID, config: lab.plan, caPem: lab.edge.caPem, timeoutMs: 5_000 }
  const { host: gateAddress, port } = lab.edge.proxy
  // The gate's port is fixed in a lab; the loopback gate's is not, so the request on stdin is pointed at it.
  const engine = scriptEngine(t, seen)
  const atGate = {
    docker: (args: string[], options: { input: Buffer }) => {
      const asked = JSON.parse(String(options.input))
      assert.deepEqual(asked.proxy, { host: gateAddress, port: 3128 })
      return engine.docker(args, {
        input: Buffer.from(JSON.stringify({ ...asked, proxy: { host: gateAddress, port } })),
      })
    },
  }
  const proof = await labIdpCli.probeLabIdp(atGate, { ...where, gateAddress })
  assert.equal(proof.kind, 'refuses_bogus')
  assert.ok(proof.checks.every((c: any) => c.result === 'refused'))
  const forged = 'a forged token: GET https://graph.microsoft.com/v1.0/me'
  assert.deepEqual(
    proof.checks.find((c: any) => c.tried === forged),
    { service: 'Microsoft sign-in', tried: forged, result: 'refused' },
  )
  // The good server token is no credential to refuse, so it is not in the list; the three others are.
  const management = proof.checks.filter((c: any) => c.tried.endsWith('/api/v2/users'))
  assert.deepEqual(
    management.map((c: any) => c.tried.split(':')[0]),
    [
      'an altered server token',
      'a server token for another API',
      'a server token without the right',
    ],
  )
  // Two of Auth0's are no error status: the page nobody but Kovo passes, and an error at the app.
  const led = ['a sign-in without an account', 'an API that is not listed']
  assert.equal(proof.checks.filter((c: any) => led.includes(c.tried.split(':')[0])).length, 2)
  for (const client of [...lab.config.providers.map(p => p.client), ...lab.auth0!.clients])
    assert.ok(!seen.flat().join(' ').includes(client.clientSecret!), 'no secret on a command line')

  // Every routed host that takes a credential is asked, and each kind of forgery on each provider.
  const asked = lab.plan.providers.flatMap((p: any) => labIdpCli.idpChecks(p))
  const hosts = lab.routes.kind === 'gate' ? lab.routes.hosts.map(h => h.host).sort() : []
  // The one routed host that takes none serves Google's profile pictures: the same public image whatever token is sent.
  const pictures = 'lh3.googleusercontent.com'
  assert.deepEqual([...new Set([...asked.map((c: any) => c.host), pictures])].sort(), hosts)
  assert.ok(!asked.some((c: any) => c.host === pictures))
  const picture = await lab.ask(`https://${pictures}/a/any`)
  assert.match(picture.body, /^<svg /)
  const headers = { authorization: 'Bearer forged' }
  assert.deepEqual(await lab.ask(`https://${pictures}/a/any`, { headers }), picture)
  for (const path of new Set<string>(asked.map((c: any) => c.path.split('?')[0])))
    assert.equal((await lab.ask(`https://${pictures}${path}`, { headers })).status, 404, path)
  assert.deepEqual([...new Set(asked.map((c: any) => c.name))].sort(), [
    'a foreign address after signing out',
    'a forged access_token',
    'a forged code',
    'a forged id_token',
    'a forged token',
    'a good server token',
    'a made-up token that is no JWT',
    'a server token for another API',
    'a server token without the right',
    'a sign-in without an account',
    'a wrong client secret',
    'an API that is not listed',
    'an altered server token',
    'an unknown client id',
    'an unregistered redirect URI',
  ])

  // The same lab, but one endpoint of the fake accepts anything (or never answers properly).
  const probeWith = async (accepts: (path: string) => number | null) => {
    const leaf = await tamperedFront(t, lab, accepts)
    const tampered = {
      docker: (args: string[], options: { input: Buffer }) =>
        engine.docker(args, {
          input: Buffer.from(
            JSON.stringify({
              ...JSON.parse(String(options.input)),
              proxy: leaf.proxy,
              ca: leaf.ca,
            }),
          ),
        }),
    }
    return labIdpCli.probeLabIdp(tampered, { ...where, gateAddress })
  }
  const token = await probeWith(path => (path === '/v1.0/me' ? 200 : null))
  assert.equal(token.kind, 'failed')
  assert.match(
    token.reason,
    /did not refuse a forged token: GET https:\/\/graph\.microsoft\.com\/v1\.0\/me answered 200/,
  )
  const code = await probeWith(path => (path === '/oauth2/v4/token' ? 200 : null))
  assert.match(
    code.reason,
    /did not refuse a forged code: POST https:\/\/www\.googleapis\.com\/oauth2\/v4\/token/,
  )
  const redirect = await probeWith(path => (path === '/o/oauth2/auth' ? 302 : null))
  assert.match(
    redirect.reason,
    /did not refuse an unknown client id: GET .*\/o\/oauth2\/auth answered 302/,
  )
  const missing = await probeWith(path => (path === '/userinfo' ? 404 : null))
  assert.match(
    missing.reason,
    /GET http:\/\/mock-idp:8080\/userinfo answered 404/,
    'no refusal is no proof',
  )
  const leadsAway = await probeWith(path => (path === '/oidc/logout' ? 302 : null))
  assert.match(
    leadsAway.reason,
    /did not refuse a foreign address after signing out: GET .*auth0\.com\/oidc\/logout answered 302/,
  )
  // Refusals alone do not do: the good server token has to work, and each bad one needs its own status.
  const answering = (name: string, status: number) =>
    labIdpCli.probeLabIdp(
      {
        docker: async (_args: string[], { input }: { input: Buffer }) => {
          const answers = JSON.parse(String(input)).checks.map((c: any) => {
            if (c.name === name) return status
            if (c.leadsTo === undefined) return c.expects ?? 401
            return [302, c.leadsTo === 'app_error' ? 'http://web:3000/?error=x' : '/kovo/sign-in']
          })
          return { code: 0, stdout: JSON.stringify(answers), stderr: '' }
        },
      },
      { ...where, gateAddress },
    )
  assert.equal((await answering('none', 0)).kind, 'refuses_bogus')
  const broken = await answering('a good server token', 401)
  assert.match(
    broken.reason,
    /does not work, so its refusals would prove nothing: a good server token: GET .* answered 401/,
  )
  const rightless = await answering('a server token without the right', 401)
  assert.match(rightless.reason, /did not refuse a server token without the right: .* answered 401/)
  const noPage = await probeWith(() => null)
  assert.match(
    noPage.reason,
    /a sign-in without an account by leading to its own page: GET .*auth0\.com\/authorize answered 401/,
  )
})

/** The lab's sign-in hosts on another front: `accepts` answers a path itself, anything else is refused with 401. */
async function tamperedFront(
  t: test.TestContext,
  lab: Awaited<ReturnType<typeof startIdpLab>>,
  accepts: (path: string) => number | null,
) {
  const hosts = lab.routes.kind === 'gate' ? lab.routes.hosts.map(h => h.host) : []
  const tlsHosts = hosts.filter(h => h !== 'mock-idp')
  const ca = labCa.createLabCa('app-a', Date.now())
  const leaf = labCa.issueLeaf(ca, tlsHosts, Date.now())
  const answer: http.RequestListener = (req, res) => {
    req.resume()
    res.writeHead(accepts(new URL(req.url ?? '/', 'https://x').pathname) ?? 401).end()
  }
  const tlsFront = https.createServer({ key: leaf.key, cert: leaf.cert }, answer)
  await new Promise<void>(r => tlsFront.listen(0, '127.0.0.1', r))
  t.after(async () => {
    tlsFront.closeAllConnections()
    await new Promise(r => tlsFront.close(r))
  })
  const secure = (tlsFront.address() as AddressInfo).port
  const { port: plain } = await listenDisposable(t, answer)
  const at = new Map<string, number>(tlsHosts.map(host => [`${host}:443`, secure]))
  const proxy = await connectGate(t, at.set('mock-idp:8080', plain))
  return { proxy, ca: ca.cert as string }
}

test('a boot with signIn adds the provider, routes its hosts, and stops when it accepts a forged token', async t => {
  const f = fixture(t, 'github')
  const accounts = SIGN_IN.accounts.map(a => ({ ...a, roles: ['admin'], provider: 'google' }))
  writeFileSync(
    join(f.repo, '.kovo', 'lab.json'),
    JSON.stringify({ signIn: { ...SIGN_IN, accounts } }),
  )
  let override = ''
  let routes: any = null
  let verbs: string[] = []
  const run = async (status: (check: any) => number) => {
    const { engine, ...rest } = fakeEngine(f, () => ({ status: 401 }))
    verbs = rest.verbs
    const wrapped = {
      ...engine,
      docker: async (args: string[], options?: { input?: Buffer }) => {
        if (args.join(' ') === `inspect --format {{.Image}} ${KOVO_ID}`)
          return ok(`sha256:${'b'.repeat(64)}\n`)
        if (args[0] === 'exec' && args[1] === '-i')
          return ok(JSON.stringify(JSON.parse(String(options?.input)).checks.map(status)))
        return engine.docker(args, options)
      },
      compose: async (args: string[], options?: { input?: Buffer }) => {
        if (args.includes('up')) override = String(options?.input)
        return engine.compose(args, options)
      },
    }
    return boot(
      f,
      wrapped,
      () => 0,
      async (name, data) => {
        if (name === 'registerLabVendorRoutes') routes = data
      },
    )
  }
  const accepted = await run(c => (c.host === 'graph.microsoft.com' ? 200 : 401))
  assert.equal(accepted.kind, 'failed')
  assert.equal(accepted.stage, 'health')
  assert.equal(accepted.fixBy, 'kovo')
  assert.match(accepted.hint, /did not refuse a forged token: GET https:\/\/graph\.microsoft\.com/)
  isStopped(accepted, verbs)
  assert.equal(readRecord(f), null, 'a refused lab is never registered')
  assert.equal(routes, null, 'and its hosts are never routed for Kovo')

  const unclear = await run(c => (c.host === 'graph.microsoft.com' ? 500 : 401))
  assert.equal(unclear.kind, 'failed')
  goesOn(unclear, verbs)

  const ready = await run(() => 401)
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  assert.deepEqual(
    ready.warnings.map((w: any) => w.code),
    ['google_sends_no_roles'],
  )
  assert.deepEqual(
    ready.vendors.map((v: any) => [v.vendor, v.use]),
    [
      ['mail', 'fake'],
      ['google', 'fake'],
      ['microsoft', 'fake'],
      ['oidc', 'fake'],
    ],
  )
  const routed = (routes as any).routes.hosts.filter((h: any) => h.vendor === 'mock-idp')
  assert.equal(routed.length, 8, 'seven Google and Microsoft hosts, and the lab issuer mock-idp')
  const doc = JSON.parse(
    override.replaceAll('!reset []', '[]').replaceAll(/!override (\[[^\]]*\])/g, '$1'),
  )
  const ext = doc.services['kovo-ext']
  assert.equal(ext.image, KOVO_IMAGE, "the Kovo server's own image")
  assert.deepEqual(
    ext.networks,
    { default: { aliases: ['kovo-ext', 'mock-idp', 'mock-smtp'] } },
    'only the lab network: no route out',
  )
  assert.equal(ext.ports, undefined)
  assert.equal(ext.environment.KOVO_COMPAT_TLS, '/etc/kovo/fake-tls.json')
  assert.deepEqual(
    ext.volumes.map((v: any) => [v.source, v.read_only]),
    [
      ['kovo-ext-data', undefined],
      ['kovo-trust-kovo-ext', true],
    ],
  )
  assert.deepEqual(doc.services.web.depends_on['kovo-ext'], { condition: 'service_healthy' })
  const gate = JSON.parse(doc.services['kovo-egress'].environment.KOVO_EGRESS_GATE)
  assert.deepEqual(
    gate.fakes.find((x: any) => x.name === 'accounts.google.com'),
    { name: 'accounts.google.com', host: 'kovo-ext', port: 9443 },
  )
  assert.ok(!gate.allow.includes('accounts.google.com'), 'never forwarded to the real host')
  assert.equal(JSON.stringify(doc.services.web).includes('lab-ada-1'), false)
})
