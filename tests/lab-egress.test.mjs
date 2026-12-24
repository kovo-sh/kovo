/**
 * `kovo lab boot` limits a lab to the hosts someone allowed: the lab networks become internal and Kovo's egress gate
 * (`packages/cli/assets/lab-egress/gate.mjs`) is the only way out, forwarding only to the lab's own services, Kovo's
 * fakes and `.kovo/lab.json` `externalServices` (plus package registries while images build). Blocked hosts come back
 * in the boot result. The gate itself runs for real on 127.0.0.1; the lab boot runs against a fake engine and temp
 * dirs (no Docker, no outside network).
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { listenDisposable } from './helpers/disposable.ts'
import { blockedLine, withEgressFakes } from './helpers/lab-egress-engine.ts'

const ROOT = resolve(import.meta.dirname, '..')
const CLI = join(ROOT, 'packages', 'cli')
const GATE_FILE = join(CLI, 'assets', 'lab-egress', 'gate.mjs')
const gate = await import(pathToFileURL(GATE_FILE).href)
const egress = await import(pathToFileURL(join(CLI, 'src', 'lab-egress.mjs')).href)
const lab = await import(pathToFileURL(join(CLI, 'src', 'lab-boot.mjs')).href)
const jobs = await import(pathToFileURL(join(CLI, 'src', 'setup-jobs.mjs')).href)
const restore = await import(pathToFileURL(join(CLI, 'src', 'lab-restore.mjs')).href)

const PROJECT_ID = '00000000-0000-4000-8000-0000000000e9'
const KOVO_ID = 'kovo0000e9e9'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const MAPS = { name: 'Maps', host: 'maps.example.com', mode: 'test' }

/** Start the real gate on loopback ports; every log line is kept. */
async function realGate(t, config) {
  const lines = []
  const started = await gate.startGate(
    {
      port: 0,
      relays: [],
      resolve: [],
      dns: [],
      tls: null,
      http: null,
      fakes: [],
      redirects: { kind: 'refuse' },
      ...config,
    },
    line => lines.push(JSON.parse(line)),
  )
  t.after(() => started.close())
  return { started, lines, port: started.proxy.address().port }
}

/** An upstream on 127.0.0.1 that answers `hello <path>`. */
async function upstream(t) {
  const listener = await listenDisposable(t, (req, res) => res.end(`hello ${req.url}`), {
    host: '127.0.0.1',
  })
  return listener.port
}

/** One absolute-form request through the proxy. */
function viaProxy(proxyPort, url) {
  return new Promise((done, fail) => {
    const req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      path: url,
      headers: { host: new URL(url).host },
    })
    req.on('response', res => {
      let body = ''
      res.on('data', c => (body += c))
      res.on('end', () => done({ status: res.statusCode, body }))
    })
    req.on('error', fail)
    req.end()
  })
}

/** A CONNECT through the proxy: the status line it answers. */
function connectVia(proxyPort, authority) {
  return new Promise((done, fail) => {
    const socket = net.connect(proxyPort, '127.0.0.1', () =>
      socket.write(`CONNECT ${authority} HTTP/1.1\r\nhost: ${authority}\r\n\r\n`),
    )
    let seen = ''
    socket.on('data', chunk => {
      seen += chunk
      if (!seen.includes('\r\n')) return
      socket.destroy()
      done(seen.split('\r\n')[0])
    })
    socket.on('error', fail)
  })
}

test('the gate forwards an allowed host and refuses, with 403, every other one, recording each refusal by host name', async t => {
  const up = await upstream(t)
  const g = await realGate(t, { phase: 'runtime', allow: ['127.0.0.1'] })
  assert.deepEqual(await viaProxy(g.port, `http://127.0.0.1:${up}/v1/ok`), {
    status: 200,
    body: 'hello /v1/ok',
  })

  const refused = await viaProxy(g.port, 'http://API.Vendor.example./v1/charges')
  assert.equal(refused.status, 403)
  assert.match(
    refused.body,
    /^Kovo blocked api\.vendor\.example: it is not a lab service or a host listed in \.kovo\/lab\.json/,
  )
  assert.equal(await connectVia(g.port, 'api.vendor.example:443'), 'HTTP/1.1 403 Forbidden')
  assert.equal(await connectVia(g.port, `127.0.0.1:${up}`), 'HTTP/1.1 200 Connection Established')
  assert.deepEqual(
    g.lines.filter(l => l.kovoEgress === 'blocked'),
    [
      { kovoEgress: 'blocked', phase: 'runtime', host: 'api.vendor.example', via: 'proxy' },
      { kovoEgress: 'blocked', phase: 'runtime', host: 'api.vendor.example', via: 'proxy' },
    ],
  )
})

test('the gate parses a CONNECT target host:port itself, so a default port such as 80 is not lost', async t => {
  const g = await realGate(t, { phase: 'runtime', allow: [] })
  // A URL parser drops `:80` for http; the gate must still see a port and judge the host (403, not 400).
  assert.equal(await connectVia(g.port, 'plain.example:80'), 'HTTP/1.1 403 Forbidden')
  assert.equal(await connectVia(g.port, '[::2]:443'), 'HTTP/1.1 403 Forbidden')
  for (const bad of [
    'plain.example',
    'plain.example:',
    'plain.example:0',
    'a:80:443',
    'user@h:443',
    'h/x:443',
  ])
    assert.equal(await connectVia(g.port, bad), 'HTTP/1.1 400 Bad Request', bad)
  assert.deepEqual(
    g.lines.filter(l => l.kovoEgress === 'blocked').map(l => l.host),
    ['plain.example', '::2'],
  )
})

test('the gate relays a published port to its lab service', async t => {
  const up = await upstream(t)
  const g = await realGate(t, {
    phase: 'runtime',
    allow: [],
    relays: [{ listen: 0, host: '127.0.0.1', port: up }],
  })
  const relayPort = g.started.relays[0].address().port
  const answer = await new Promise((done, fail) =>
    http
      .get({ host: '127.0.0.1', port: relayPort, path: '/through-relay' }, res => {
        let body = ''
        res.on('data', c => (body += c))
        res.on('end', () => done(body))
      })
      .on('error', fail),
  )
  assert.equal(answer, 'hello /through-relay')
})

test('the gate source has no dollar sign, so compose interpolation can never change it', () => {
  assert.ok(!readFileSync(GATE_FILE, 'utf8').includes('$'))
})

/** A repo with a lab file, an optional `.kovo/lab.json`, and its normalized compose model. */
function fixture(t, { manifest = { externalServices: [MAPS] }, services } = {}) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-egress-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'shop')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    build: ..\n')
  if (manifest !== null) writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  const project = lab.labProjectName(repo)
  const model = {
    name: project,
    services: services ?? {
      web: {
        build: { context: repo },
        networks: { default: null },
        ports: [
          {
            mode: 'ingress',
            host_ip: '127.0.0.1',
            target: 3000,
            published: '3000',
            protocol: 'tcp',
          },
        ],
      },
      cache: { image: 'redis:7', networks: { default: null } },
      db: { image: 'postgres:16', networks: { default: null, internal: null } },
    },
    networks: {
      default: { name: `${project}_default` },
      internal: { name: `${project}_internal` },
    },
  }
  return { repo, home: join(user, '.kovo-home'), project, model }
}

/** Base fake engine for a lab whose app answers 200; records every call. */
function baseEngine(f, { build = ok() } = {}) {
  const calls = []
  const overrides = []
  const engine = {
    kovoProject: 'kovo',
    compose: async (args, options) => {
      calls.push(['compose', ...args])
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (args.includes('-')) overrides.push(options?.input?.toString() ?? '')
      if (rest[0] === 'config') return ok(JSON.stringify(f.model))
      if (rest[0] === 'build') return build
      if (rest[0] === 'up' || rest[0] === 'down') return ok()
      if (rest[0] === 'ps')
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      if (rest[0] === 'logs') return ok('web log\n')
      return assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async args => {
      calls.push(['docker', ...args])
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (cmd.startsWith('ps -aq --filter')) return ok('')
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`)
        return ok('{"kovo_default":{}}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      if (['network', 'cp', 'exec', 'volume', 'info'].includes(args[0])) return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
  return { engine, calls, overrides }
}

function boot(f, engine) {
  return lab.labBoot(
    {
      cwd: f.repo,
      now: () => 0,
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
      rpc: async name =>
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

/** The compose override as data: `!reset []` read back as 'RESET', `!override [...]` as `{ override: [...] }`. */
const parseOverride = text =>
  JSON.parse(
    text.replaceAll('!reset []', '"RESET"').replace(/!override (\[[^\]]*\])/g, '{"override":$1}'),
  )
/** The gate config inside a `docker run` (build) or the compose override (runtime). */
const runConfig = args => JSON.parse(args[args.indexOf('-e') + 1].replace(/^KOVO_EGRESS_GATE=/, ''))

test('boot: internal lab networks on fixed subnets, proxy env and the gate as name server on every app service, and a runtime gate allowing lab names, Kovo fakes and listed hosts only', async t => {
  const f = fixture(t)
  const { engine, overrides } = baseEngine(f)
  const result = await boot(f, withEgressFakes(engine))
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual(result.blockedHosts, [])

  const override = parseOverride(overrides.at(-1))
  assert.deepEqual(Object.keys(override.networks).sort(), [
    'default',
    'internal',
    'kovo-egress-out',
  ])
  assert.deepEqual(override.networks['kovo-egress-out'], {})
  const nets = {}
  for (const key of ['default', 'internal']) {
    const { internal, ipam } = override.networks[key]
    assert.equal(internal, true, key)
    const [{ subnet, ip_range, gateway }] = ipam.config
    const prefix = subnet.replace(/\.0\/24$/, '')
    assert.match(subnet, /^10\.\d+\.\d+\.0\/24$/, key)
    assert.equal(ip_range, `${prefix}.0/25`, key)
    assert.equal(gateway, `${prefix}.1`, key)
    nets[key] = `${prefix}.254`
  }
  assert.notEqual(nets.default, nets.internal)
  // Every app service asks the gate (its address on each network the service joins) for outside names.
  assert.deepEqual(override.services.web.dns, { override: [nets.default] })
  assert.deepEqual(override.services.cache.dns, { override: [nets.default] })
  assert.deepEqual(override.services.db.dns, { override: [nets.default, nets.internal] })
  for (const name of ['web', 'cache', 'db']) {
    const env = override.services[name].environment
    assert.equal(env.HTTPS_PROXY, 'http://kovo-egress:3128', name)
    assert.equal(env.http_proxy, 'http://kovo-egress:3128', name)
    assert.equal(env.NODE_USE_ENV_PROXY, '1', name)
    for (const internal of [
      'localhost',
      '127.0.0.1',
      'db',
      'cache',
      'web',
      'mock-idp',
      'mock-smtp',
    ])
      assert.ok(env.NO_PROXY.split(',').includes(internal), `${name} NO_PROXY has ${internal}`)
    assert.deepEqual(override.services[name].depends_on, {
      'kovo-egress': { condition: 'service_healthy' },
      'kovo-ext': { condition: 'service_healthy' },
    })
  }
  // The published port moves to the gate (a service only on internal networks gets no port mapping).
  assert.equal(override.services.web.ports, 'RESET')
  assert.deepEqual(override.services.web.networks.default.aliases, [lab.labAlias(f.project, 'web')])
  const gateSvc = override.services['kovo-egress']
  assert.match(gateSvc.image, /^node:22-bookworm-slim@sha256:[0-9a-f]{64}$/)
  assert.deepEqual(gateSvc.ports, [
    { target: 20000, host_ip: '127.0.0.1', protocol: 'tcp', published: '3000' },
  ])
  assert.deepEqual(gateSvc.networks, {
    default: { ipv4_address: nets.default },
    internal: { ipv4_address: nets.internal },
    'kovo-egress-out': {},
  })
  assert.deepEqual(gateSvc.sysctls, { 'net.ipv4.ip_unprivileged_port_start': '0' })
  assert.equal(gateSvc.read_only, true)
  assert.deepEqual(gateSvc.cap_drop, ['ALL'])
  const config = JSON.parse(gateSvc.environment.KOVO_EGRESS_GATE)
  assert.equal(config.phase, 'runtime')
  assert.deepEqual(config.relays, [{ listen: 20000, host: 'web', port: 3000 }])
  for (const allowed of ['maps.example.com', 'cache', 'db', 'mock-idp', 'mock-smtp', 'kovo-ext'])
    assert.ok(config.allow.includes(allowed), `runtime allows ${allowed}`)
  for (const refused of ['registry.npmjs.org', 'api.stripe.com', 'localhost'])
    assert.ok(!config.allow.includes(refused), `runtime refuses ${refused}`)
  // The gate's DNS resolves only the listed outside host; lab names stay with Docker's resolver.
  assert.deepEqual(config.resolve, ['maps.example.com'])
  assert.deepEqual(config.dns, [
    { address: nets.default, port: 53 },
    { address: nets.internal, port: 53 },
  ])
  assert.deepEqual(config.tls, { port: 443, upstreamPort: 443 })
  assert.deepEqual(config.http, { port: 80, upstreamPort: 80 })
  // The real gate, given this config, forwards the listed host and refuses an unlisted one.
  assert.equal(gate.gateAllows(config, 'Maps.Example.com.'), true)
  assert.equal(gate.gateAllows(config, 'api.stripe.com'), false)
})

test('boot: builds go through the sealed build network and its gate (registries and listed hosts only), and blocked hosts of both phases are reported without failing the boot', async t => {
  const f = fixture(t)
  const { engine, calls } = baseEngine(f)
  const gateCalls = []
  const wrapped = withEgressFakes(engine, {
    calls: gateCalls,
    buildLog:
      blockedLine('build', 'cdn.tracker.example') + blockedLine('build', 'cdn.tracker.example'),
    runtimeLog:
      `kovo-egress-1  | ${blockedLine('runtime', 'api.stripe.com', 'tls')}`.repeat(6) +
      blockedLine('runtime', 'api.stripe.com', 'dns') +
      blockedLine('runtime', 'a.example'),
  })
  const result = await boot(f, wrapped)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  // One entry per host, with every phase and entrance (`via`: how the request reached the gate); a ready boot lists
  // them by name.
  assert.deepEqual(result.blockedHosts, [
    { host: 'a.example', count: 1, phases: ['runtime'], via: ['proxy'] },
    { host: 'api.stripe.com', count: 7, phases: ['runtime'], via: ['dns', 'tls'] },
    { host: 'cdn.tracker.example', count: 2, phases: ['build'], via: ['proxy'] },
  ])

  const run = gateCalls.find(c => c[0] === 'run' && c.includes('-d'))
  assert.ok(run, 'the build gate ran')
  const buildNet = `${f.project}_kovo-build`
  assert.deepEqual(run.slice(run.indexOf('--network'), run.indexOf('--network') + 2), [
    '--network',
    buildNet,
  ])
  const gateIp = run[run.indexOf('--ip') + 1]
  assert.match(gateIp, /^10\.\d+\.\d+\.254$/)
  const config = runConfig(run)
  assert.equal(config.phase, 'build')
  for (const allowed of [
    'registry.npmjs.org',
    'pypi.org',
    'files.pythonhosted.org',
    'deb.debian.org',
    'maps.example.com',
    // Docker Hub serves base image layers from its CDN hosts, not from registry-1.docker.io.
    'registry-1.docker.io',
    'production.cloudflare.docker.com',
    'production.cloudfront.docker.com',
  ])
    assert.ok(config.allow.includes(allowed), `build allows ${allowed}`)
  for (const refused of ['api.stripe.com', 'db', 'cache'])
    assert.ok(!config.allow.includes(refused), `build refuses ${refused}`)

  const build = calls.find(c => c[0] === 'compose' && c.includes('build'))
  assert.deepEqual(build.slice(build.indexOf('--builder'), build.indexOf('--builder') + 2), [
    '--builder',
    `${f.project}-build`,
  ])
  const proxy = `http://${gateIp}:3128`
  for (const v of ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'])
    assert.ok(build.includes(`${v}=${proxy}`), `build arg ${v}`)
  assert.ok(build.includes('NODE_USE_ENV_PROXY=1'), 'Node build steps honour the proxy build args')
  assert.equal(build.at(-1), 'web')
  assert.ok(
    gateCalls.findIndex(c => c.join(' ') === 'rm -f egressbuild0001') >
      gateCalls.findIndex(c => c[0] === 'run'),
    'the build gate is removed after the builds',
  )

  assert.deepEqual(result.warnings, [], 'the runtime gate log was read (no egress_log_unread)')
  const logRead = gateCalls.find(c => c.at(-1) === 'kovo-egress' && c.includes('logs'))
  assert.ok(logRead?.includes('-'), 'the runtime gate log is read with the up override on stdin')

  const data = jobs.labData({ ...result, hostPorts: { kind: 'ports', ports: [] } })
  assert.deepEqual(
    data.blockedHosts,
    result.blockedHosts,
    'the ready envelope carries blockedHosts',
  )
})

test('restore: the restarted lab reads its runtime gate log with the recorded up override, so blocked hosts come back', async t => {
  const f = fixture(t)
  const { engine } = baseEngine(f)
  const gateCalls = []
  const wrapped = withEgressFakes(engine, {
    calls: gateCalls,
    runtimeLog: blockedLine('runtime', 'api.stripe.com'),
  })
  assert.equal((await boot(f, wrapped)).kind, 'ready')
  gateCalls.length = 0
  const result = await restore.labRestore(
    { now: () => 0, sleep: async () => {} },
    { repo: f.repo, engine: wrapped, home: f.home, onProgress: () => {} },
  )
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual(result.warnings, [], 'no egress_log_unread')
  assert.deepEqual(result.blockedHosts, [
    { host: 'api.stripe.com', count: 1, phases: ['runtime'], via: ['proxy'] },
  ])
  assert.ok(gateCalls.some(c => c.at(-1) === 'kovo-egress' && c.includes('-')))
})

test('boot: a failed build still reports what the build gate blocked in the lab_boot_failed data', async t => {
  const f = fixture(t)
  const { engine } = baseEngine(f, {
    build: {
      code: 1,
      stdout: '',
      stderr: 'npm ERR! 403 Forbidden - GET http://cdn.tracker.example/x\n',
    },
  })
  const result = await boot(
    f,
    withEgressFakes(engine, { buildLog: blockedLine('build', 'cdn.tracker.example') }),
  )
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'build')
  assert.equal(result.fixBy, 'build_hosts', 'a blocked download is never blamed on the lab file')
  assert.deepEqual(result.blockedHosts, [
    { host: 'cdn.tracker.example', count: 1, phases: ['build'], via: ['proxy'] },
  ])
  const data = jobs.labData(result)
  assert.deepEqual(data.blockedHosts, result.blockedHosts)
  assert.match(
    data.blockedSummary,
    /^The boot failed at its build stage, and Kovo's egress gate had blocked cdn\.tracker\.example/,
  )
  assert.match(data.blockedSummary, /One of them may be why/)
})

test('boot: a build that fails after the gate blocked hosts is fixBy build_hosts and gives the exact buildHosts value', async t => {
  const f = fixture(t)
  const { engine } = baseEngine(f, {
    build: {
      code: 1,
      stdout: '',
      stderr: 'ERROR: failed to copy: httpReadSeeker: failed open: Forbidden\n',
    },
  })
  const buildLog =
    blockedLine('build', 'layers.cdn.docker.com') + blockedLine('build', 'cdn.tracker.example')
  const result = await boot(f, withEgressFakes(engine, { buildLog }))
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'build')
  assert.equal(result.fixBy, 'build_hosts')
  assert.ok(
    result.hint.includes('"buildHosts": ["cdn.tracker.example","layers.cdn.docker.com"]'),
    result.hint,
  )
  assert.deepEqual(
    result.blockedHosts.map(b => b.host),
    ['cdn.tracker.example', 'layers.cdn.docker.com'],
  )
  assert.equal(result.services[0].name, 'web')
})

const failedBuild = (service, faked = []) => ({ service, log: '', faked, buildHosts: [] })

test('diagnoseBuildBlocks: only build-phase public hosts count; lab names and service-record lookups are not listable', () => {
  const report = hosts => ({
    attempts: hosts.map(([host, phase]) => ({ host, phase, via: 'proxy' })),
    warnings: [],
  })
  for (const hosts of [
    [['files.npmjs.org', 'runtime']],
    [['db', 'build']],
    [['mail.internal', 'build']],
    [['_http._tcp.deb.debian.org', 'build']],
  ])
    assert.deepEqual(egress.diagnoseBuildBlocks(report(hosts), failedBuild('web')), {
      kind: 'none',
    })
  const hit = egress.diagnoseBuildBlocks(
    report([['mirror.ubuntu.com', 'build']]),
    failedBuild('api'),
  )
  assert.equal(hit.kind, 'build_hosts_blocked')
  assert.deepEqual(hit.hosts, ['mirror.ubuntu.com'])
  assert.match(hit.hint, /^Building api failed/)
})

const STRIPE_FAKED = { host: 'api.stripe.com', vendor: 'stripe', label: 'Stripe' }

test('diagnoseBuildBlocks: a build blocked on a faked vendor host points to the guide on build-time vendor calls, naming the host', () => {
  const report = hosts => ({
    attempts: hosts.map(host => ({ host, phase: 'build', via: 'dns' })),
    warnings: [],
  })
  const hit = egress.diagnoseBuildBlocks(
    report(['api.stripe.com']),
    failedBuild('web', [STRIPE_FAKED]),
  )
  assert.equal(hit.kind, 'vendor_blocked')
  assert.deepEqual(hit.hosts, ['api.stripe.com'])
  assert.match(
    hit.hint,
    /^Building web failed after Kovo's build egress gate blocked api\.stripe\.com: the build calls Stripe, which the lab fakes/,
  )
  assert.match(hit.hint, /"Faked vendor hosts \(transparent mode\)" section/)
  assert.doesNotMatch(hit.hint, /also blocked/)
})

test('diagnoseBuildBlocks: the faked-vendor hint still shows when a framework telemetry host is blocked too, naming both', () => {
  const report = hosts => ({
    attempts: hosts.map(host => ({ host, phase: 'build', via: 'dns' })),
    warnings: [],
  })
  // A normal framework build also calls its telemetry host: the vendor hint must not vanish because of it.
  const hit = egress.diagnoseBuildBlocks(
    report(['telemetry.framework.example', 'api.stripe.com']),
    failedBuild('web', [STRIPE_FAKED]),
  )
  assert.equal(hit.kind, 'vendor_blocked')
  assert.deepEqual(hit.hosts, ['api.stripe.com'])
  assert.match(hit.hint, /blocked api\.stripe\.com: the build calls Stripe, which the lab fakes/)
  assert.match(
    hit.hint,
    /The gate also blocked telemetry\.framework\.example: set `"buildHosts": \["telemetry\.framework\.example"\]`/,
  )
  assert.match(hit.hint, /"Faked vendor hosts \(transparent mode\)" section/)
  // A runtime-phase block is not a build host.
  assert.deepEqual(
    egress.diagnoseBuildBlocks(
      {
        attempts: [{ host: 'api.stripe.com', phase: 'runtime', via: 'dns' }],
        warnings: [],
      },
      failedBuild('web', [STRIPE_FAKED]),
    ),
    { kind: 'none' },
  )
  // A blocked package mirror is named the same way: one round fixes both.
  const registry = egress.diagnoseBuildBlocks(
    report(['api.stripe.com', 'mirror.ubuntu.com']),
    failedBuild('web', [STRIPE_FAKED]),
  )
  assert.equal(registry.kind, 'vendor_blocked')
  assert.ok(registry.hint.includes('"buildHosts": ["mirror.ubuntu.com"]'), registry.hint)
})

test('startBuildGate: a faked vendor host is never allowed out during the build, even when externalServices lists it', async t => {
  const f = fixture(t)
  const gateCalls = []
  const engine = withEgressFakes(baseEngine(f).engine, { calls: gateCalls })
  const stripe = { name: 'Stripe', host: 'api.stripe.com', mode: 'test' }
  const started = await egress.startBuildGate({ now: () => 0, sleep: async () => {} }, engine, {
    project: f.project,
    externalServices: [MAPS, stripe],
    buildHosts: [],
    fakedHosts: ['api.stripe.com'],
    network: `${f.project}_kovo-build`,
    net: { gate: '10.9.9.254' },
    deadline: 0,
  })
  assert.equal(started.kind, 'started')
  const config = runConfig(gateCalls.find(c => c[0] === 'run' && c.includes('-d')))
  assert.ok(config.allow.includes('maps.example.com'))
  assert.ok(
    !config.allow.includes('api.stripe.com'),
    'the faked host is blocked (and reported), never forwarded',
  )
  assert.ok(!config.resolve.includes('api.stripe.com'))
  assert.deepEqual(config.fakes, [], 'no fake runs while images build')
})

test('boot: a host both faked and listed in externalServices is refused before anything is built or started', async t => {
  for (const stripe of [
    { uses: ['checkout_sessions'], use: 'fake', decidedBy: 'kovo' },
    { uses: ['checkout_sessions'] },
  ]) {
    const manifest = {
      externalServices: [MAPS, { name: 'Stripe', host: 'api.stripe.com', mode: 'test' }],
      vendors: { stripe },
    }
    const f = fixture(t, { manifest })
    const engine = {
      kovoProject: 'kovo',
      docker: async args => assert.fail(`no docker ${args.join(' ')}`),
      compose: async args => assert.fail(`no compose ${args.join(' ')}`),
    }
    const result = await boot(f, engine)
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    assert.equal(result.stage, 'validate')
    assert.equal(result.fixBy, 'compose_file')
    assert.match(
      result.hint,
      /lists api\.stripe\.com under externalServices, but the lab fakes Stripe/,
    )
    assert.match(result.hint, /Remove api\.stripe\.com from externalServices/)
    assert.deepEqual(
      JSON.parse(readFileSync(join(f.repo, '.kovo', 'lab.json'), 'utf8')),
      manifest,
      'nothing is recorded from a contradictory lab file',
    )
  }
})

test('readyServices: a one-shot helper that exited 0 (kovo-trust) is done, one that failed is not', () => {
  assert.deepEqual(
    lab.readyServices([
      { service: 'kovo-trust', state: 'exited', health: '', exitCode: 0 },
      { service: 'migrate', state: 'exited', health: '', exitCode: 1 },
      { service: 'web', state: 'running', health: '', exitCode: null },
      { service: 'worker', state: 'running', health: 'unhealthy', exitCode: null },
    ]),
    [
      { name: 'kovo-trust', healthy: true },
      { name: 'migrate', healthy: false },
      { name: 'web', healthy: true },
      { name: 'worker', healthy: false },
    ],
  )
})

test('boot: a lab network that kept a route out (created before the gate) fails closed with a reboot fix', async t => {
  const f = fixture(t)
  const { engine, calls } = baseEngine(f)
  const result = await boot(
    f,
    withEgressFakes(engine, { internal: name => !name.endsWith('_default') }),
  )
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'start')
  assert.equal(result.fixBy, 'kovo')
  assert.match(result.hint, new RegExp(`${f.project}_default still have a direct route out`))
  assert.match(result.hint, /kovo lab down --json/)
  assert.ok(
    calls.some(c => c[0] === 'compose' && c.includes('down')),
    'the unsealed lab is torn down, never left running',
  )
})

test('boot: an invalid .kovo/lab.json is refused before anything is built or started', async t => {
  const f = fixture(t, {
    manifest: {
      externalServices: [{ name: 'Stripe', host: 'https://api.stripe.com/v1', mode: 'test' }],
    },
  })
  const { engine, calls } = baseEngine(f)
  const result = await boot(f, withEgressFakes(engine))
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'validate')
  assert.match(result.hint, /externalServices\[0\]\.host must be a bare host name/)
  assert.deepEqual(result.blockedHosts, [])
  assert.deepEqual(calls, [], 'no engine call')
})

test('boot: a lab file may not take the egress gate service name', async t => {
  const f = fixture(t, {
    services: {
      'kovo-egress': { image: 'x', networks: { default: null }, expose: ['3000'] },
      web: { image: 'y', networks: { default: null }, expose: ['3000'] },
    },
  })
  const { engine } = baseEngine(f)
  const result = await boot(f, withEgressFakes(engine))
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'validate')
  assert.match(result.hint, /uses the service name kovo-egress, which Kovo gives its egress gate/)
})

test('egressOverride escapes dollar signs so compose keeps Kovo-written values literal', () => {
  const model = {
    services: { web$x: { networks: { default: null } } },
    networks: { default: { name: 'p_default' } },
  }
  const text = egress.egressOverride(
    '{"services":{}}',
    model,
    [],
    {
      default: {
        subnet: '10.9.9.0/24',
        ipRange: '10.9.9.0/25',
        gateway: '10.9.9.1',
        gate: '10.9.9.254',
      },
    },
    { kind: 'off' },
  )
  const parsed = parseOverride(text)
  assert.match(parsed.services['kovo-egress'].environment.KOVO_EGRESS_GATE, /web\$\$x/)
})

test('boot: the builder is a pinned buildx docker-container builder on the sealed build network, looking names up at the gate, removed after the builds', async t => {
  const f = fixture(t)
  const { engine, calls, overrides } = baseEngine(f)
  const gateCalls = []
  const buildkitdConfigs = []
  const result = await boot(f, withEgressFakes(engine, { calls: gateCalls, buildkitdConfigs }))
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  const buildNet = `${f.project}_kovo-build`
  const builder = `${f.project}-build`
  const at = pred => gateCalls.findIndex(pred)
  const create = gateCalls[at(c => c[0] === 'network' && c[1] === 'create')]
  const flag = (args, name) => args[args.indexOf(name) + 1]
  assert.ok(create.includes('--internal'), 'the build network has no route out')
  assert.equal(create.at(-1), buildNet)
  const subnet = flag(create, '--subnet')
  const prefix = subnet.replace(/\.0\/24$/, '')
  assert.equal(flag(create, '--ip-range'), `${prefix}.0/25`)
  assert.equal(flag(create, '--gateway'), `${prefix}.1`)
  assert.ok(
    create.includes(`com.docker.compose.project=${f.project}`),
    'kovo lab down removes it with the lab',
  )

  const run = gateCalls[at(c => c[0] === 'run' && c.includes('-d'))]
  assert.equal(flag(run, '--ip'), `${prefix}.254`)
  assert.ok(run.includes('net.ipv4.ip_unprivileged_port_start=0'))
  const config = runConfig(run)
  assert.deepEqual(config.dns, [{ address: `${prefix}.254`, port: 53 }])
  assert.ok(
    config.resolve.includes('registry.npmjs.org') && config.resolve.includes('maps.example.com'),
  )
  assert.ok(config.resolve.includes('registry-1.docker.io'), 'base images pull through the gate')

  const buildx = gateCalls[at(c => c[0] === 'buildx' && c[1] === 'create')]
  const opts = buildx.flatMap((a, i) => (a === '--driver-opt' ? [buildx[i + 1]] : []))
  assert.equal(flag(buildx, '--name'), builder)
  assert.equal(flag(buildx, '--driver'), 'docker-container')
  assert.ok(opts.includes(`network=${buildNet}`))
  assert.ok(opts.includes('default-load=true'))
  assert.ok(
    opts.some(o => /^image=moby\/buildkit:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$/.test(o)),
    'BuildKit pinned by digest',
  )
  for (const v of ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'])
    assert.ok(
      opts.includes(`env.${v}=http://${prefix}.254:3128`),
      `BuildKit pulls through the gate (${v})`,
    )
  assert.ok(buildx.includes('--buildkitd-flags=--oci-worker-net=host'))
  // A private temp file, not /dev/stdin (Node hands stdin to the child as a socket on Linux; buildx cannot read it).
  const configPath = flag(buildx, '--buildkitd-config')
  assert.notEqual(configPath, '/dev/stdin')
  assert.ok(buildx.includes('--bootstrap'))
  assert.deepEqual(buildkitdConfigs, [
    { path: configPath, text: `[dns]\n  nameservers = ["${prefix}.254"]\n`, mode: 0o600 },
  ])
  assert.equal(existsSync(configPath), false, 'the config file is removed after buildx read it')
  assert.equal(existsSync(dirname(configPath)), false)

  // Order: network, gate, builder, builds, then the builder (cache kept), the gate and the network go.
  const gateConnect = at(c => c.join(' ') === 'network connect bridge egressbuild0001')
  assert.ok(
    at(c => c[1] === 'create' && c[0] === 'network') < at(c => c[0] === 'run' && c.includes('-d')),
  )
  assert.ok(
    gateConnect > at(c => c[0] === 'run' && c.includes('-d')),
    'the gate gets its route out',
  )
  assert.ok(gateConnect < at(c => c[0] === 'buildx' && c[1] === 'create'))
  const removedBuilder = gateCalls.findLastIndex(
    c => c.join(' ') === `buildx rm --keep-state ${builder}`,
  )
  const removedNet = gateCalls.findLastIndex(c => c.join(' ') === `network rm ${buildNet}`)
  assert.ok(removedBuilder > at(c => c[0] === 'buildx' && c[1] === 'create'))
  assert.ok(removedNet > removedBuilder)
  assert.ok(calls.some(c => c[0] === 'compose' && c.includes('build') && c.includes(builder)))
  // The lab networks' subnets differ from the build network's.
  const labSubnets = Object.values(parseOverride(overrides.at(-1)).networks).map(
    n => n?.ipam?.config?.[0]?.subnet,
  )
  assert.equal(labSubnets.filter(Boolean).length, 2)
  assert.ok(!labSubnets.includes(subnet))
})

test('boot: when buildx cannot set up the sealed builder, the boot fails with a clear message and never builds with open access', async t => {
  const f = fixture(t)
  const { engine, calls } = baseEngine(f)
  const gateCalls = []
  const buildkitdConfigs = []
  const result = await boot(
    f,
    withEgressFakes(engine, {
      calls: gateCalls,
      buildx: { code: 1, stdout: '', stderr: 'ERROR: unknown flag: --buildkitd-config\n' },
      buildkitdConfigs,
    }),
  )
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'build')
  assert.equal(result.fixBy, 'kovo')
  assert.match(
    result.hint,
    /could not set up its lab builder \(`docker buildx create`\): ERROR: unknown flag: --buildkitd-config\./,
  )
  assert.doesNotMatch(
    result.hint,
    /install/i,
    'buildx is installed, so nobody is told to install it',
  )
  assert.deepEqual(result.services, [
    { name: 'kovo-builder', healthy: false, logTail: ['ERROR: unknown flag: --buildkitd-config'] },
  ])
  assert.match(result.hint, /never with open network access/)
  assert.doesNotMatch(
    result.hint,
    /update Docker buildx/,
    'buildx is not blamed for every setup failure',
  )
  assert.equal(
    existsSync(buildkitdConfigs[0].path),
    false,
    'the config file is removed on failure too',
  )
  assert.ok(!calls.some(c => c[0] === 'compose' && c.includes('build')), 'nothing was built')
  assert.ok(!calls.some(c => c[0] === 'compose' && c.includes('up')), 'nothing was started')
  const tail = gateCalls.map(c => c.join(' ')).slice(-3)
  assert.equal(tail.at(-1), `network rm ${f.project}_kovo-build`, 'the build network is removed')
  assert.ok(tail.includes('rm -f egressbuild0001'), 'the build gate is removed')
})

test('lab down removes the lab builder and its cache volume with the lab', async t => {
  const f = fixture(t)
  const calls = []
  const engine = {
    kovoProject: 'kovo',
    compose: async () => assert.fail('no compose'),
    docker: async args => {
      calls.push(args.join(' '))
      return ok('')
    },
  }
  const result = await lab.labDown(engine, f.home, f.project)
  assert.equal(result.kind, 'down', JSON.stringify(result))
  assert.ok(calls.includes(`buildx rm ${f.project}-build`))
  assert.ok(calls.includes(`volume rm -f buildx_buildkit_${f.project}-build0_state`))
  assert.ok(calls.includes(`ps -aq --filter label=sh.kovo.lab-build=${f.project}`))
})

test("lab down removes the volume a recreated database container mounts, the lab's labelled volumes and its CA, nothing else", async t => {
  const f = fixture(t)
  const caDir = join(f.home, 'labs', `${f.project}.ca`)
  const otherCa = join(f.home, 'labs', 'kovo-lab-other-00000000.ca')
  for (const dir of [caDir, otherCa]) {
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'ca-key.pem'), 'key')
  }
  const calls = []
  const filter = `label=com.docker.compose.project=${f.project}`
  const engine = {
    kovoProject: 'kovo',
    compose: async () => assert.fail('no compose'),
    docker: async args => {
      const cmd = args.join(' ')
      calls.push(cmd)
      if (cmd === `ps -aq --filter ${filter}`) return ok('db1\nweb1\n')
      if (cmd === 'inspect --format {{json .Mounts}} db1 web1')
        return ok(
          // The recreated db mounts its first container's anonymous volume by name; web borrows an external volume.
          `${JSON.stringify([
            { Type: 'volume', Name: 'a1b2anon' },
            { Type: 'volume', Name: `${f.project}_pgdata` },
          ])}\n` +
            `${JSON.stringify([
              { Type: 'volume', Name: 'shared-uploads' },
              { Type: 'bind', Source: '/src' },
            ])}\n`,
        )
      if (cmd === `volume ls -q --filter ${filter}`) return ok(`${f.project}_pgdata\n`)
      if (cmd === 'volume ls -q --filter dangling=true --filter label=com.docker.volume.anonymous')
        return ok('a1b2anon\nsomeone-elses-anon\n')
      return ok('')
    },
  }
  const result = await lab.labDown(engine, f.home, f.project)
  assert.equal(result.kind, 'down', JSON.stringify(result))
  const mountsAt = calls.indexOf('inspect --format {{json .Mounts}} db1 web1')
  const rmAt = calls.indexOf('rm -f -v db1 web1')
  assert.ok(mountsAt !== -1 && mountsAt < rmAt, 'mounts are read before the containers go')
  assert.deepEqual(
    calls.filter(c => c.startsWith('volume rm -f ') && !c.includes('buildx_buildkit')),
    [`volume rm -f a1b2anon ${f.project}_pgdata`],
    "an external or another lab's volume is kept",
  )
  assert.equal(existsSync(caDir), false, 'the lab CA and its private key are deleted')
  assert.equal(existsSync(otherCa), true, "another lab's CA stays")
})

test("lab down fails closed when it cannot read the lab containers' mounts", async t => {
  const f = fixture(t)
  const calls = []
  const engine = {
    kovoProject: 'kovo',
    compose: async () => assert.fail('no compose'),
    docker: async args => {
      const cmd = args.join(' ')
      calls.push(cmd)
      if (cmd.startsWith('ps -aq --filter label=com.docker.compose.project=')) return ok('db1\n')
      if (cmd.startsWith('inspect --format {{json .Mounts}}'))
        return { code: 1, stdout: '', stderr: 'Error: no such object: db1\n' }
      return ok('')
    },
  }
  const result = await lab.labDown(engine, f.home, f.project)
  assert.equal(result.kind, 'failed')
  assert.match(
    result.reason,
    /could not read the lab's container mounts: Error: no such object: db1/i,
  )
  assert.ok(!calls.includes('rm -f -v db1'), 'nothing is removed before the volumes are known')
})

test('boot: a lab network may not set its own subnet, which Kovo fixes for the egress gate', async t => {
  const f = fixture(t)
  f.model.networks.internal.ipam = { config: [{ subnet: '172.30.0.0/16' }] }
  const { engine } = baseEngine(f)
  const result = await boot(f, withEgressFakes(engine))
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'validate')
  assert.match(result.hint, /networks\.internal\.ipam\) sets its own subnet/)
})

test('boot: an empty ipam (Compose normalizes every network with `ipam: {}`) is not a user-set subnet', async t => {
  const f = fixture(t)
  f.model.networks.default.ipam = {}
  f.model.networks.internal.ipam = { config: [] }
  const { engine } = baseEngine(f)
  const result = await boot(f, withEgressFakes(engine))
  assert.equal(result.kind, 'ready', JSON.stringify(result))
})

test('boot: a lab file may not take the lab CA service or volume names', async t => {
  for (const [take, refusal] of [
    [
      f => (f.model.services['kovo-trust'] = { image: 'x', networks: { default: null } }),
      /uses the service name kovo-trust,/,
    ],
    [f => (f.model.volumes = { 'kovo-trust-web': {} }), /uses the volume name kovo-trust-web,/],
  ]) {
    const f = fixture(t)
    take(f)
    const { engine } = baseEngine(f)
    const result = await boot(f, withEgressFakes(engine))
    assert.equal(result.kind, 'failed')
    assert.equal(result.stage, 'validate')
    assert.match(result.hint, refusal)
  }
})
