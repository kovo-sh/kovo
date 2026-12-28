/**
 * Transparent mode: when a lab fakes a vendor, the app keeps calling the vendor's real API host and reaches Kovo's fake.
 * The lab's egress gate resolves the faked host names to itself and sends their TLS to the Emulate sidecar's HTTPS front,
 * which serves a leaf from a per-lab CA (`packages/cli/src/lab-ca.mjs`) and routes by SNI to the right fake; lab app
 * services trust that CA, Kovo's own containers do not. The gate, the HTTPS front and the per-service proxies run for
 * real on 127.0.0.1 with fake upstreams standing in for Emulate; the boot runs against a fake engine in temp dirs (no
 * Docker, no outside network, no real home dir).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createPrivateKey, X509Certificate } from 'node:crypto'
import dgram from 'node:dgram'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import tls from 'node:tls'
import { pathToFileURL } from 'node:url'
import { listenDisposable } from './helpers/disposable.ts'
import { blockedLine, withEgressFakes } from './helpers/lab-egress-engine.ts'

const ROOT = resolve(import.meta.dirname, '..')
const CLI = join(ROOT, 'packages', 'cli')
const load = rel => import(pathToFileURL(join(CLI, rel)).href)
const ca = await load('src/lab-ca.mjs')
const vendors = await load('src/lab-vendors.mjs')
const lab = await load('src/lab-boot.mjs')
const gate = await load('assets/lab-egress/gate.mjs')
const front = await load('assets/emulate-compat/https-front.mjs')
const { createProxy } = await load('assets/emulate-compat/proxy.mjs')

const PROJECT_ID = '00000000-0000-4000-8000-0000000000ca'
const KOVO_ID = 'kovo000000ca'
const EMULATE_ID = 'emu0000000ca'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const SEED = {
  github: { port: 4001, baseUrl: 'http://emulate:4001', strict_scopes: true },
  stripe: {
    port: 4009,
    baseUrl: 'http://emulate:4009',
    strict_scopes: true,
    api_keys: ['sk_test_emulated'],
  },
}
const STRIPE_ROUTE = {
  host: 'api.stripe.com',
  vendor: 'stripe',
  label: 'Stripe',
  composeService: 'emulate',
}
/** Every host the Stripe fake serves: the API, and the hosted Checkout and portal pages a session's `url` opens. */
const STRIPE_HOSTS = ['api.stripe.com', 'checkout.stripe.com', 'billing.stripe.com']
const GITHUB_ROUTE = {
  host: 'api.github.com',
  vendor: 'github',
  label: 'GitHub',
  composeService: 'emulate',
}

function tempDir(t, prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Every file under `dir`, relative. */
const filesUnder = dir =>
  readdirSync(dir, { recursive: true, encoding: 'utf8' }).filter(rel =>
    statSync(join(dir, rel)).isFile(),
  )

/** A fake Emulate service on loopback answering `<name> <path>`; `hits` records each request. */
async function fakeEmulate(t, name) {
  const hits = []
  const listener = await listenDisposable(
    t,
    (req, res) => {
      hits.push(req.url)
      res.end(`${name} ${req.url}`)
    },
    { host: '127.0.0.1' },
  )
  return { port: listener.port, hits }
}

/** The layer's proxies for github and stripe (no fixes) in front of fake Emulate services, and its HTTPS front. */
async function layerFront(t, tlsConfig) {
  const github = await fakeEmulate(t, 'github')
  const stripe = await fakeEmulate(t, 'stripe')
  const proxies = new Map()
  for (const [service, upstream] of [
    ['github', github],
    ['stripe', stripe],
  ]) {
    const proxy = createProxy({ service, upstreamPort: upstream.port, fixes: [], log: () => {} })
    t.after(() => {
      proxy.closeAllConnections()
      return new Promise(done => proxy.close(done))
    })
    proxies.set(service, proxy)
  }
  const logs = []
  const owners = await front.serviceHosts(['github', 'stripe'], {})
  const started = await front.startHttpsFront({
    config: tlsConfig,
    proxies,
    owners,
    seedPorts: [4001, 4009],
    host: '127.0.0.1',
    log: line => logs.push(line),
  })
  t.after(() => started.close())
  return { port: started.server.address().port, github, stripe, logs }
}

/** GET `path` over HTTPS to `port` on loopback, naming `servername` and trusting only `caPem`. */
function httpsGet(port, servername, caPem, path) {
  return new Promise((done, fail) => {
    const req = https.request({
      host: '127.0.0.1',
      port,
      servername,
      ca: caPem,
      path,
      headers: { host: servername },
      agent: false,
    })
    req.on('response', res => {
      let body = ''
      res.on('data', chunk => (body += chunk))
      res.on('end', () => done({ status: res.statusCode, body }))
    })
    req.on('error', fail)
    req.end()
  })
}

/** A TLS connection naming `servername` (any certificate accepted): resolves `closed` once the server hangs up. */
function tlsClosed(port, servername) {
  return new Promise(done => {
    const socket = tls.connect({
      host: '127.0.0.1',
      port,
      rejectUnauthorized: false,
      ...(servername ? { servername } : {}),
    })
    socket.on('secureConnect', () => socket.write('GET / HTTP/1.1\r\nhost: x\r\n\r\n'))
    socket.on('data', () => done('answered'))
    socket.on('error', () => done('closed'))
    socket.on('close', () => done('closed'))
  })
}

test('the lab CA and its leaves are X.509 v3 certificates a TLS client trusting only the lab CA accepts', () => {
  const now = Date.now()
  const root = ca.createLabCa('kovo-lab-shop', now)
  const caCert = new X509Certificate(root.cert)
  assert.equal(caCert.ca, true)
  assert.equal(caCert.checkIssued(caCert), true, 'self-signed')
  assert.match(caCert.subject, /CN=Kovo lab CA kovo-lab-shop/)
  assert.match(root.key, /^-----BEGIN PRIVATE KEY-----\n/)

  const leaf = ca.issueLeaf(root, ['api.github.com', 'api.stripe.com'], now)
  const cert = new X509Certificate(leaf.cert)
  assert.equal(cert.ca, false)
  assert.equal(cert.verify(caCert.publicKey), true, 'signed by the lab CA')
  assert.equal(cert.checkIssued(caCert), true)
  assert.equal(cert.subjectAltName, 'DNS:api.github.com, DNS:api.stripe.com')
  assert.equal(cert.checkHost('api.stripe.com'), 'api.stripe.com')
  assert.equal(cert.checkHost('stripe.com'), undefined)
  assert.ok(Date.parse(cert.validFrom) <= now && Date.parse(cert.validTo) > now)
  assert.equal(cert.checkPrivateKey(createPrivateKey(leaf.key)), true)
  assert.throws(() => ca.issueLeaf(root, [], now), /at least one host/)
})

test('planTransparentMode keeps the CA key (mode 600) and leaves under the Kovo home, reuses them, and reissues a leaf when its hosts change', t => {
  const user = tempDir(t, 'kovo-lab-ca-')
  const home = join(user, '.kovo-home')
  const now = Date.now()
  assert.deepEqual(ca.planTransparentMode(home, 'kovo-lab-shop', [], now), { kind: 'off' })
  assert.equal(existsSync(home), false, 'no faked host: no CA is created')

  const first = ca.planTransparentMode(home, 'kovo-lab-shop', [STRIPE_ROUTE], now)
  assert.equal(first.kind, 'on')
  const dir = join(home, 'labs', 'kovo-lab-shop.ca')
  assert.equal(statSync(join(dir, 'ca-key.pem')).mode & 0o777, 0o600)
  assert.equal(statSync(join(dir, 'leaf-emulate.pem')).mode & 0o777, 0o600)
  assert.equal(statSync(dir).mode & 0o077, 0, 'the CA folder is private to the user')
  assert.deepEqual(
    first.leaves.map(l => [l.composeService, l.hosts]),
    [['emulate', ['api.stripe.com']]],
  )
  assert.ok(first.bundlePem.endsWith(first.caPem), 'the bundle ends with the lab CA')
  assert.ok(
    first.bundlePem.split('BEGIN CERTIFICATE').length > 50,
    'and carries the public roots before it',
  )

  const again = ca.planTransparentMode(home, 'kovo-lab-shop', [STRIPE_ROUTE], now + 1000)
  assert.equal(again.caPem, first.caPem)
  assert.deepEqual(again.leaves, first.leaves, 'a reboot hands compose the same files')

  const wider = ca.planTransparentMode(home, 'kovo-lab-shop', [STRIPE_ROUTE, GITHUB_ROUTE], now)
  assert.equal(wider.caPem, first.caPem, 'the CA is kept')
  assert.notEqual(
    wider.leaves[0].cert,
    first.leaves[0].cert,
    'the leaf is reissued for the new host set',
  )
  assert.equal(
    new X509Certificate(wider.leaves[0].cert).subjectAltName,
    'DNS:api.github.com, DNS:api.stripe.com',
  )
})

test('the HTTPS front terminates TLS for faked hosts and routes each by SNI to its own fake; any other name is closed', async t => {
  const home = join(tempDir(t, 'kovo-lab-front-'), '.kovo-home')
  const plan = ca.planTransparentMode(
    home,
    'kovo-lab-shop',
    [STRIPE_ROUTE, GITHUB_ROUTE],
    Date.now(),
  )
  const [leaf] = plan.leaves
  const f = await layerFront(t, { port: 0, hosts: leaf.hosts, cert: leaf.cert, key: leaf.key })

  assert.deepEqual(await httpsGet(f.port, 'api.stripe.com', plan.caPem, '/v1/customers'), {
    status: 200,
    body: 'stripe /v1/customers',
  })
  assert.deepEqual(await httpsGet(f.port, 'API.GitHub.com', plan.caPem, '/user'), {
    status: 200,
    body: 'github /user',
  })
  assert.deepEqual(f.stripe.hits, ['/v1/customers'])
  assert.deepEqual(f.github.hits, ['/user'])

  assert.equal(await tlsClosed(f.port, 'evil.example'), 'closed')
  assert.equal(await tlsClosed(f.port, null), 'closed')
  assert.deepEqual(
    [f.stripe.hits.length, f.github.hits.length],
    [1, 1],
    'nothing else reached a fake',
  )
  assert.ok(f.logs.some(l => l.includes('https=refused sni="evil.example"')))
  // A client that does not trust the lab CA (Kovo's own server and browser) refuses the fake.
  await assert.rejects(
    httpsGet(f.port, 'api.stripe.com', undefined, '/v1/customers'),
    /self-signed|unable to (get|verify)/,
  )
})

test('the HTTPS front refuses a host no running service fakes, and a port that is also a seed port', async t => {
  const home = join(tempDir(t, 'kovo-lab-front-bad-'), '.kovo-home')
  const plan = ca.planTransparentMode(home, 'kovo-lab-shop', [STRIPE_ROUTE], Date.now())
  const { cert, key } = plan.leaves[0]
  // Never listened: the front refuses before it would hand this proxy a connection.
  const proxies = new Map([
    ['github', createProxy({ service: 'github', upstreamPort: 1, fixes: [], log: () => {} })],
  ])
  const owners = await front.serviceHosts(['github'], {})
  const start = config =>
    front.startHttpsFront({
      config,
      proxies,
      owners,
      seedPorts: [4001],
      host: '127.0.0.1',
      log: () => {},
    })
  await assert.rejects(
    start({ port: 0, hosts: ['api.stripe.com'], cert, key }),
    /no running service fakes api\.stripe\.com/,
  )
  await assert.rejects(
    start({ port: 4001, hosts: ['api.github.com'], cert, key }),
    /also a seed port/,
  )
})

// --- The boot: a lab faking Stripe, with GitHub in test mode, run against a fake engine.

function bootFixture(t) {
  const user = tempDir(t, 'kovo-lab-transparent-')
  const repo = join(user, 'shop')
  mkdirSync(join(repo, '.kovo', 'emulate'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    build: ..\n')
  writeFileSync(join(repo, '.kovo', 'emulate.config.json'), JSON.stringify(SEED))
  const manifest = {
    vendors: {
      stripe: { uses: ['checkout_sessions'] },
      github: { uses: ['repos'], use: 'test', decidedBy: 'user', accepted: [] },
    },
    externalServices: [{ name: 'GitHub', host: 'api.github.com', mode: 'test' }],
  }
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  const project = lab.labProjectName(repo)
  const seedMount = {
    type: 'bind',
    source: join(repo, '.kovo', 'emulate.config.json'),
    target: '/cfg/seed.json',
    read_only: true,
  }
  const model = {
    name: project,
    services: {
      web: {
        build: { context: repo },
        expose: ['3000'],
        networks: { default: null },
        read_only: true,
      },
      emulate: {
        build: { context: join(repo, '.kovo', 'emulate') },
        command: [
          'start',
          '--host',
          '0.0.0.0',
          '--seed',
          '/cfg/seed.json',
          '--service',
          'github,stripe',
        ],
        networks: { default: null },
        volumes: [seedMount],
      },
    },
    networks: { default: { name: `${project}_default` } },
  }
  return { user, repo, home: join(user, '.kovo-home'), project, model }
}

function bootEngine(f, { build = ok(), egress = {} } = {}) {
  const overrides = []
  const engine = {
    kovoProject: 'kovo',
    compose: async (args, options) => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (args.includes('-') && rest[0] === 'up') overrides.push(options?.input?.toString() ?? '')
      if (rest[0] === 'config') return ok(JSON.stringify(f.model))
      if (rest[0] === 'build') return build
      if (rest[0] === 'up') return ok()
      if (rest[0] === 'ps')
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      if (rest[0] === 'logs') return ok('log\n')
      return assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter') && cmd.endsWith('service=emulate'))
        return ok(`${EMULATE_ID}\n`)
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`)
        return ok('{}\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${EMULATE_ID}`)
        return ok(JSON.stringify({ [`${f.project}_default`]: { IPAddress: '172.30.0.5' } }))
      // Every Emulate service refuses the bogus credential.
      if (args[0] === 'exec' && args[2] === 'node' && args[5]?.startsWith('http://172.30.0.5:'))
        return ok(`${JSON.stringify({ status: 401, ok: null, error: null })}\n`)
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      if (['network', 'cp', 'exec', 'volume'].includes(args[0])) return ok()
      if (cmd.startsWith('ps -aq --filter label=com.docker.compose.project=')) return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
  return { engine: withEgressFakes(engine, egress), overrides }
}

function boot(f, engine) {
  return lab.labBoot(
    {
      cwd: f.repo,
      now: () => Date.now(),
      sleep: async () => {},
      runner: async () => assert.fail('no git'),
    },
    {
      repo: f.repo,
      labSource: async () => ({ kind: 'host', path: f.repo }),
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

/**
 * Run the `kovo-trust` service's copy script for real, with its config and volume paths moved under a temp dir. Returns
 * a function that runs it once and lists each volume's files (each checked read-only and equal to its config).
 */
function runTrustCopy(t, override) {
  const root = tempDir(t, 'kovo-trust-')
  const svc = override.services['kovo-trust']
  const at = path => join(root, path)
  for (const { source, target } of svc.configs) {
    mkdirSync(dirname(at(target)), { recursive: true })
    writeFileSync(at(target), override.configs[source].content, { mode: 0o444 })
  }
  for (const v of svc.volumes) mkdirSync(at(v.target), { recursive: true })
  const copies = JSON.parse(svc.environment.KOVO_TRUST_COPY).map(pair => pair.map(at))
  const split = JSON.parse(svc.environment.KOVO_TRUST_SPLIT)
  const splitAt = { ...split, from: at(split.from), dirs: split.dirs.map(at) }
  return () => {
    const res = spawnSync(process.execPath, svc.entrypoint.slice(1), {
      env: { KOVO_TRUST_COPY: JSON.stringify(copies), KOVO_TRUST_SPLIT: JSON.stringify(splitAt) },
      encoding: 'utf8',
    })
    assert.equal(res.status, 0, res.stderr)
    for (const [from, to] of copies) {
      assert.equal(readFileSync(to, 'utf8'), readFileSync(from, 'utf8'))
      assert.equal(statSync(to).mode & 0o777, 0o444)
    }
    return Object.fromEntries(svc.volumes.map(v => [v.source, readdirSync(at(v.target)).sort()]))
  }
}

/** The compose override as data (`!reset []` / `!override [...]` read back as plain values). */
const parseOverride = text =>
  JSON.parse(text.replaceAll('!reset []', '"RESET"').replace(/!override (\[[^\]]*\])/g, '$1'))

/** One DNS question for an A record, as a resolver sends it. */
function dnsQuery(name) {
  const header = Buffer.from([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
  const labels = name.split('.').map(l => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]))
  return Buffer.concat([header, ...labels, Buffer.from([0, 0, 1, 0, 1])])
}

/** Ask the gate's UDP name server; rcode and the A record's address (null when none). */
function askDns(port, name) {
  return new Promise((done, fail) => {
    const socket = dgram.createSocket('udp4')
    socket.on('message', reply => {
      socket.close()
      const answers = reply.readUInt16BE(6)
      done({
        rcode: reply[3] & 0x0f,
        address: answers > 0 ? [...reply.subarray(-4)].join('.') : null,
      })
    })
    socket.on('error', fail)
    socket.send(dnsQuery(name), port, '127.0.0.1')
  })
}

/** CONNECT through the gate's proxy, then HTTPS inside the tunnel. */
function viaConnect(proxyPort, target, servername, caPem, path) {
  return new Promise((done, fail) => {
    const req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: target,
    })
    req.on('connect', (res, socket) => {
      if (res.statusCode !== 200) return done({ status: res.statusCode, body: '' })
      const inner = https.request({
        socket,
        servername,
        ca: caPem,
        path,
        headers: { host: servername },
        agent: false,
      })
      inner.on('response', answer => {
        let body = ''
        answer.on('data', chunk => (body += chunk))
        answer.on('end', () => done({ status: answer.statusCode, body }))
      })
      inner.on('error', fail)
      inner.end()
    })
    req.on('error', fail)
    req.end()
  })
}

/** The status line the gate's proxy answers to a CONNECT. */
function connectStatus(proxyPort, authority) {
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

test('boot: the faked vendor host resolves to the gate and reaches the fake over lab-CA HTTPS; a test-mode host passes through; an unlisted one is NXDOMAIN', async t => {
  const f = bootFixture(t)
  const { engine, overrides } = bootEngine(f)
  const result = await boot(f, engine)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  const stripe = result.vendors.find(v => v.vendor === 'stripe')
  assert.deepEqual(
    stripe.routes,
    STRIPE_HOSTS.map(host => `${host} -> Kovo fake Stripe`),
  )
  assert.deepEqual(result.vendors.find(v => v.vendor === 'github').routes, [])
  assert.deepEqual(
    result.externalServices.map(s => s.host),
    ['api.github.com'],
    'the lab reaches only the test-mode host; a faked one is never an external service',
  )

  const override = parseOverride(overrides.at(-1))
  const config = JSON.parse(override.services['kovo-egress'].environment.KOVO_EGRESS_GATE)
  assert.deepEqual(
    config.fakes,
    STRIPE_HOSTS.map(name => ({ name, host: 'emulate', port: 9443 })),
  )
  assert.ok(config.resolve.includes('api.stripe.com') && config.resolve.includes('api.github.com'))
  assert.ok(
    !config.allow.includes('api.stripe.com'),
    'a faked host is never forwarded to the real vendor',
  )
  assert.ok(
    config.allow.includes('api.github.com'),
    'a test-mode host is forwarded to the real vendor',
  )

  // App services trust the lab CA: a read-only volume at /etc/kovo that the one-shot kovo-trust service filled, so a
  // `read_only: true` service (web) works too (compose cannot copy `configs` into one). Kovo's egress gate does not.
  for (const name of ['web', 'emulate']) {
    const svc = override.services[name]
    assert.equal(svc.environment.NODE_EXTRA_CA_CERTS, '/etc/kovo/lab-ca.pem', name)
    for (const v of ['REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE'])
      assert.equal(svc.environment[v], '/etc/kovo/ca-bundle.pem', `${name} ${v}`)
    assert.equal(svc.environment.SSL_CERT_DIR, '/etc/kovo/certs', name)
    assert.equal(svc.configs, undefined, `${name} gets no configs`)
    const volume = name === 'emulate' ? 'kovo-trust-emulate' : 'kovo-trust'
    // The sidecar's other volume keeps its data while the lab is stopped.
    const data = {
      type: 'volume',
      source: 'kovo-stand-in-data-emulate',
      target: '/var/lib/kovo-compat',
    }
    assert.deepEqual(svc.volumes, [
      ...(name === 'emulate' ? [data] : []),
      { type: 'volume', source: volume, target: '/etc/kovo', read_only: true },
    ])
    assert.deepEqual(svc.depends_on, {
      'kovo-egress': { condition: 'service_healthy' },
      'kovo-ext': { condition: 'service_healthy' },
      'kovo-trust': { condition: 'service_completed_successfully' },
    })
  }
  const trust = override.services['kovo-trust']
  assert.equal(trust.read_only, undefined, 'compose copies its configs, so its root is writable')
  assert.equal(trust.network_mode, 'none')
  assert.deepEqual(trust.cap_drop, ['ALL'])
  assert.equal(trust.image, override.services['kovo-egress'].image)
  assert.deepEqual(Object.keys(override.volumes).sort(), [
    'kovo-ext-data',
    'kovo-stand-in-data-emulate',
    'kovo-trust',
    'kovo-trust-emulate',
  ])
  // The real copy script, on temp dirs standing in for its mounts: each volume holds exactly its files (only the
  // sidecar's holds its leaf key), read-only; a second run (a reboot) replaces them.
  const delivered = runTrustCopy(t, override)
  assert.deepEqual(delivered(), {
    'kovo-trust': ['ca-bundle.pem', 'certs', 'lab-ca.pem'],
    'kovo-trust-emulate': ['ca-bundle.pem', 'certs', 'fake-tls.json', 'lab-ca.pem'],
  })
  assert.deepEqual(delivered(), {
    'kovo-trust': ['ca-bundle.pem', 'certs', 'lab-ca.pem'],
    'kovo-trust-emulate': ['ca-bundle.pem', 'certs', 'fake-tls.json', 'lab-ca.pem'],
  })
  assert.equal(
    override.services.web.environment.KOVO_COMPAT_TLS,
    undefined,
    'only the sidecar gets the leaf',
  )
  assert.equal(override.services.emulate.environment.KOVO_COMPAT_TLS, '/etc/kovo/fake-tls.json')
  const gateSvc = override.services['kovo-egress']
  assert.equal(gateSvc.configs, undefined)
  assert.equal(gateSvc.environment.NODE_EXTRA_CA_CERTS, undefined)
  const caPem = override.configs['kovo-lab-ca'].content
  const tlsFile = JSON.parse(override.configs['kovo-fake-tls-emulate'].content)
  assert.deepEqual([tlsFile.port, tlsFile.hosts], [9443, [...STRIPE_HOSTS].sort()])

  // The real gate (on loopback) with this config, and the real HTTPS front with the sidecar's TLS file.
  const layer = await layerFront(t, { ...tlsFile, port: 0 })
  const lines = []
  const started = await gate.startGate(
    {
      ...config,
      port: 0,
      relays: [],
      dns: [{ address: '127.0.0.1', port: 0 }],
      tls: { port: 0, upstreamPort: 443 },
      http: null,
      fakes: config.fakes.map(fake => ({ ...fake, host: '127.0.0.1', port: layer.port })),
    },
    line => lines.push(JSON.parse(line)),
  )
  // The gate's close finishes only once every forwarded connection closed after its upstream did (no lingering socket).
  t.after(() => started.close())
  const dnsPort = started.dns[0].udp.address().port
  assert.deepEqual(await askDns(dnsPort, 'api.stripe.com'), { rcode: 0, address: '127.0.0.1' })
  assert.deepEqual(await askDns(dnsPort, 'api.github.com'), { rcode: 0, address: '127.0.0.1' })
  assert.deepEqual(await askDns(dnsPort, 'slack.com'), { rcode: 3, address: null })
  assert.deepEqual(
    lines.filter(l => l.kovoEgress === 'blocked').map(l => [l.host, l.via]),
    [['slack.com', 'dns']],
  )

  // An SDK with its own agent: TLS to the address the name resolved to, SNI api.stripe.com.
  const tlsPort = started.tlsForward.address().port
  assert.deepEqual(await httpsGet(tlsPort, 'api.stripe.com', caPem, '/v1/customers'), {
    status: 200,
    body: 'stripe /v1/customers',
  })
  // A proxy-honouring client: CONNECT api.stripe.com:443 goes to the same fake.
  const proxyPort = started.proxy.address().port
  assert.deepEqual(
    await viaConnect(proxyPort, 'api.stripe.com:443', 'api.stripe.com', caPem, '/v1/charges'),
    {
      status: 200,
      body: 'stripe /v1/charges',
    },
  )
  // A browser following a Checkout session's `url` (https://checkout.stripe.com/...) reaches the same fake.
  assert.deepEqual(await askDns(dnsPort, 'checkout.stripe.com'), { rcode: 0, address: '127.0.0.1' })
  assert.deepEqual(await httpsGet(tlsPort, 'checkout.stripe.com', caPem, '/checkout/cs_1'), {
    status: 200,
    body: 'stripe /checkout/cs_1',
  })
  assert.deepEqual(layer.stripe.hits, ['/v1/customers', '/v1/charges', '/checkout/cs_1'])
  // Only TLS on 443 is the fake's route: a CONNECT to another port of a faked host is refused and reported.
  assert.equal(await connectStatus(proxyPort, 'api.stripe.com:80'), 'HTTP/1.1 403 Forbidden')
  assert.deepEqual(lines.filter(l => l.kovoEgress === 'blocked').at(-1), {
    kovoEgress: 'blocked',
    phase: 'runtime',
    host: 'api.stripe.com',
    via: 'proxy',
  })
})

test('boot: the build gate blocks the faked vendor host, and a build failing only on it points to the guide on build-time vendor calls', async t => {
  const f = bootFixture(t)
  const calls = []
  const { engine } = bootEngine(f, {
    build: {
      code: 1,
      stdout: '',
      stderr: 'Error: fetch failed (getaddrinfo ENOTFOUND api.stripe.com)\n',
    },
    egress: { calls, buildLog: blockedLine('build', 'api.stripe.com', 'dns') },
  })
  const result = await boot(f, engine)
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.equal(result.stage, 'build')
  assert.equal(result.fixBy, 'compose_file')
  assert.match(result.hint, /blocked api\.stripe\.com: the build calls Stripe, which the lab fakes/)
  assert.match(result.hint, /"Faked vendor hosts \(transparent mode\)" section/)
  assert.doesNotMatch(result.hint, /using the log tail/, 'not the generic lab-file hint')
  assert.deepEqual(result.blockedHosts, [
    { host: 'api.stripe.com', count: 1, phases: ['build'], via: ['dns'] },
  ])
  const run = calls.find(c => c[0] === 'run' && c.includes('-d'))
  const config = JSON.parse(run[run.indexOf('-e') + 1].replace(/^KOVO_EGRESS_GATE=/, ''))
  assert.ok(!config.allow.includes('api.stripe.com'), 'the build never forwards the faked host')
  assert.ok(config.allow.includes('api.github.com'), 'a test-mode host is allowed while building')
})

test('boot: the lab CA and every leaf key stay under the Kovo home, never in the repo, and a reboot reuses them', async t => {
  const f = bootFixture(t)
  const first = bootEngine(f)
  assert.equal((await boot(f, first.engine)).kind, 'ready')
  for (const rel of filesUnder(f.repo)) {
    const text = readFileSync(join(f.repo, rel), 'utf8')
    assert.ok(
      !text.includes('PRIVATE KEY') && !text.includes('BEGIN CERTIFICATE'),
      `${rel} holds no key or certificate`,
    )
  }
  const dir = join(f.home, 'labs', `${f.project}.ca`)
  assert.deepEqual(readdirSync(dir).sort(), ['ca-key.pem', 'ca.pem', 'leaf-emulate.pem'])
  assert.equal(statSync(join(dir, 'ca-key.pem')).mode & 0o777, 0o600)
  // The CA private key never leaves the Kovo home: not even the compose override carries it.
  const caKey = readFileSync(join(dir, 'ca-key.pem'), 'utf8')
    .trim()
    .split('\n')
    .slice(1, -1)
    .join('')
  assert.ok(!first.overrides.at(-1).replaceAll('\\n', '').includes(caKey))

  const second = bootEngine(f)
  assert.equal((await boot(f, second.engine)).kind, 'ready')
  const configs = text => parseOverride(text).configs
  assert.deepEqual(configs(second.overrides.at(-1)), configs(first.overrides.at(-1)))
})

test('a vendor faked by a sidecar becomes one route per host in its service file; test and off vendors route nothing', async () => {
  const report = (vendor, use) => ({
    vendor,
    use,
    decidedBy: 'kovo',
    untested: [],
    note: '',
    routes: [],
  })
  const routes = await vendors.fakeVendorRoutes(
    ROOT,
    [report('stripe', 'fake'), report('github', 'test'), report('slack', 'off')],
    [
      { service: 'stripe', composeService: 'emulate' },
      { service: 'github', composeService: 'emulate' },
    ],
  )
  assert.deepEqual(
    routes,
    STRIPE_HOSTS.map(host => ({ ...STRIPE_ROUTE, host })),
  )
  await assert.rejects(
    vendors.fakeVendorRoutes(ROOT, [report('stripe', 'fake')], []),
    /no Emulate sidecar serves/,
  )
})
