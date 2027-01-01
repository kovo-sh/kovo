/**
 * The CLI on a computer that reaches the internet only through a proxy. Each case runs the real modules in a process of its own,
 * whose name lookups and connections to other computers all fail and are written down. The proxy is a real one on 127.0.0.1: it
 * wants a name and a password, and every host it connects to is one TLS server of this test. No network, no Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { after, before } from 'node:test'
import { createLabCa, issueLeaf } from '../packages/cli/src/lab-ca.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const src = file => new URL(`../packages/cli/src/${file}`, import.meta.url).href
const HOSTS = ['ghcr.io', 'nodejs.org', 'openrouter.ai', 'codeload.github.com']
const [NAME, PASSWORD] = ['wanda@corp', 'pa:ss/w0rd#1']
const LOGIN = `${encodeURIComponent(NAME)}:${encodeURIComponent(PASSWORD)}`
const PROXY_VARS = ['HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'ALL_PROXY'].flatMap(v => [
  v,
  v.toLowerCase(),
])

/** The computer: no other one can be reached directly. `asked` has each name or address somebody tried. */
const NO_DIRECT_WAY = `
import dns from 'node:dns'
import http from 'node:http'
import net from 'node:net'
globalThis.asked = []
const here = host => /^(localhost|127\\.0\\.0\\.1|::1)$/.test(host)
const lookup = dns.lookup
dns.lookup = (host, options, done) => {
  if (here(host)) return lookup(host, options, done)
  asked.push(host)
  const error = Object.assign(new Error('getaddrinfo ENOTFOUND ' + host), { code: 'ENOTFOUND', syscall: 'getaddrinfo', hostname: host })
  process.nextTick(typeof options === 'function' ? options : done, error)
}
const connect = net.Socket.prototype.connect
net.Socket.prototype.connect = function (...args) {
  const { host = 'localhost', path } = [args[0]].flat()[0] ?? {}
  if (path === undefined && net.isIP(host) && !here(host)) throw new Error('a direct connection to ' + host)
  return connect.apply(this, args)
}
if (process.env.TEST_OLD_NODE) delete http.setGlobalProxyFromEnv
`

/** What a case can do in the process; the result goes to stdout. */
const DO = `
const { env } = process
const { createContext } = await import(${JSON.stringify(src('util.mjs'))})
const home = env.KOVO_HOME
const jobs = {
  async preflight() {
    const { hostPreflightContext, preflight } = await import(${JSON.stringify(src('preflight.mjs'))})
    const ctx = { ...hostPreflightContext(createContext(), home), platform: env.TEST_PLATFORM ?? 'linux', osRelease: '10.0.22631' }
    const statfs = async () => ({ bavail: 100 * 1024 ** 3, bsize: 1 })
    return preflight({ ...ctx, arch: 'x64', totalMemBytes: 16 * 1024 ** 3, statfs, exec: async () => ({ code: 1, stdout: '', stderr: '' }) })
  },
  async app() {
    const { resolveChoice } = await import(${JSON.stringify(src('app-pick.mjs'))})
    const { defaultRunner } = await import(${JSON.stringify(src('util.mjs'))})
    const runner = (command, ...rest) => (command === 'git' ? { code: 127, stdout: '', stderr: '' } : defaultRunner(command, ...rest))
    return resolveChoice(createContext({ runner }), { kind: 'github', url: 'https://github.com/acme/shop' })
  },
  async signin() {
    const { exchangeCode } = await import(${JSON.stringify(src('openrouter-auth.mjs'))})
    return exchangeCode(createContext(), { code: 'code-1', verifier: 'verifier-1', apiOrigin: 'https://openrouter.ai' })
  },
  async local() {
    const { httpRequest } = await import(${JSON.stringify(src('http.mjs'))})
    const { probeRunningApp } = await import(${JSON.stringify(src('setup-app.mjs'))})
    return [(await httpRequest(env.TEST_LOCAL)).text, await probeRunningApp(createContext(), env.TEST_LOCAL)]
  },
  async appUrl() {
    const { probeRunningApp } = await import(${JSON.stringify(src('setup-app.mjs'))})
    return Promise.all(env.TEST_APPS.split(' ').map(url => probeRunningApp(createContext(), url)))
  },
  async localFetch() {
    const { outsideFetch } = await import(${JSON.stringify(src('outside-request.mjs'))})
    return (await outsideFetch(env.TEST_LOCAL)).text()
  },
}
const results = {}
for (const job of process.argv.slice(2)) results[job] = await jobs[job]()
process.stdout.write(JSON.stringify({ results, asked }))
`

/** @type {string} */ let dir
/** @type {{ proxy: number, local: number }} */ const port = { proxy: 0, local: 0 }
/** @type {Record<string, { type: string, body: Buffer | string }>} */ const pages = {}
/** Every other computer, the proxy, and a server on this one. */
/** @type {https.Server} */ let internet
/** @type {http.Server} */ let proxyServer
/** @type {http.Server} */ let local
/** The hosts the proxy connected to since the last process started, and the requests it got that are no CONNECT. @type {string[]} */
let seen = []

const listen = server =>
  new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(server.address().port)))

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'kovo-proxy-'))
  const ca = createLabCa('app-a', Date.now())
  const leaf = issueLeaf(ca, HOSTS, Date.now())
  writeFileSync(join(dir, 'ca.pem'), ca.cert)
  writeFileSync(join(dir, 'no-direct-way.mjs'), NO_DIRECT_WAY)
  writeFileSync(join(dir, 'do.mjs'), DO)

  mkdirSync(join(dir, 'shop-main'))
  writeFileSync(join(dir, 'shop-main', 'README.md'), 'shop\n')
  const tar = spawnSync('tar', ['-czf', join(dir, 'shop.tgz'), '-C', dir, 'shop-main'])
  assert.equal(tar.status, 0, String(tar.stderr))
  const config = '{}'
  const digest = `sha256:${createHash('sha256').update(config).digest('hex')}`
  const manifest = 'application/vnd.oci.image.manifest.v1+json'
  Object.assign(pages, {
    'codeload.github.com/acme/shop/tar.gz/HEAD': {
      type: 'application/gzip',
      body: readFileSync(join(dir, 'shop.tgz')),
    },
    'openrouter.ai/api/v1/auth/keys': {
      type: 'application/json',
      body: JSON.stringify({ key: 'sk-or-v1-test' }),
    },
    'ghcr.io/v2/acme/tool/manifests/v1': {
      type: manifest,
      body: JSON.stringify({
        schemaVersion: 2,
        mediaType: manifest,
        config: { digest, size: config.length },
        layers: [],
      }),
    },
    [`ghcr.io/v2/acme/tool/blobs/${digest}`]: { type: 'application/octet-stream', body: config },
  })
  internet = https.createServer({ cert: leaf.cert, key: leaf.key }, (req, res) => {
    const page = pages[`${req.headers.host}${req.url}`]
    res.writeHead(200, { 'content-type': page?.type ?? 'text/plain' })
    res.end(page?.body)
  })
  const outside = await listen(internet)
  proxyServer = http.createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`)
    res.writeHead(502).end()
  })
  proxyServer.on('connect', (req, socket) => {
    socket.on('error', () => {})
    const login = Buffer.from(
      String(req.headers['proxy-authorization']).replace(/^Basic /, ''),
      'base64',
    ).toString()
    if (login !== `${NAME}:${PASSWORD}`)
      return void socket.end('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n')
    seen.push(String(req.url))
    if (!HOSTS.includes(String(req.url).replace(/:443$/, '')))
      return void socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n')
    const out = net.connect(outside, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 OK\r\n\r\n')
      out.pipe(socket).pipe(out)
    })
    out.on('error', () => socket.destroy())
  })
  port.proxy = await listen(proxyServer)
  local = http.createServer((_req, res) => res.end('this computer'))
  port.local = await listen(local)
})

after(() => {
  proxyServer?.closeAllConnections()
  internet?.closeAllConnections()
  local?.closeAllConnections()
  for (const server of [proxyServer, internet, local]) server?.close()
  rmSync(dir, { recursive: true, force: true })
})

/** The environment of a computer with these proxy variables and a Kovo home of its own. */
function computer(vars) {
  const env = { ...process.env, NODE_EXTRA_CA_CERTS: join(dir, 'ca.pem') }
  for (const name of [...PROXY_VARS, 'NODE_USE_ENV_PROXY', 'NODE_TEST_CONTEXT']) delete env[name]
  return {
    ...env,
    KOVO_HOME: mkdtempSync(join(dir, 'home-')),
    TEST_LOCAL: `http://127.0.0.1:${port.local}/`,
    ...vars,
  }
}

/** Run Node.js with no direct way out. What it prints never has the name or the password. */
async function node(t, env, args) {
  seen = []
  const ran = await spawnAsync(
    t,
    process.execPath,
    ['--import', join(dir, 'no-direct-way.mjs'), ...args],
    { cwd: env.KOVO_HOME, env },
  )
  assert.equal(ran.status, 0, ran.stderr)
  noSecret(ran.stdout + ran.stderr)
  return ran
}

function noSecret(text) {
  for (const secret of [NAME, PASSWORD, ...LOGIN.split(':')])
    assert.ok(!text.includes(secret), `it shows ${secret}: ${text}`)
}

/** Run `jobs` one after the other in one process. */
async function run(t, vars, ...jobs) {
  const env = computer(vars)
  const { stdout } = await node(t, env, [join(dir, 'do.mjs'), ...jobs])
  return { ...JSON.parse(stdout), home: env.KOVO_HOME, seen: [...new Set(seen)].sort() }
}

const proxy = (login = LOGIN) => `http://${login}@127.0.0.1:${port.proxy}`
const reach = report =>
  Object.fromEntries(
    report.checks.filter(c => c.id.startsWith('reach_')).map(c => [c.id.slice(6), c.kind]),
  )
const check = (report, id) => report.checks.find(c => c.id === id)

for (const name of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy'])
  test(`preflight passes with only ${name}, and says what does not use the proxy yet`, async t => {
    const {
      results: { preflight },
      asked,
      seen: hosts,
    } = await run(t, { [name]: proxy() }, 'preflight')
    assert.equal(preflight.kind, 'ready', JSON.stringify(preflight.blockers))
    assert.deepEqual(reach(preflight), {
      'ghcr.io': 'ok',
      'nodejs.org': 'ok',
      'openrouter.ai': 'ok',
    })
    assert.deepEqual(hosts, ['ghcr.io:443', 'nodejs.org:443', 'openrouter.ai:443'])
    assert.deepEqual(asked, [])
    const hint = check(preflight, 'proxy')
    assert.equal(hint.kind, 'warn')
    assert.match(
      hint.reason,
      new RegExp(
        `go through the proxy 127\\.0\\.0\\.1:${port.proxy}\\. Not yet through it: .*Kovo VM.*Kovo server`,
      ),
    )
  })

test('kovo setup tells the user in its own answer, not only in the records of --full', async t => {
  const {
    results: { preflight },
  } = await run(t, { HTTPS_PROXY: proxy() }, 'preflight')
  const h = harness(t)
  h.setup.preflight = async () => preflight
  const { data, message = data.message } = await h.cli([
    'setup',
    '--json',
    '--skip-model-key',
    '--app-current',
  ])
  assert.equal(data.complete, true)
  assert.match(message, /Not yet through it: .* setup will stop at one of these parts/)
})

test('each system gets its own words about the sandbox', async t => {
  const vars = { HTTPS_PROXY: proxy() }
  const [win, mac] = await Promise.all(
    ['win32', 'darwin'].map(TEST_PLATFORM => run(t, { ...vars, TEST_PLATFORM }, 'preflight')),
  )
  assert.match(
    check(win.results.preflight, 'proxy').reason,
    /the installation of Docker in Kovo's WSL sandbox/,
  )
  assert.match(check(mac.results.preflight, 'proxy').reason, /Kovo's Mac VM it is not known/)
})

test('the source of an app and the OpenRouter sign-in come through the proxy', async t => {
  const {
    results,
    asked,
    home,
    seen: hosts,
  } = await run(t, { HTTPS_PROXY: proxy() }, 'app', 'signin')
  assert.equal(results.app.kind, 'resolved', JSON.stringify(results.app))
  assert.equal(readFileSync(join(home, 'apps', 'shop', 'README.md'), 'utf8'), 'shop\n')
  assert.deepEqual(results.signin, { kind: 'key', key: 'sk-or-v1-test', source: 'oauth' })
  assert.deepEqual(hosts, ['codeload.github.com:443', 'openrouter.ai:443'])
  assert.deepEqual(asked, [])
})

test('the background download of an image comes through the proxy', async t => {
  const env = computer({ HTTPS_PROXY: proxy() })
  const task = { home: env.KOVO_HOME, images: ['ghcr.io/acme/tool:v1'], platformArch: 'amd64' }
  await node(t, env, [new URL(src('image-prefetch.mjs')).pathname, JSON.stringify(task)])
  assert.ok(existsSync(join(env.KOVO_HOME, 'images', 'ghcr.io_acme_tool_v1.tar')))
  assert.deepEqual([...new Set(seen)], ['ghcr.io:443'])
})

for (const name of ['NO_PROXY', 'no_proxy'])
  test(`a host of ${name} is asked directly, the others through the proxy`, async t => {
    const vars = { HTTPS_PROXY: proxy(), [name]: 'intra.example nodejs.org' }
    const {
      results: { preflight },
      asked,
      seen: hosts,
    } = await run(t, vars, 'preflight')
    assert.equal(preflight.kind, 'ready')
    assert.deepEqual(hosts, ['ghcr.io:443', 'openrouter.ai:443'])
    assert.deepEqual([...new Set(asked)], ['nodejs.org'])
    assert.match(check(preflight, 'reach_nodejs.org').reason, /\(ENOTFOUND\)/)
  })

test('NO_PROXY with a * among other hosts turns the proxy off', async t => {
  const { asked, seen: hosts } = await run(
    t,
    { HTTPS_PROXY: proxy(), NO_PROXY: 'intra.example,*' },
    'preflight',
  )
  assert.deepEqual(hosts, [])
  assert.deepEqual([...new Set(asked)].sort(), ['ghcr.io', 'nodejs.org', 'openrouter.ai'])
})

test("the proxy's own answer is not taken for one of the app: an http app is asked directly", async t => {
  const vars = {
    ...{ HTTPS_PROXY: proxy(), HTTP_PROXY: proxy() },
    TEST_APPS: `http://shop.example:8080 https://shop.example https://ghcr.io http://127.0.0.1:${port.local}`,
  }
  const { results, asked, seen: hosts } = await run(t, vars, 'appUrl')
  const [plain, down, up, here] = results.appUrl
  assert.equal(plain.kind, 'unreachable', JSON.stringify(plain))
  assert.match(plain.reason, /ENOTFOUND shop\.example; Kovo asked it directly, because a proxy can/)
  assert.equal(down.kind, 'unreachable', JSON.stringify(down))
  assert.match(down.reason, /did not connect to shop\.example \(HTTP 502\)/)
  assert.deepEqual(up, { kind: 'reachable', status: 200 })
  assert.deepEqual(here, { kind: 'reachable', status: 200 })
  assert.deepEqual(asked, ['shop.example'])
  assert.deepEqual(hosts, ['ghcr.io:443', 'shop.example:443'])
})

test('this computer is asked directly, also after a request through the proxy', async t => {
  const vars = { HTTPS_PROXY: proxy(), HTTP_PROXY: proxy() }
  const { results, seen: hosts } = await run(t, vars, 'signin', 'local', 'localFetch')
  assert.deepEqual(results.local, ['this computer', { kind: 'reachable', status: 200 }])
  assert.equal(results.localFetch, 'this computer')
  assert.deepEqual(hosts, ['openrouter.ai:443'])
})

test('this computer is asked directly when the user starts Node.js with NODE_USE_ENV_PROXY', async t => {
  const vars = { HTTP_PROXY: proxy(), NODE_USE_ENV_PROXY: '1' }
  const { results, seen: hosts } = await run(t, vars, 'local')
  assert.deepEqual(results.local, ['this computer', { kind: 'reachable', status: 200 }])
  assert.deepEqual(hosts, [])
})

test('without a proxy nothing changes: requests go out directly, and offline is offline', async t => {
  const {
    results: { preflight, signin, local },
    asked,
    seen: hosts,
  } = await run(t, {}, 'preflight', 'signin', 'local')
  assert.deepEqual(hosts, [])
  assert.deepEqual([...new Set(asked)].sort(), ['ghcr.io', 'nodejs.org', 'openrouter.ai'])
  const network = check(preflight, 'network')
  assert.equal(network.summary, 'Offline')
  assert.equal(check(preflight, 'proxy'), undefined)
  assert.equal(
    network.reason,
    'None of ghcr.io, nodejs.org or openrouter.ai is reachable, so Kovo cannot download its sandbox or call the model.',
  )
  assert.deepEqual(network.remediation, [
    {
      text: 'Connect to the internet (or configure HTTPS_PROXY), then run setup again.',
      command: null,
    },
  ])
  assert.equal(
    check(preflight, 'reach_ghcr.io').reason,
    'Could not reach ghcr.io, needed for Kovo container images (ENOTFOUND).',
  )
  assert.equal(signin.reason, 'Cannot reach OpenRouter (ENOTFOUND).')
  assert.equal(local[0], 'this computer')
})

test('a proxy that does not answer is named, in preflight and in a later step', async t => {
  const closed = http.createServer()
  const free = await listen(closed)
  closed.closeAllConnections()
  await new Promise(resolve => closed.close(resolve))
  const dead = `the proxy 127.0.0.1:${free} (HTTPS_PROXY) does not answer (ECONNREFUSED)`
  const { results } = await run(
    t,
    { HTTPS_PROXY: `http://${LOGIN}@127.0.0.1:${free}` },
    'preflight',
    'signin',
    'app',
  )
  assert.equal(results.preflight.kind, 'blocked')
  assert.ok(results.preflight.reason.includes(dead), results.preflight.reason)
  assert.match(results.preflight.remediation[0].text, /Check the proxy settings .*\(HTTPS_PROXY\)/)
  assert.ok(results.signin.reason.includes(dead), results.signin.reason)
  assert.ok(results.app.reason.includes(dead), results.app.reason)
})

test('a proxy whose name does not exist is named', async t => {
  const {
    results: { preflight },
  } = await run(t, { HTTPS_PROXY: `http://${LOGIN}@proxy.example:3128` }, 'preflight')
  assert.match(
    preflight.reason,
    /the proxy proxy\.example:3128 \(HTTPS_PROXY\) does not answer \(ENOTFOUND\)/,
  )
})

test('a proxy that does not take the password says so', async t => {
  const { results } = await run(t, { HTTPS_PROXY: proxy('someone:else') }, 'preflight', 'signin')
  const refused = /wants a name and a password, or does not take those in HTTPS_PROXY \(HTTP 407\)/
  assert.match(results.preflight.reason, refused)
  assert.match(results.signin.reason, refused)
})

test('a Node.js that cannot use a proxy says so, and a request that failed says it too', async t => {
  const { results } = await run(
    t,
    { HTTPS_PROXY: proxy(), TEST_OLD_NODE: '1' },
    'preflight',
    'signin',
  )
  const old = new RegExp(
    `The Node\\.js that runs Kovo \\(${process.versions.node}\\) is too old to use the proxy of HTTPS_PROXY`,
  )
  assert.match(check(results.preflight, 'proxy').reason, old)
  assert.match(results.preflight.reason, old)
  assert.match(
    results.preflight.remediation[0].text,
    /Run the Kovo installer again with HTTPS_PROXY set/,
  )
  assert.match(results.signin.reason, old)
})

test('what the CLI makes of an address: never a piece of the name or password', async () => {
  const { proxyUse } = await import('../packages/cli/src/outside-request.mjs')
  const used = address => ({ kind: 'used', variable: 'HTTPS_PROXY', address })
  assert.deepEqual(proxyUse({ HTTPS_PROXY: 'proxy.example:8080' }), used('proxy.example:8080'))
  assert.deepEqual(
    proxyUse({ HTTPS_PROXY: `http://${LOGIN}@proxy.example:8080/` }),
    used('proxy.example:8080'),
  )
  assert.deepEqual(proxyUse({ HTTPS_PROXY: 'http://a:1', https_proxy: 'http://b:1' }), {
    ...used('b:1'),
    variable: 'https_proxy',
  })
  assert.deepEqual(proxyUse({ HTTPS_PROXY: '', NO_PROXY: 'x' }), { kind: 'none' })
  assert.deepEqual(proxyUse({ HTTPS_PROXY: 'http://a:1', NO_PROXY: 'x, *' }), { kind: 'none' })
  // A bare `#` or `/` ends the host in a URL: `wanda` would be the host and `12` its port.
  for (const value of [
    'http://wanda:12#34@proxy.example:8080',
    'http://wanda:12/34@proxy.example:8080',
    'http://wanda:1%zz@proxy.example:8080',
    'socks5://wanda:1234@proxy.example:1080',
  ]) {
    const use = proxyUse({ HTTPS_PROXY: value })
    assert.equal(use.kind, 'unused', value)
    assert.match(use.reason, /^HTTPS_PROXY is not the address of an HTTP proxy/)
    assert.doesNotMatch(JSON.stringify(use), /wanda|12/)
  }
  const all = proxyUse({ ALL_PROXY: 'http://wanda:1234@proxy.example:8080' })
  assert.equal(all.kind, 'unused')
  assert.match(all.reason, /^Kovo does not use ALL_PROXY/)
})
