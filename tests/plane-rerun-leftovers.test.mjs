/**
 * What a test run of Kovo on a real two-tier app left open (hermetic: the CLI's modules, a real store with a fake
 * transport, and the real egress gate on 127.0.0.1; no Docker, no outside network):
 *   - a repeated account that carries the only label of a tenant or privilege leaves that label without an account;
 *   - a verify path a test passed on is the one the next test opens, and the fix command names it;
 *   - while images build, a redirect from an allowed host opens its target for that chain only;
 *   - `kovo lab boot --plan` saves the entry it names, and the lab origin has no default port.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'

const CLI = resolve(import.meta.dirname, '..', 'packages', 'cli')
const load = file => import(pathToFileURL(join(CLI, file)).href)
const { personaCoverage, personaView } = await load('src/persona-scan.mjs')
const { entryOrigin } = await load('src/lab-entry.mjs')
const { labProjectName, readLabRecord } = await load('src/lab-boot.mjs')
const { wantedLabEntry } = await load('src/lab-state.mjs')
const { cmdLabBoot } = await load('src/setup-lab-commands.mjs')
const { createContext } = await load('src/util.mjs')
const { diagnoseBuildBlocks, stopBuildGate } = await load('src/lab-egress.mjs')
const { publicAddress, startGate } = await load('assets/lab-egress/gate.mjs')

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'

function tempDir(t, name) {
  const dir = mkdtempSync(join(tmpdir(), `kovo-${name}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// --- Repeated accounts ---

const account = (handle, tenantRef, privilege, email = `${handle}@app-a.test`, over = {}) =>
  personaView({
    id: `id-${handle}`,
    ...{ handle, roleLabel: '', tenantRef, privilege, authKind: 'login' },
    loginConfig: { adapter: 'browser_session', email },
    originAllowlist: [ORIGIN],
    signInCheck: { outcome: 'ok', path: '/', checkedAt: 1, accountKeys: [] },
    ...over,
  })

test('a repeated account that holds the only label of another tenant leaves cross_tenant missing', () => {
  const coverage = personaCoverage([
    account('ada', 'lab-a', 'admin'),
    account('alice', 'lab-a', 'member'),
    account('bob', 'lab-b', 'member', 'ALICE@app-a.test'),
  ])
  assert.deepEqual(
    [coverage.kind, coverage.pairs, coverage.missing],
    ['thin', ['privilege'], ['cross_tenant']],
  )
  assert.match(coverage.hint, /No distinct account has tenant lab-b \(only bob, /)
  assert.doesNotMatch(coverage.hint, /every account is in one tenant|not applicable/)
})

test('a repeated account that holds the only second privilege leaves privilege missing', () => {
  const coverage = personaCoverage([
    account('alice', 'lab-a', 'member'),
    account('root', 'lab-a', 'admin', 'alice@app-a.test'),
    account('bob', 'lab-b', 'member'),
  ])
  assert.deepEqual(
    [coverage.kind, coverage.pairs, coverage.missing],
    ['thin', ['cross_tenant'], ['privilege']],
  )
  assert.match(
    coverage.hint,
    /No distinct account has privilege admin in tenant lab-a \(only root, /,
  )
})

test('a repeat that loses no pair keeps the set covered, and names a third tenant it leaves empty', () => {
  const set = [
    account('ada', 'lab-a', 'admin'),
    account('alice', 'lab-a', 'member'),
    account('bob', 'lab-b', 'member'),
  ]
  const same = personaCoverage([...set, account('bob2', 'lab-b', 'member', 'bob@app-a.test')])
  assert.equal(same.kind, 'covered')
  assert.doesNotMatch(same.hint, /No distinct account/)
  const third = personaCoverage([...set, account('carl', 'lab-c', 'member', 'bob@app-a.test')])
  assert.deepEqual([third.kind, third.pairs], ['covered', ['cross_tenant', 'privilege']])
  assert.match(third.hint, /No distinct account has tenant lab-c \(only carl, /)
})

// --- Verify path ---

test('the command that tests an account again names its stored verify path', () => {
  const failing = { signInCheck: { outcome: 'expired', path: '/', checkedAt: 1 } }
  const command = over => {
    const view = account('ada', 'lab-a', null, undefined, { ...failing, ...over })
    return personaCoverage([view], PROJECT).accounts.notWorking[0].command
  }
  const base = `kovo persona test ada --project ${PROJECT}`
  assert.equal(command({}), base)
  const login = { adapter: 'browser_session', email: 'ada@app-a.test' }
  assert.equal(
    command({ loginConfig: { ...login, verifyPath: '/api/users/me/' } }),
    `${base} --verify-path /api/users/me/`,
  )
  assert.equal(
    command({ authKind: 'header', loginConfig: null, verifyPath: '/api/me?a=1&b=2' }),
    `${base} --verify-path '/api/me?a=1&b=2'`,
  )
  const elsewhere = { ...login, verifyPath: '/me', verifyOrigin: 'http://app-b:3000' }
  assert.equal(command({ loginConfig: elsewhere }), base, 'a path of another origin does not apply')
})

test('a verify path a test passed on is saved with its address; one that did not pass is not', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const storage = new Store(tempDir(t, 'verify-path-saved'))
  t.after(() => storage.close())
  const [origin, second] = ['http://127.0.0.1:4391', 'http://127.0.0.1:4392']
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Verify path', seeds: [origin, second] },
    environment: 'local-lab',
  })
  const issued = []
  const add = (handle, kind) => {
    const secret = `sid=session_${handle}_77`
    issued.push(secret)
    return createProjectPersona(storage, {
      ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'Member', canaryMarkers: [] },
      originAllowlist: [origin, second],
      secret,
      ...(kind === 'login'
        ? { authKind: 'login', loginConfig: { adapter: 'imported' } }
        : { authKind: 'cookie' }),
    }).id
  }
  // Every page is the same shell signed in or out; only the API tells them apart.
  const broker = new RequestBroker({
    transport: async (url, _addr, _sig, opts) => {
      if (!new URL(url).pathname.startsWith('/api/'))
        return { status: 200, headers: { 'content-type': 'text/html' }, body: '<div id="root">' }
      const sent = JSON.stringify(opts?.headers ?? {})
      const signedIn = issued.some(cookie => sent.includes(`"${cookie}"`))
      return {
        status: signedIn ? 200 : 401,
        headers: { 'content-type': 'application/json' },
        body: signedIn ? '{"user":"ada"}' : '{"error":"unauthenticated"}',
      }
    },
  })
  for (const kind of ['login', 'cookie']) {
    const personaId = add(`ada-${kind}`, kind)
    const check = async (over = {}) => {
      const res = await testPersonaAuth(storage, broker, { projectId, personaId, ...over })
      const at = over.origin ?? (res.path === '/api/other' ? second : origin)
      assert.equal(res.origin, at, `${kind}: ${res.path}`)
      return [res.path, res.outcome]
    }
    assert.deepEqual(await check(), ['/', 'inconclusive'], kind)
    assert.deepEqual(await check({ origin: second, path: '/api/other' }), ['/api/other', 'ok'])
    assert.deepEqual(await check(), ['/api/other', 'ok'], `${kind}: asked at the other address`)
    assert.deepEqual(await check({ path: '/api/me' }), ['/api/me', 'ok'], kind)
    assert.deepEqual(await check(), ['/api/me', 'ok'], `${kind}: the passing path is kept`)
    assert.deepEqual(await check({ path: '/account' }), ['/account', 'inconclusive'], kind)
    assert.deepEqual(await check(), ['/api/me', 'ok'], `${kind}: a path that did not pass is not`)
  }
})

// --- Build redirects ---

/** The real gate on loopback. `registry.example` is allowed; every name dials 127.0.0.1. */
async function buildGate(t, over = {}) {
  const lines = []
  const dialed = []
  const gate = await startGate(
    {
      ...{ phase: 'build', port: 0, relays: [], dns: [], tls: null, http: null, fakes: [] },
      ...{ allow: ['127.0.0.1'], resolve: [] },
      beyond: { kind: 'follow', except: ['api.vendor.example'] },
      ...over,
    },
    line => lines.push(JSON.parse(line)),
    async host => {
      dialed.push(host)
      return host === 'inside.example' ? null : '127.0.0.1'
    },
  )
  t.after(() => gate.close())
  const events = kind => lines.filter(l => l.kovoEgress === kind).map(l => l.host)
  return { port: gate.proxy.address().port, events, dialed, lines }
}

/** One absolute-form request through the proxy: status and `location`. */
const viaProxy = (port, url) =>
  new Promise((done, fail) => {
    const headers = { host: new URL(url).host }
    http
      .get({ host: '127.0.0.1', port, path: url, headers, agent: false }, res => {
        res.resume()
        res.on('end', () => done([res.statusCode, res.headers.location ?? null]))
      })
      .on('error', fail)
  })

const connectVia = (port, authority) =>
  new Promise((done, fail) => {
    const socket = net.connect(port, '127.0.0.1', () =>
      socket.write(`CONNECT ${authority} HTTP/1.1\r\nhost: ${authority}\r\n\r\n`),
    )
    socket.once('data', chunk => {
      socket.destroy()
      done(Number(String(chunk).split(' ')[1]))
    })
    socket.on('error', fail)
  })

/** An upstream that redirects `/to?<url>` to `<url>` and answers 200 to anything else. */
async function redirector(t) {
  const { port } = await listenDisposable(
    t,
    (req, res) => {
      const at = req.url.indexOf('?')
      if (!req.url.startsWith('/to?')) return void res.end('file')
      res.writeHead(302, { location: decodeURIComponent(req.url.slice(at + 1)) }).end()
    },
    { host: '127.0.0.1' },
  )
  const to = (host, url) => `http://${host}:${port}/to?${encodeURIComponent(url)}`
  return { port, to }
}

test('build: a redirect from an allowed host opens its exact target once, and so on along the chain', async t => {
  const up = await redirector(t)
  const g = await buildGate(t)
  const file = `http://files.example:${up.port}/pkg.tgz`
  assert.equal((await viaProxy(g.port, file))[0], 403, 'blocked before any redirect')

  const hop = up.to('mirror.example', file)
  assert.deepEqual(await viaProxy(g.port, up.to('127.0.0.1', hop)), [302, hop])
  assert.equal((await viaProxy(g.port, `http://mirror.example:${up.port}/other`))[0], 403)
  assert.deepEqual(await viaProxy(g.port, hop), [302, file], 'the redirect target is allowed')
  assert.equal((await viaProxy(g.port, file))[0], 200, 'and the one it redirects to')
  assert.equal((await viaProxy(g.port, file))[0], 403, 'only for that chain')
  assert.deepEqual(g.events('redirected'), ['mirror.example', 'files.example'])
  assert.equal(g.lines.find(l => l.kovoEgress === 'redirected').from, '127.0.0.1')
})

test('build: a redirect to HTTPS opens one connection to that host and port', async t => {
  const up = await redirector(t)
  const g = await buildGate(t)
  await viaProxy(g.port, up.to('127.0.0.1', `https://files.example:${up.port}/pkg.tgz`))
  assert.equal(await connectVia(g.port, 'files.example:443'), 403, 'another port')
  assert.equal(await connectVia(g.port, `files.example:${up.port}`), 200)
  assert.equal(await connectVia(g.port, `files.example:${up.port}`), 403)
})

test('a redirect never opens a faked vendor host, a private address or anything at runtime', async t => {
  const up = await redirector(t)
  const g = await buildGate(t)
  for (const host of ['api.vendor.example', 'inside.example']) {
    const url = `http://${host}:${up.port}/x`
    await viaProxy(g.port, up.to('127.0.0.1', url))
    assert.equal((await viaProxy(g.port, url))[0], 403, host)
  }
  assert.deepEqual(g.dialed, ['inside.example'], 'the vendor host is not even looked up')
  assert.deepEqual(g.events('redirected'), [])

  const runtime = await buildGate(t, { phase: 'runtime', beyond: { kind: 'refuse' } })
  const url = `http://files.example:${up.port}/x`
  await viaProxy(runtime.port, up.to('127.0.0.1', url))
  assert.equal((await viaProxy(runtime.port, url))[0], 403)
})

test('only a public address is dialed for a redirect target', async () => {
  for (const host of [
    '127.0.0.1',
    '10.0.0.8',
    '172.17.0.1',
    '192.168.1.1',
    '169.254.169.254',
    '0.0.0.0',
  ])
    assert.equal(await publicAddress(host, []), null, host)
  for (const host of [
    '::1',
    'fd00::1',
    'fe80::1',
    '::ffff:10.0.0.8',
    '64:ff9b::a00:8',
    '2002:a00:8::1',
  ])
    assert.equal(await publicAddress(host, []), null, host)
  assert.equal(await publicAddress('151.101.0.223', []), '151.101.0.223')
  assert.equal(await publicAddress('2a04:4e42::223', []), '2a04:4e42::223')
})

test('a followed build redirect is reported as a warning, never as a blocked host', async () => {
  const line = {
    kovoEgress: 'redirected',
    phase: 'build',
    from: 'a.example',
    host: 'b.example',
    via: 'proxy',
  }
  const stdout = `${JSON.stringify(line)}\n${JSON.stringify(line)}\n`
  const engine = { docker: async () => ({ code: 0, stdout, stderr: '' }) }
  const report = await stopBuildGate(engine, { id: 'gate' })
  assert.deepEqual(report.attempts, [])
  assert.deepEqual(
    report.warnings.map(w => w.code),
    ['build_redirect_followed'],
  )
  assert.match(report.warnings[0].message, /: a\.example to b\.example\./)
})

test('the blocked-build advice lists every blocked host and judges none by name', () => {
  const attempts = ['telemetry.framework.example', 'files.example'].map(host => ({
    host,
    phase: 'build',
    via: 'dns',
  }))
  const build = { service: 'web', log: '', faked: [], buildHosts: [] }
  const { hint } = diagnoseBuildBlocks({ attempts, warnings: [] }, build)
  assert.ok(hint.includes('"buildHosts": ["files.example","telemetry.framework.example"]'), hint)
  assert.doesNotMatch(hint, /leave out|such as telemetry/)
})

// --- Lab entry ---

test('the lab origin has no default port, also when read from an older lab record', t => {
  assert.equal(entryOrigin('app-a-proxy', 80), 'http://app-a-proxy')
  assert.equal(entryOrigin('app-a-web', 3000), 'http://app-a-web:3000')
  const home = tempDir(t, 'record')
  mkdirSync(join(home, 'labs'))
  const record = { projectId: PROJECT, origin: 'http://app-a-proxy:80' }
  writeFileSync(join(home, 'labs', 'kovo-lab-x.json'), JSON.stringify(record))
  assert.equal(readLabRecord(home, 'kovo-lab-x').origin, 'http://app-a-proxy')
})

test('--plan saves the service and port, so a later boot without flags does not ask', async t => {
  const home = tempDir(t, 'plan')
  const repo = join(home, 'app-a')
  mkdirSync(repo)
  let stdout = ''
  const ctx = createContext({
    ...{ env: {}, homedir: home, cwd: repo, stderr: () => {} },
    stdout: text => (stdout += text),
  })
  const flags = { plan: true, service: 'proxy', port: '80', repo, json: true }
  await cmdLabBoot(ctx, flags, { labBoot: async () => assert.fail('--plan starts nothing') })
  const { data } = JSON.parse(stdout)
  assert.match(data.origin, /^http:\/\/[a-z0-9-]+-proxy$/)
  assert.equal(existsSync(join(repo, '.kovo')), false)

  const ports = target => [{ target }]
  const model = { services: { proxy: { ports: ports(80) }, web: { ports: ports(3000) } } }
  const unset = { service: null, port: null }
  const project = labProjectName(repo)
  const saved = { service: 'proxy', port: 80 }
  assert.deepEqual(wantedLabEntry(join(home, '.kovo'), project, model, unset), saved)
})
