/**
 * The one learning build of a lab: while `.kovo/lab.json` has no `buildHosts`, an image build may reach any public host,
 * and Kovo records the hosts it connected to; every later build is locked to that list. Private, loopback and metadata
 * addresses and the host's own stay blocked, and the running lab's gate never learns. The gate runs for real on
 * 127.0.0.1 with a stand-in resolver; boots run against a fake engine and temp dirs (no Docker, no outside network).
 */
import assert from 'node:assert/strict'
import dgram from 'node:dgram'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { publicAddress, startGate } from '../packages/cli/assets/lab-egress/gate.mjs'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labData } from '../packages/cli/src/setup-job-report.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { blockedLine, withEgressFakes } from './helpers/lab-egress-engine.ts'

// ---- The gate ----

const LEARN = { kind: 'learn', except: ['api.vendor.example'], hostAddresses: ['151.101.0.223'] }

/** The stand-in resolver: `*.public.example` is public (and dials loopback), the rest is not, missing or failing. */
async function resolver(host) {
  if (host === 'gone.example') throw Object.assign(new Error(host), { code: 'ENOTFOUND' })
  if (host === 'flaky.example') throw Object.assign(new Error(host), { code: 'EAI_AGAIN' })
  return host.endsWith('.public.example') ? '127.0.0.1' : null
}

async function learningGate(t, { resolve = resolver, ...config } = {}) {
  const lines = []
  const asked = []
  const gate = await startGate(
    {
      ...{ phase: 'build', port: 0, relays: [], dns: [], tls: null, http: null, fakes: [] },
      ...{ allow: [], resolve: [], beyond: LEARN },
      ...config,
    },
    line => lines.push(JSON.parse(line)),
    async (host, closed) => {
      asked.push(host)
      return resolve(host, closed)
    },
  )
  t.after(() => gate.close())
  const hosts = kind => lines.filter(l => l.kovoEgress === kind).map(l => l.host)
  return { gate, port: gate.proxy.address().port, hosts, asked }
}

const viaProxy = (port, url) =>
  new Promise((done, fail) => {
    const headers = { host: new URL(url).host }
    http
      .get({ host: '127.0.0.1', port, path: url, headers, agent: false }, res => {
        res.resume()
        res.on('end', () => done(res.statusCode))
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

/** The rcode and whether an address came back for an A query of `name`. */
const lookupVia = (port, name) =>
  new Promise((done, fail) => {
    const labels = name.split('.').flatMap(l => [l.length, ...Buffer.from(l)])
    const query = Buffer.from([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...labels, 0, 0, 1, 0, 1])
    const socket = dgram.createSocket('udp4')
    socket.once('message', msg => {
      socket.close()
      done([msg[3] & 0x0f, msg.readUInt16BE(6) > 0])
    })
    socket.once('error', fail)
    socket.send(query, port, '127.0.0.1')
  })

test('a learning build reaches public hosts, and only a connection that was made is recorded', async t => {
  const { port: up } = await listenDisposable(t, (_req, res) => res.end('file'), {
    host: '127.0.0.1',
  })
  const g = await learningGate(t)
  assert.equal(await viaProxy(g.port, `http://files.public.example:${up}/pkg.tgz`), 200)
  assert.equal(await connectVia(g.port, `cdn.public.example:${up}`), 200)
  // Nothing listens on port 1: the host was asked for, but never used.
  assert.equal(await connectVia(g.port, 'dead.public.example:1'), 502)
  assert.equal(await viaProxy(g.port, `http://intranet.example:${up}/x`), 403)
  assert.equal(await connectVia(g.port, `intranet.example:${up}`), 403)
  assert.equal(await connectVia(g.port, `api.vendor.example:${up}`), 403)
  assert.deepEqual(g.hosts('reached'), ['files.public.example', 'cdn.public.example'])
  assert.deepEqual(g.hosts('blocked'), [
    'intranet.example',
    'intranet.example',
    'api.vendor.example',
  ])
  assert.ok(!g.asked.includes('api.vendor.example'), 'a faked vendor host is not even looked up')
})

test('the learning name server answers by resolved address, and a lookup alone records no use', async t => {
  const g = await learningGate(t, { dns: [{ address: '127.0.0.1', port: 0 }] })
  const { port } = g.gate.dns[0].udp.address()
  assert.deepEqual(await lookupVia(port, 'files.public.example'), [0, true])
  assert.deepEqual(await lookupVia(port, 'intranet.example'), [3, false])
  assert.deepEqual(await lookupVia(port, 'gone.example'), [3, false])
  assert.deepEqual(await lookupVia(port, 'flaky.example'), [2, false], 'SERVFAIL: try again')
  assert.deepEqual(g.hosts('reached'), [])
  assert.deepEqual(g.hosts('blocked'), ['intranet.example'], 'a missing name is not a block')
})

test('private, loopback, link-local and metadata addresses and the host stay blocked while learning', async t => {
  // The real address judgement: address literals and localhost need no name server.
  const g = await learningGate(t, { resolve: publicAddress })
  const closed = [
    ...['10.0.0.8', '172.17.0.1', '192.168.1.1', '169.254.1.1', '100.64.0.1'],
    ...['169.254.169.254', '100.100.100.200', '168.63.129.16'],
    '151.101.0.223', // public, but one of the host's own
  ]
  for (const host of closed) assert.equal(await connectVia(g.port, `${host}:443`), 403, host)
  for (const host of ['127.0.0.1', 'localhost', '[::1]', '[fd00:ec2::254]', '[fe80::1]'])
    assert.equal(await connectVia(g.port, `${host}:443`), 403, host)
  assert.deepEqual(g.hosts('reached'), [])
  assert.equal(await publicAddress('151.101.0.223', []), '151.101.0.223')
})

test("the running lab's gate refuses to start in learning mode", async () => {
  const config = { phase: 'runtime', port: 0, allow: [], resolve: [], relays: [], fakes: [] }
  await assert.rejects(
    startGate({ ...config, dns: [], tls: null, http: null, beyond: LEARN }, () => {}),
    /only an image build may learn hosts/,
  )
})

// ---- Boots ----

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const FAILED = { code: 1, stdout: '', stderr: 'npm ERR! network request failed\n' }
const reachedLine = host =>
  `${JSON.stringify({ kovoEgress: 'reached', phase: 'build', host, via: 'proxy' })}\n`

/**
 * A repo whose `web` is built, and `boot()` on a fake engine: the result and both gates' configs. `midBuild`: what
 * `.kovo/lab.json` is changed to while the image builds.
 */
function appLab(t, manifest) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-build-hosts-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    build: ..\n')
  const file = join(repo, '.kovo', 'lab.json')
  if (manifest !== undefined) writeFileSync(file, JSON.stringify(manifest))
  const project = labProjectName(repo)
  const web = { build: { context: repo }, expose: ['3000'], networks: { default: null } }
  const networks = { default: { name: `${project}_default` } }
  const model = { name: project, services: { web }, networks }
  const boot = async ({ buildLog = '', build = ok(), learnBuildHosts = false, midBuild } = {}) => {
    const calls = []
    let override = ''
    const engine = {
      kovoProject: 'kovo',
      compose: async (args, options) => {
        if (args.includes('config')) return ok(JSON.stringify(model))
        if (args.includes('build')) {
          if (midBuild !== undefined) writeFileSync(file, JSON.stringify(midBuild))
          return build
        }
        if (args.includes('up')) override = options.input.toString()
        const state = { Service: 'web', State: 'running', Health: '' }
        return ok(args.includes('ps') ? JSON.stringify(state) : '')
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
      createProject: { id: '00000000-0000-4000-8000-0000000000b1' },
      registerLabVendorRoutes: { hosts: [] },
    }
    const ctx = {
      cwd: repo,
      now: () => 0,
      sleep: async () => {},
      runner: async () => assert.fail('a plain folder never runs git'),
    }
    const result = await labBoot(ctx, {
      ...{
        repo,
        labSource: async () => ({ kind: 'host', path: repo }),
        composeFile: LAB_COMPOSE_FILE,
        service: 'web',
        port: 3000,
      },
      engine: withEgressFakes(engine, { calls, buildLog }),
      rpc: async name => answers[name] ?? assert.fail(name),
      home: join(root, 'home'),
      enableLocalLab: async () => assert.fail('consent given'),
      onProgress: () => {},
      knownProjectId: null,
      learnBuildHosts,
      fetch: async () => assert.fail('no network'),
    })
    const run = calls.find(c => c[0] === 'run' && c.includes('-d'))
    const buildGate = JSON.parse(run[run.indexOf('-e') + 1].replace(/^KOVO_EGRESS_GATE=/, ''))
    const runtimeGate = /"KOVO_EGRESS_GATE":("(?:[^"\\]|\\.)*")/.exec(override)
    return {
      result,
      buildGate,
      runtimeGate: runtimeGate === null ? null : JSON.parse(JSON.parse(runtimeGate[1])),
    }
  }
  return { boot, manifest: () => JSON.parse(readFileSync(file, 'utf8')) }
}

test('the first build learns the hosts it used, keeps the other lab.json keys, and later builds are locked to them', async t => {
  const maps = { name: 'Maps', host: 'maps.example.com', mode: 'test' }
  const app = appLab(t, { externalServices: [maps] })
  const buildLog =
    ['registry.npmjs.org', 'maps.example.com', 'files.example', 'cdn.example', 'files.example']
      .map(reachedLine)
      .join('') + blockedLine('build', 'intranet.example')
  const first = await app.boot({ buildLog })
  assert.equal(first.result.kind, 'ready', JSON.stringify(first.result))
  assert.equal(first.buildGate.beyond.kind, 'learn')
  assert.ok(first.buildGate.beyond.hostAddresses.includes('127.0.0.1'), "the host's own addresses")
  assert.deepEqual(first.runtimeGate.beyond, { kind: 'refuse' }, 'the running lab never learns')
  assert.deepEqual(app.manifest(), {
    externalServices: [maps],
    buildHosts: ['cdn.example', 'files.example'],
  })
  const { buildHosts } = labData({ ...first.result, hostPorts: { kind: 'none' } })
  assert.deepEqual(buildHosts.learned, ['cdn.example', 'files.example'])
  assert.match(buildHosts.message, /^Kovo learned the hosts the image build uses: cdn\.example, /)
  assert.doesNotMatch(buildHosts.message, /\n|incomplete/)

  const second = await app.boot()
  assert.deepEqual(second.buildGate.beyond, { kind: 'follow', except: [] })
  assert.ok(second.buildGate.allow.includes('files.example'))
  assert.ok(!second.runtimeGate.allow.includes('files.example'), 'build hosts are for builds only')
  assert.deepEqual(second.result.buildHosts, {
    kind: 'locked',
    hosts: ['cdn.example', 'files.example'],
  })
})

test('a build that needs no other host records an empty list, which locks later builds too', async t => {
  const app = appLab(t)
  const { result } = await app.boot({ buildLog: reachedLine('registry.npmjs.org') })
  assert.deepEqual(result.buildHosts.learned, [])
  assert.deepEqual(app.manifest(), { buildHosts: [] })
  assert.equal((await app.boot()).buildGate.beyond.kind, 'follow')
})

test('a locked build that hits a new host fails with the exact value and learns nothing by itself', async t => {
  const app = appLab(t, { buildHosts: ['files.example'] })
  const boot = () => app.boot({ buildLog: blockedLine('build', 'new.example'), build: FAILED })
  for (const { result, buildGate } of [await boot(), await boot()]) {
    assert.equal(buildGate.beyond.kind, 'follow')
    assert.equal(result.fixBy, 'build_hosts')
    assert.ok(result.hint.includes('"buildHosts": ["files.example","new.example"]'), result.hint)
    assert.deepEqual(result.buildHosts, { kind: 'locked', hosts: ['files.example'] })
  }
  assert.deepEqual(app.manifest(), { buildHosts: ['files.example'] })
})

test('a learning build that fails still records its hosts once; learning again on purpose adds the rest', async t => {
  const app = appLab(t)
  const failed = await app.boot({ buildLog: reachedLine('files.example'), build: FAILED })
  assert.equal(failed.result.fixBy, 'compose_file')
  assert.match(
    failed.result.hint,
    /may be incomplete: .*`kovo lab boot --learn-build-hosts --json`/,
  )
  assert.deepEqual(app.manifest(), { buildHosts: ['files.example'] })
  assert.equal((await app.boot()).buildGate.beyond.kind, 'follow', 'open once, not until it works')

  const again = await app.boot({ buildLog: reachedLine('cdn.example'), learnBuildHosts: true })
  assert.equal(again.buildGate.beyond.kind, 'learn')
  assert.deepEqual(again.result.buildHosts.learned, ['cdn.example'])
  assert.deepEqual(app.manifest(), { buildHosts: ['cdn.example', 'files.example'] })
})

test('a learning build adds to buildHosts as the file is when it ends, so an edit made meanwhile stays', async t => {
  const cases = [
    { edited: ['a', 'b'], settled: ['a', 'b', 'c'] },
    { edited: [], settled: ['c'] },
  ]
  for (const { edited, settled } of cases) {
    const app = appLab(t, { buildHosts: ['a'] })
    const { result } = await app.boot({
      buildLog: reachedLine('a') + reachedLine('c'),
      learnBuildHosts: true,
      midBuild: { buildHosts: edited },
    })
    assert.deepEqual(result.buildHosts.learned, ['c'])
    assert.deepEqual(result.buildHosts.hosts, settled)
    assert.deepEqual(app.manifest(), { buildHosts: settled })
  }
})

test('kovo lab boot --learn-build-hosts reaches the boot, and the message tells the user what was learned', async t => {
  const h = harness(t)
  mkdirSync(join(h.repo, '.kovo'), { recursive: true })
  const message = 'Kovo learned the hosts the image build uses: files.example.'
  const buildHosts = {
    ...{ kind: 'learned', learned: ['files.example'], hosts: ['files.example'] },
    message,
  }
  const asked = []
  const labBootFake = async (_ctx, input) => {
    asked.push(input.learnBuildHosts)
    return {
      ...{ kind: 'ready', origin: 'http://web:3000', projectId: 'project-1', services: [] },
      ...{ externalServices: [], warnings: [], blockedHosts: [], baseImageRegistries: [] },
      ...{ credentialChecks: [], vendors: [], buildHosts },
    }
  }
  for (const flags of [['--learn-build-hosts'], []]) {
    const args = ['lab', 'boot', ...flags, '--json', '--repo', h.repo]
    const out = await h.cli(args, { setup: { labBoot: labBootFake } })
    assert.equal(out.envelope?.status, 'ok', out.stdout)
    assert.ok(out.data.message.includes(message))
    assert.deepEqual(out.data.buildHosts, buildHosts)
  }
  assert.deepEqual(asked, [true, false])
})
