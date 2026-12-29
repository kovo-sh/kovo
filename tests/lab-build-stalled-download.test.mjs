/**
 * A quiet image build says whether its downloads still move, from what the build egress gate really saw: bytes arriving,
 * open connections that receive nothing, or no connection at all. The gate runs for real on 127.0.0.1 against a silent
 * and a talking registry, with the test's clock; the engine that hands over its log is a stand-in.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import http from 'node:http'
import net from 'node:net'
import { setImmediate as nextTurn } from 'node:timers/promises'
import test from 'node:test'
import * as gateModule from '../packages/cli/assets/lab-egress/gate.mjs'
import * as labBuild from '../packages/cli/src/lab-build.mjs'
import { buildProgress, withBuildHeartbeat } from '../packages/cli/src/lab-build-progress.mjs'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { fromTest } from './helpers/disposable.ts'
import { bootWithBuild } from './helpers/lab-build-boot.mjs'

const MIN = 60_000
const TODAY =
  /; no new build output for \d+ min: installs can print nothing for several minutes, so waiting is right; only as/
const WAIT = /waiting is right/
const RESTART = /run `kovo lab down --json`, then `kovo lab boot --json` \(finished steps are kept/

async function until(done) {
  while (!done()) await nextTurn()
}

/**
 * The real build gate in front of a registry the test answers for, read the way a boot reads it. `lookup`: how it finds the
 * address of a host.
 */
async function build(t, lookup = async () => '127.0.0.1') {
  /** Each connection the registry got, by its order. */
  const upstream = []
  /** What each of them carried so far. */
  const carried = []
  const front = await listenDisposableStream(
    fromTest(t),
    socket => {
      socket.on('error', () => {})
      const nth = upstream.push(socket) - 1
      carried[nth] = ''
      socket.on('data', bytes => (carried[nth] += bytes))
    },
    {},
  )
  let now = 0
  let report = () => {}
  const lines = []
  const gate = await gateModule.startGate(
    {
      ...{ phase: 'build', port: 0, relays: [], dns: [], http: null, fakes: [] },
      tls: { port: 0, upstreamPort: front.port },
      ...{ allow: [], resolve: [], beyond: { kind: 'learn', except: [], hostAddresses: [] } },
    },
    line => lines.push(line),
    lookup,
    {
      now: () => now,
      every: (_ms, tick) => {
        report = tick
        return () => {}
      },
    },
  )
  const clients = []
  t.after(() => {
    for (const client of clients) client.destroy()
    return gate.close()
  })
  const { port } = gate.proxy.address()

  /** A build step's connection to `host`, tunnelled like a package manager's. */
  const connect = async host => {
    const client = net.connect(port, '127.0.0.1')
    client.on('error', () => {})
    clients.push(client)
    const nth = upstream.length
    client.write(`CONNECT ${host}:${front.port} HTTP/1.1\r\nhost: ${host}\r\n\r\n`)
    await once(client, 'data')
    await until(() => upstream.length > nth)
    client.write('GET /secret-path?token=abc')
    return { client, answer: bytes => (upstream[nth].write(bytes), once(client, 'data')) }
  }

  const engine = {
    docker: async args => {
      assert.deepEqual(args, ['logs', 'gate1'])
      return { code: 0, stdout: lines.join('\n'), stderr: '' }
    },
  }
  let label = ''
  let beat = () => {}
  let end = () => {}
  const running = withBuildHeartbeat(
    {
      report: progress => (label = progress.label),
      base: { label: 'building', step: 1, total: 2 },
      ...{
        emulate: false,
        now: () => now,
        mask: line => line.replaceAll('hidden.example', '[hidden value]'),
      },
      subject: { image: 'app-a', dockerfile: 'Dockerfile', services: ['web'] },
      readDownloads: labBuild.buildDownloads(engine, { gate: { name: 'gate1' } }),
      every: (_ms, tick) => {
        beat = tick
        return () => {}
      },
    },
    onLine => {
      onLine('#7 [deps 2/4] RUN npm ci')
      return new Promise(done => (end = done))
    },
  )
  t.after(async () => {
    end()
    await running
  })
  /** The progress line `minutes` into the build. */
  const at = async (minutes, { gateReports = true } = {}) => {
    now = minutes * MIN
    if (gateReports) report()
    label = ''
    beat()
    await until(() => label !== '')
    return label
  }
  /** Until the gate reports `count` open connections. */
  const untilOpen = count =>
    until(() => {
      report()
      return JSON.parse(lines.at(-1)).open === count
    })
  /** How many connections the gate says are open now. */
  const open = () => {
    report()
    return JSON.parse(lines.at(-1)).open
  }
  const tlsPort = gate.tlsForward.address().port
  return {
    ...{ connect, at, untilOpen, open, port, tlsPort, upstreamPort: front.port },
    ...{ upstream, carried, lines },
  }
}

test('bytes that still arrive say that waiting is right', async t => {
  const b = await build(t)
  const conn = await b.connect('registry.example')
  await b.at(4.5)
  await conn.answer('half a package')
  const label = await b.at(5)
  assert.match(
    label,
    /no new build output for 5 min, but downloaded data arrived within the last minute, so waiting is right\)$/,
  )
  assert.doesNotMatch(label, /kovo lab down/)
})

test('open connections that receive nothing are named with their time, host and the commands to start over', async t => {
  const b = await build(t)
  for (let i = 0; i < 5; i++) await b.connect('registry.example')
  const early = await b.at(1)
  assert.match(
    early,
    /5 connections to registry\.example have received nothing for 1 min.*waiting is right/,
  )
  assert.doesNotMatch(early, /kovo lab down/)
  const label = await b.at(6)
  assert.match(
    label,
    /5 connections to registry\.example are open and none has received anything for 6 min/,
  )
  assert.match(label, RESTART)
  assert.doesNotMatch(label, WAIT)
  assert.doesNotMatch(label + b.lines.join(), /secret-path|token|abc/)
  assert.ok(!label.includes(String(b.upstreamPort)), 'the host name only')
})

test('a connection that stops half way counts from its last byte, and a hidden host stays hidden', async t => {
  const b = await build(t)
  const conn = await b.connect('hidden.example')
  await b.at(2)
  await conn.answer('half a package')
  const label = await b.at(9)
  assert.match(label, /1 connection to \[hidden value\] is open and has received nothing for 7 min/)
  assert.match(label, RESTART)
})

test('a retry does not restart the count of a download that is silent since', async t => {
  const b = await build(t)
  await b.connect('registry.example')
  await b.at(5)
  await b.connect('cdn.example')
  assert.match(
    await b.at(6),
    /2 connections to cdn\.example, registry\.example are open and none .* for 6 min/,
  )
})

test('one silent connection next to one that receives is not stalled', async t => {
  const b = await build(t)
  await b.connect('silent.example')
  const active = await b.connect('registry.example')
  await b.at(9.5)
  await active.answer('more')
  assert.match(await b.at(10), /arrived within the last minute, so waiting is right\)$/)
  // Also when the active one ended since.
  active.client.destroy()
  await b.untilOpen(1)
  assert.match(await b.at(10.2), /arrived within the last minute, so waiting is right\)$/)
})

test('with no connection open the step is computing', async t => {
  const b = await build(t)
  const conn = await b.connect('registry.example')
  await conn.answer('all of it')
  conn.client.destroy()
  await b.untilOpen(0)
  assert.match(
    await b.at(7),
    /no new build output for 7 min and no download is open: the step is computing, so waiting is right\)$/,
  )
})

test('a plain HTTP request counts while its answer is due, and not once the client left', async t => {
  const b = await build(t)
  const path = `http://mirror.example:${b.upstreamPort}/pkg?token=abc`
  const request = http.get({ host: '127.0.0.1', port: b.port, path, agent: false })
  request.on('error', () => {})
  await until(() => b.upstream.length === 1)
  const label = await b.at(4)
  assert.match(label, /1 connection to mirror\.example is open and has received nothing for 4 min/)
  assert.doesNotMatch(label + b.lines.join(), /token|pkg/)
  request.destroy()
  await b.untilOpen(0)
  assert.match(await b.at(5), /no download is open/)
})

/** The start of a TLS connection to `host`: a ClientHello that holds its SNI name and nothing else. */
function clientHello(host) {
  const sized = (width, bytes) => {
    const size = Buffer.alloc(width)
    size.writeUIntBE(bytes.length, 0, width)
    return Buffer.concat([size, bytes])
  }
  const name = sized(2, Buffer.concat([Buffer.from([0]), sized(2, Buffer.from(host))]))
  const extensions = sized(2, Buffer.concat([Buffer.from([0, 0]), sized(2, name)]))
  const fixed = Buffer.concat([Buffer.alloc(34), Buffer.from([0, 0, 2, 0x13, 1, 1, 0])])
  const hello = sized(3, Buffer.concat([fixed, extensions]))
  return Buffer.concat([
    Buffer.from([22, 3, 1]),
    sized(2, Buffer.concat([Buffer.from([1]), hello])),
  ])
}

const HOST = 'registry.example'
for (const [entrance, hello] of [
  [
    'a plain HTTP request',
    port => `GET http://${HOST}:${port}/pkg HTTP/1.1\r\nhost: ${HOST}\r\n\r\n`,
  ],
  ['a CONNECT tunnel', port => `CONNECT ${HOST}:${port} HTTP/1.1\r\nhost: ${HOST}\r\n\r\n`],
  ['a TLS connection by name', () => clientHello(HOST)],
])
  test(`${entrance} whose client leaves while its host is looked up never counts as open`, async t => {
    const asked = Promise.withResolvers()
    const found = Promise.withResolvers()
    const b = await build(t, async () => (asked.resolve(), await found.promise))
    const client = net.connect(entrance.startsWith('a TLS') ? b.tlsPort : b.port, '127.0.0.1')
    client.on('error', () => {})
    client.write(hello(b.upstreamPort))
    await asked.promise
    client.destroy()
    await once(client, 'close')
    // The gate has read everything that came before the answer to a later request.
    for (let i = 0; i < 2; i++)
      await once(http.get({ host: '127.0.0.1', port: b.port, path: '/', agent: false }), 'response')
    found.resolve('127.0.0.1')
    const seen = new Set()
    for (let i = 0; i < 50; i++) {
      seen.add(b.open())
      await nextTurn()
    }
    assert.deepEqual(seen, new Set([0]))
    assert.equal(b.upstream.length, 0, 'and nothing is asked of the host')
  })

test('a tunnel whose client sends before the answer gets every byte across, in order', async t => {
  const asked = Promise.withResolvers()
  const found = Promise.withResolvers()
  const b = await build(t, async () => (asked.resolve(), await found.promise))
  const client = net.connect(b.port, '127.0.0.1')
  t.after(() => client.destroy())
  client.write(`CONNECT ${HOST}:${b.upstreamPort} HTTP/1.1\r\nhost: ${HOST}\r\n\r\none,`)
  await asked.promise
  client.write('two,')
  await nextTurn()
  found.resolve('127.0.0.1')
  await once(client, 'data')
  client.write('three')
  await until(() => b.carried[0]?.length === 'one,two,three'.length)
  assert.equal(b.carried[0], 'one,two,three')
})

test('a gate that cannot be read, or that reports no more, keeps the text of today', async t => {
  const b = await build(t)
  assert.match(await b.at(5, { gateReports: false }), TODAY, 'no report yet')
  await b.connect('registry.example')
  assert.match(await b.at(6), /has received nothing for 1 min/)
  assert.match(await b.at(7, { gateReports: false }), TODAY, 'the same report as before')
  const unreadable = [
    async () => ({ code: 1, stdout: b.lines.join('\n'), stderr: 'no such container' }),
    async () => ({
      code: 0,
      stdout: '{"kovoEgress":"traffic","phase":"build","n":9}\n',
      stderr: '',
    }),
  ]
  for (const docker of unreadable)
    assert.deepEqual(await labBuild.buildDownloads({ docker }, { gate: { name: 'gate1' } })(), {
      kind: 'unread',
    })
})

test('a read that fails or hangs never stops the heartbeat, and none reports after the build ended', async () => {
  const labels = []
  let now = 0
  let tick = () => {}
  const reads = []
  const opts = {
    ...{
      report: p => labels.push(p.label),
      base: { label: 'building' },
      emulate: false,
      now: () => now,
    },
    ...{ mask: line => line, subject: { image: 'app-a', dockerfile: null, services: ['web'] } },
    every: (_ms, fn) => {
      tick = fn
      return () => {}
    },
    readDownloads: () => new Promise((resolve, reject) => reads.push({ resolve, reject })),
  }
  await withBuildHeartbeat(opts, async () => {
    now = 5 * MIN
    tick()
    assert.equal(labels.length, 0)
    now = 6 * MIN
    tick()
    assert.match(
      labels.at(-1),
      /6 min so far.*installs can print nothing/,
      'the first read still runs',
    )
    reads[0].reject(new Error('gone'))
    await nextTurn()
    assert.equal(labels.length, 2)
    assert.match(labels[1], TODAY)
    tick()
    assert.equal(reads.length, 2)
  })
  reads[1].resolve({ kind: 'none' })
  await nextTurn()
  assert.equal(labels.length, 2)
})

test('saving the image is no download, whatever is open', () => {
  const subject = { image: 'app-a', dockerfile: null, services: ['web'] }
  const activity = { step: 'saving the image', output: null }
  const silent = { kind: 'silent', open: 1, hosts: ['registry.example'], ms: 9 * MIN }
  const { label } = buildProgress(
    { label: 'building' },
    9 * MIN,
    false,
    subject,
    activity,
    9 * MIN,
    silent,
  )
  assert.match(label, /a large image takes minutes to save/)
  assert.doesNotMatch(label, /kovo lab down|registry/)
})

test('only a build gate reports traffic', async t => {
  let reports = 0
  const every = () => {
    reports++
    return () => {}
  }
  const gate = await gateModule.startGate(
    {
      ...{ phase: 'runtime', port: 0, relays: [], dns: [], tls: null, http: null, fakes: [] },
      ...{ allow: [], resolve: [], beyond: { kind: 'refuse' } },
    },
    () => {},
    async () => null,
    { now: () => 0, every },
  )
  t.after(() => gate.close())
  assert.equal(reports, 0)
})

test('kovo lab boot reads its build gate while the build is quiet', async t => {
  const labels = []
  const traffic = seen =>
    `${JSON.stringify({ kovoEgress: 'traffic', phase: 'build', open: 5, hosts: ['registry.example'], ...seen })}\n`
  await bootWithBuild(t, {
    during: async ({ print, gate, beatAt }) => {
      print('#7 [deps 2/4] RUN npm ci')
      gate.buildLog = traffic({ n: 36, openMs: 6 * MIN, receivedMs: null })
      labels.push(await beatAt(6 * MIN))
      gate.buildLog += traffic({ n: 39, openMs: 6.5 * MIN, receivedMs: 10 })
      labels.push(await beatAt(6.5 * MIN))
      labels.push(await beatAt(7 * MIN))
    },
  })
  assert.match(
    labels[0],
    /5 connections to registry\.example are open and none has received anything for 6 min/,
  )
  assert.match(labels[1], /arrived within the last minute/)
  assert.match(labels[2], TODAY)
})
