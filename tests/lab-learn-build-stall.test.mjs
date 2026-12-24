/**
 * Package downloads through the build egress gate, the way a package manager makes them: a pool of 16 keep-alive TLS
 * connections to one registry, bodies of very different sizes, slow servers and slow readers. A learning build and a
 * locked one carry them alike, through the proxy and through the name server's TLS forwarder. A registry that takes a
 * ClientHello and never answers (what two stalled learning builds showed) holds up only its own connection, and the gate
 * has passed on every byte by then. A plain HTTP answer cut off half way ends the client's too. The gate and the
 * registry run for real on 127.0.0.1 (no Docker, no outside network).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import { setImmediate as nextTurn } from 'node:timers/promises'
import test from 'node:test'
import tls from 'node:tls'
import { startGate } from '../packages/cli/assets/lab-egress/gate.mjs'
import { createLabCa, issueLeaf } from '../packages/cli/src/lab-ca.mjs'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'

const LISTED = 'localhost'
const LEARNED = 'registry.public.example'
const POOL = 16
const CA = createLabCa('app-a', Date.now())
const LEAF = issueLeaf(CA, [LISTED, LEARNED], Date.now())
const sha = body => createHash('sha256').update(body).digest('hex')

/** Package `i`: from empty to about 1.5 MB, most of them small. */
const tarball = i => Buffer.alloc(i % 8 === 0 ? i * 9973 : (i * 131) % 20_000, `package ${i} `)

/**
 * A TLS registry on 127.0.0.1: every fifth body drips out, and every ninth answer ends its connection. `accept` gets
 * each raw connection and `serve`, which answers on it.
 */
async function registry(t, accept) {
  const server = https.createServer({ cert: LEAF.cert, key: LEAF.key }, async (req, res) => {
    const i = Number(req.url.slice(1))
    const body = tarball(i)
    res.writeHead(200, {
      'content-length': body.length,
      ...(i % 9 === 0 ? { connection: 'close' } : {}),
    })
    if (i % 5 !== 0) return res.end(body)
    const step = Math.ceil(body.length / 20) || 1
    for (let at = 0; at < body.length; at += step) {
      res.write(body.subarray(at, at + step))
      await nextTurn()
    }
    res.end()
  })
  t.after(() => server.closeAllConnections())
  const serve = socket => server.emit('connection', socket)
  const front = await listenDisposableStream(fromTest(t), socket => accept(socket, serve), {})
  return front.port
}

async function buildGate(t, beyond, upstreamPort) {
  const events = []
  const gate = await startGate(
    {
      ...{ phase: 'build', port: 0, relays: [], dns: [], http: null, fakes: [], resolve: [] },
      ...{ allow: [LISTED], tls: { port: 0, upstreamPort }, beyond },
    },
    line => events.push(JSON.parse(line)),
    async host => (host === LEARNED ? '127.0.0.1' : null),
  )
  // Clients first: the gate closes once its connections have ended.
  const clients = []
  t.after(() => {
    for (const agent of clients) agent.destroy()
    return gate.close()
  })
  return { gate, clients, reached: () => events.filter(e => e.kovoEgress === 'reached') }
}

/** The raw connection to `host` through one of the gate's entrances. */
async function tunnel(gate, via, host, port) {
  if (via === 'tls') return net.connect(gate.tlsForward.address().port, '127.0.0.1')
  const target = `${host}:${port}`
  const ask = http.request({
    ...{ host: '127.0.0.1', port: gate.proxy.address().port, agent: false },
    ...{ method: 'CONNECT', path: target, headers: { host: target } },
  })
  ask.end()
  const [answer, socket] = await once(ask, 'connect')
  assert.equal(answer.statusCode, 200)
  return socket
}

/**
 * A package manager: `install(count, onArrival)` downloads packages 0 to `count`, 16 at a time over keep-alive
 * connections, and returns their hashes.
 */
function packageManager({ gate, clients }, via, host, port) {
  const agent = new https.Agent({ keepAlive: true })
  agent.createConnection = (_options, done) => {
    tunnel(gate, via, host, port).then(
      socket => done(null, tls.connect({ socket, servername: host, ca: CA.cert })),
      done,
    )
  }
  clients.push(agent)
  const get = async i => {
    const [res] = await once(https.get({ host, port, path: `/${i}`, agent }), 'response')
    const chunks = []
    for await (const chunk of res) {
      chunks.push(chunk)
      if (i % 7 === 0) await nextTurn() // a slow reader: the gate has to hold the registry back
    }
    return sha(Buffer.concat(chunks))
  }
  return async (count, onArrival = () => {}) => {
    const hashes = Array(count).fill(null)
    let next = 0
    const worker = async () => {
      while (next < count) {
        const i = next++
        hashes[i] = await get(i)
        onArrival()
      }
    }
    await Promise.all(Array.from({ length: POOL }, worker))
    return hashes
  }
}

const published = count => Array.from({ length: count }, (_, i) => sha(tarball(i)))

const LEARN = { kind: 'learn', except: [], hostAddresses: [] }
const LOCKED = { kind: 'follow', except: [] }
const BUILDS = [
  { name: 'a learning build, listed registry', beyond: LEARN, host: LISTED },
  { name: 'a learning build, learned registry', beyond: LEARN, host: LEARNED },
  { name: 'a locked build', beyond: LOCKED, host: LISTED },
].flatMap(b => ['proxy', 'tls'].map(via => ({ ...b, via })))

for (const { name, beyond, host, via } of BUILDS) {
  test(`${name}, via ${via}: 160 downloads, 16 at a time, all arrive whole`, async t => {
    let connections = 0
    const port = await registry(t, (socket, serve) => {
      connections++
      serve(socket)
    })
    const build = await buildGate(t, beyond, port)
    const install = packageManager(build, via, host, port)
    assert.deepEqual(await install(160), published(160))
    assert.ok(connections >= POOL && connections < 160, `${connections} connections`)
    const recorded = Array(beyond === LEARN ? connections : 0).fill({ host, via })
    assert.deepEqual(
      build.reached().map(e => ({ host: e.host, via: e.via })),
      recorded,
      'a learning build records every connection',
    )
  })

  test(`${name}, via ${via}: a registry silent after the ClientHello holds up only its own connections`, async t => {
    const SILENT = 6
    const silent = []
    const port = await registry(t, (socket, serve) => {
      if (silent.length === SILENT) return serve(socket)
      const held = { socket, serve, hello: Buffer.alloc(0) }
      silent.push(held)
      held.read = chunk => (held.hello = Buffer.concat([held.hello, chunk]))
      socket.on('data', held.read)
    })
    const build = await buildGate(t, beyond, port)
    const install = packageManager(build, via, host, port)

    let waiting = 60
    let installing
    await new Promise((othersArrived, failed) => {
      installing = install(60, () => --waiting === SILENT && othersArrived())
      installing.catch(failed)
    })
    assert.equal(silent.length, SILENT)
    for (const { hello } of silent)
      assert.equal(
        hello.length,
        5 + hello.readUInt16BE(3),
        'the registry has the whole ClientHello',
      )
    if (beyond === LEARN)
      assert.ok(build.reached().length >= POOL, 'the silent connections are recorded')

    // The registry answers after all: the gate still carries those connections.
    for (const { socket, serve, hello, read } of silent) {
      socket.off('data', read)
      socket.pause()
      socket.unshift(hello)
      serve(socket)
    }
    assert.deepEqual(await installing, published(60))
  })
}

for (const beyond of [LEARN, LOCKED]) {
  const name = `a plain HTTP download cut off half way fails instead of hanging (${beyond.kind})`
  test(name, { timeout: 10_000 }, async t => {
    const { port } = await listenDisposable(t, (_req, res) => {
      res.writeHead(200, { 'content-length': 1000 })
      res.write('half', () => res.destroy())
    })
    const { gate, clients } = await buildGate(t, beyond, 443)
    const agent = new http.Agent()
    clients.push(agent)
    const path = `http://${LISTED}:${port}/pkg.deb`
    const proxy = { host: '127.0.0.1', port: gate.proxy.address().port }
    const [res] = await once(http.get({ ...proxy, path, agent }), 'response')
    await assert.rejects(res.toArray(), { code: 'ECONNRESET' })
  })
}
