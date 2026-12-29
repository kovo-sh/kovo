/**
 * Socket cleanup of the flash gauntlet's loopback servers (127.0.0.1 only, `$0`). A smoke run serves every cell on its
 * own ephemeral port, so what a closed cell leaves in the kernel's TCP table adds up over the run: an ordinary close
 * leaves one TIME_WAIT entry per connection for a minute. A closed cell must leave no entry at all, in any state.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { GauntletTarget } from '../scripts/lib/flash-gauntlet/types.mts'
import {
  mintPrincipals,
  openCallbackSink,
  send,
  serveRepoApp,
} from '../scripts/lib/flash-gauntlet/wire-helpers.mts'

const LINUX_ONLY = { skip: process.platform !== 'linux' && 'reads /proc/net/tcp' }

/** Kernel TCP states (hex, `06` = TIME_WAIT, `0A` = LISTEN) of every table entry with `origin`'s port on either end. */
function tcpStates(origin: string): string[] {
  const port = Number(new URL(origin).port).toString(16).toUpperCase().padStart(4, '0')
  return readFileSync('/proc/net/tcp', 'utf8')
    .split('\n')
    .slice(1)
    .map(line => line.trim().split(/\s+/))
    .filter(([, local, remote]) => local?.endsWith(`:${port}`) || remote?.endsWith(`:${port}`))
    .map(([, , , state = '']) => state)
}

const APP = `export const connections = new Set()
export function createApp() {
  const app = (req, res) => {
    connections.add(req.socket.remotePort)
    res.end(JSON.stringify({ connection: req.headers.connection, connections: connections.size }))
  }
  app.onUpgrade = (req, socket) =>
    socket.write('HTTP/1.1 101 Switching Protocols\\r\\nupgrade: echo\\r\\nconnection: Upgrade\\r\\n\\r\\n')
  return app
}
`

async function serve(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gauntlet-sockets-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'src'))
  writeFileSync(join(dir, 'src', 'app.mjs'), APP)
  const server = await serveRepoApp(
    dir,
    mintPrincipals([{ handle: 'ada', tenant: 'acme', role: 'member' }]),
  )
  t.after(() => server.close())
  const target: GauntletTarget = {
    origin: server.origin,
    principals: server.principals,
    signal: AbortSignal.timeout(10_000),
  }
  return { server, target }
}

test('closed cells leave no TCP entry behind, open or TIME_WAIT', LINUX_ONLY, async t => {
  for (let cell = 0; cell < 5; cell++) {
    const { server, target } = await serve(t)
    // Concurrent probes, like the decoy checks: each one needs its own pooled connection.
    await Promise.all(Array.from({ length: 8 }, () => send(target, '/')))
    assert.ok(tcpStates(server.origin).includes('01'), 'the pooled connections are open')
    await server.close()
    assert.deepEqual(tcpStates(server.origin), [], `cell ${cell}`)
  }
})

test('a closed cell leaves no TCP entry of an upgraded connection', LINUX_ONLY, async t => {
  const { server } = await serve(t)
  const headers = { connection: 'Upgrade', upgrade: 'echo' }
  const req = request(server.origin, { headers })
  const dropped = new Promise<void>((done, fail) => {
    req.on('error', fail)
    req.on('upgrade', (_res, socket) => {
      socket.on('error', () => {}) // the reset under test
      socket.on('close', () => done())
      void server.close()
    })
  })
  req.end()
  await dropped
  assert.deepEqual(tcpStates(server.origin), [])
})

test('a closed callback sink leaves no TCP entry behind', LINUX_ONLY, async () => {
  const signal = AbortSignal.timeout(10_000)
  const sink = await openCallbackSink({ origin: 'http://127.0.0.1', principals: [], signal })
  const url = sink.url('tok')
  const bodies = await Promise.all(
    Array.from({ length: 4 }, async () => (await fetch(url, { signal })).text()),
  )
  assert.deepEqual(new Set(bodies), new Set([sink.secret('tok')]))
  await sink.close()
  assert.deepEqual(tcpStates(url), [])
})

test('sequential probes reuse connections, and an explicit Connection header is kept', async t => {
  const { target } = await serve(t)
  const probe = async (headers?: Record<string, string>) =>
    JSON.parse((await send(target, '/', headers ? { headers } : {})).body) as Record<
      string,
      unknown
    >
  const probes = 20
  let last: Record<string, unknown> = {}
  for (let i = 0; i < probes; i++) last = await probe()
  assert.equal(last.connection, 'keep-alive')
  assert.ok(Number(last.connections) < probes, `${last.connections} connections, ${probes} probes`)
  assert.equal((await probe({ Connection: 'close' })).connection, 'close')
})
