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

/**
 * Follow the kernel TCP entries of the server listening at `origin`; call it before the first request. A port number
 * alone does not name them: another process may use the same number on another address, or take this one after the
 * close. While the server listens, its exact `127.0.0.1:port` is its own on either end of a pair, except for pairs an
 * earlier owner of the port left behind (present before the first request). `/proc/net/tcp6` holds none of them: the
 * server binds the IPv4 address and every client dials it.
 */
function followTcp(origin: string) {
  const port = Number(new URL(origin).port).toString(16).toUpperCase().padStart(4, '0')
  const address = `0100007F:${port}` // 127.0.0.1 as the table prints it
  /** Entry id -> state (hex, `01` = ESTABLISHED, `06` = TIME_WAIT, `0A` = LISTEN) of every entry in the table. */
  const table = (): Map<string, string> =>
    new Map(
      readFileSync('/proc/net/tcp', 'utf8')
        .trim()
        .split('\n')
        .slice(1)
        .map(line => {
          const [, local = '', remote = '', state = '', , , , , , inode = ''] = line
            .trim()
            .split(/\s+/)
          // A later listener on the same address has the same pair, so a listener is named by its socket inode.
          return [state === '0A' ? `listener ${inode} ${local}` : `${local} ${remote}`, state]
        }),
    )
  const atAddress = (): [id: string, state: string][] =>
    [...table()].filter(([id]) => id.split(' ').includes(address))
  const earlier = new Set(atAddress().flatMap(([id, state]) => (state === '0A' ? [] : [id])))
  return {
    /** The server's entries now, its listener included; the result lists the states of those still in the table. */
    capture(): () => string[] {
      const own = atAddress().filter(([id]) => !earlier.has(id))
      const states = own.map(([, state]) => state)
      assert.ok(states.includes('0A'), 'the listener is in the table')
      assert.ok(states.includes('01'), 'the connections are open')
      return () => {
        const now = table()
        return own.flatMap(([id]) => now.get(id) ?? [])
      }
    },
  }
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
    const tcp = followTcp(server.origin)
    // Concurrent probes, like the decoy checks: each one needs its own pooled connection.
    await Promise.all(Array.from({ length: 8 }, () => send(target, '/')))
    const left = tcp.capture()
    await server.close()
    assert.deepEqual(left(), [], `cell ${cell}`)
  }
})

test('a closed cell leaves no TCP entry of an upgraded connection', LINUX_ONLY, async t => {
  const { server } = await serve(t)
  const tcp = followTcp(server.origin)
  const headers = { connection: 'Upgrade', upgrade: 'echo' }
  const req = request(server.origin, { headers })
  const dropped = new Promise<() => string[]>((done, fail) => {
    req.on('error', fail)
    req.on('upgrade', (_res, socket) => {
      socket.on('error', () => {}) // the reset under test
      const left = tcp.capture()
      socket.on('close', () => done(left))
      void server.close()
    })
  })
  req.end()
  const left = await dropped
  assert.deepEqual(left(), [])
})

test('a closed callback sink leaves no TCP entry behind', LINUX_ONLY, async () => {
  const signal = AbortSignal.timeout(10_000)
  const sink = await openCallbackSink({ origin: 'http://127.0.0.1', principals: [], signal })
  const url = sink.url('tok')
  const tcp = followTcp(url)
  const bodies = await Promise.all(
    Array.from({ length: 4 }, async () => (await fetch(url, { signal })).text()),
  )
  assert.deepEqual(new Set(bodies), new Set([sink.secret('tok')]))
  const left = tcp.capture()
  await sink.close()
  assert.deepEqual(left(), [])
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
