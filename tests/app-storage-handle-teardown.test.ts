/**
 * Handle teardown across app/storage/lab/remediation: every owned socket, server, DB handle and response body is
 * released deterministically on close or failed init, never left for GC or a hung `server.close()`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readlinkSync, rmSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import { connect, createServer as createTcpServer, type AddressInfo, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { createBroker } from '../src/server/execution.ts'
import { startRegistryEgressProxy } from '../src/server/remediation/repo-exec-egress-proxy.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { createLoopbackSocketForwarder } from '../src/server/runtime/lab/lab-proxy-relay.ts'
import {
  closeForwarderBounded,
  trackForwarderSockets,
} from '../src/server/runtime/sandbox/container-supervisor-reaper.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore } from './v4-tier-helpers.ts'

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function connectUnix(path: string): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = connect({ path }, () => resolve(socket))
    socket.once('error', reject)
  })
}

function withDeadline<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} did not settle within ${ms}ms`)), ms)
  })
  return Promise.race([promise, expired]).finally(() => clearTimeout(timer))
}

test('lab loopback forwarder with a held-open client closes within the bounded grace', async t => {
  const dir = tempDir(t, 'ht-forwarder-')
  const upstreamPath = join(dir, 'proxy.sock')
  const held = new Set<Socket>()
  const upstream = createTcpServer(socket => held.add(socket))
  await new Promise<void>(res => upstream.listen(upstreamPath, res))
  t.after(() => {
    for (const s of held) s.destroy()
    upstream.close()
  })
  const proxy = await createLoopbackSocketForwarder(upstreamPath)
  trackForwarderSockets(proxy.server)
  const client = connect({ host: '127.0.0.1', port: proxy.port })
  t.after(() => client.destroy())
  await new Promise<void>(res => client.once('connect', res))
  const outcome = await withDeadline(
    closeForwarderBounded(proxy.server, 50),
    2_000,
    'forwarder close',
  )
  assert.equal(outcome, 'forced')
  assert.equal(proxy.server.listening, false)
})

test('registry egress proxy close() releases idle connections and never dials after DNS resolves', async t => {
  const dir = tempDir(t, 'ht-egress-')
  const socketPath = join(dir, 'egress.sock')
  let releaseDns!: (addresses: string[]) => void
  let dnsStarted!: () => void
  const dnsPending = new Promise<void>(res => (dnsStarted = res))
  let dials = 0
  const proxy = await startRegistryEgressProxy({
    socketPath,
    allowedHosts: ['registry.example'],
    resolveHost: () => {
      dnsStarted()
      return new Promise<string[]>(res => (releaseDns = res))
    },
    dial: () => {
      dials += 1
      throw new Error('dial must not run after close()')
    },
  })
  // An idle client that never sends a request would otherwise pin server.close() forever.
  const idle = await connectUnix(socketPath)
  const tunnel = await connectUnix(socketPath)
  t.after(() => {
    idle.destroy()
    tunnel.destroy()
  })
  tunnel.on('error', () => undefined)
  tunnel.write('CONNECT registry.example:443 HTTP/1.1\r\nHost: registry.example:443\r\n\r\n')
  await dnsPending
  const tunnelClosed = new Promise<void>(res => tunnel.once('close', () => res()))
  await withDeadline(proxy.close(), 2_000, 'egress proxy close')
  releaseDns(['93.184.216.34'])
  await withDeadline(tunnelClosed, 2_000, 'tunnel client close')
  await new Promise(res => setImmediate(res))
  assert.equal(dials, 0)
})

function openFdTargets(): string[] {
  return readdirSync('/proc/self/fd').flatMap(fd => {
    try {
      return [readlinkSync(join('/proc/self/fd', fd))]
    } catch {
      return []
    }
  })
}

test(
  'FrontierStore closes the DB handle it opened when constructor init fails',
  { skip: process.platform !== 'linux' },
  t => {
    const dir = tempDir(t, 'ht-frontier-')
    const path = join(dir, 'not-a-db.sqlite')
    writeFileSync(path, 'this is not a sqlite database file '.repeat(64))
    assert.throws(() => new FrontierStore({ db: path, runId: 'ht-frontier' }))
    assert.deepEqual(
      openFdTargets().filter(target => target.startsWith(path)),
      [],
    )
  },
)

function grantFor(origin: string): Grant {
  return {
    runId: 'ht-fixture-root',
    scopeRevision: 1,
    tier: 1,
    allowLocalLab: true,
    origin,
    maxRpsPerOrigin: 1000,
    canRead: (o: string) => o === origin,
    canWrite: () => false,
    canUseAuth: () => false,
    audit: () => undefined,
  } as unknown as Grant
}

test('network-fixture transport cancels an unread response body when readBody is false', async t => {
  let responseClosed!: () => void
  const closed = new Promise<void>(res => (responseClosed = res))
  const server = createHttpServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.write('streaming body that is never finished')
    res.once('close', () => responseClosed())
  })
  await new Promise<void>(res => server.listen(0, '127.0.0.1', res))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const env = withEnv({
    KOVO_NETWORK_FIXTURE: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
  })
  t.after(() => env[Symbol.dispose]())
  const { storage } = makeStore(t, 'ht-fixture-root-db-')
  t.after(() => runAllRunDisposers('ht-fixture-root'))
  const broker = createBroker({ storage, canaryBroker: new CanaryBroker({ storage }) })
  const origin = 'https://app.example.com'
  const observed = await broker.readPublicRoot(grantFor(origin), AbortSignal.timeout(5_000))
  assert.equal(observed.status, 200)
  await withDeadline(closed, 2_000, 'unread fixture body release')
})
