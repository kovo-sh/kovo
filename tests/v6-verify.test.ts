// Layer-3 verification MVP (v6 Phase 3): Unix-socket Layer-1 RPC, kovo_verify SDK,
// signed transcript oracle, independent fresh-session re-run, and chunked worker IPC.
//
// Defensive framing: these are differential probes against local fixtures and the isolated
// worker sandbox. The BOLA fixture is an intentional, authorized local benchmark.
import assert from 'node:assert/strict'
import { execFile as execFileCb } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { createServer as createHttpServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createServer as createH2Server } from 'node:http2'
import type { ServerHttp2Stream } from 'node:http2'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'
import type { VerifyCanaryBroker } from '../src/server/verify-claims.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'

const execFile = promisify(execFileCb)
const SDK_DIR = join(dirname(fileURLToPath(import.meta.url)), '../worker/kovo_verify')

// The broker only permits loopback when the operator explicitly opted into a local lab.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE_SECRET = 'alice-secret-8f21c4'
const BOB_SECRET = 'bob-secret-3c77d1'

function listen(server: ReturnType<typeof createHttpServer> | ReturnType<typeof createH2Server>): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      if (!address || typeof address === 'string') reject(new Error('fixture server did not bind a TCP port'))
      else resolve(address.port)
    })
  })
}

function closeServer(server: ReturnType<typeof createHttpServer> | ReturnType<typeof createH2Server>): Promise<void> {
  return new Promise(resolve => server.close(() => resolve()))
}

function json(res: ServerResponse, status: number, value: unknown) {
  const body = JSON.stringify(value)
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
  res.end(body)
}

function identityOf(req: IncomingMessage): 'alice' | 'bob' | 'anonymous' {
  const raw = String(req.headers['x-user'] ?? '')
  if (raw === ALICE_SECRET) return 'alice'
  if (raw === BOB_SECRET) return 'bob'
  return 'anonymous'
}

let bobSeesItem7 = true
let requestCount = 0

const fixture = createHttpServer(async (req, res) => {
  requestCount += 1
  const url = new URL(req.url ?? '/', 'http://127.0.0.1')
  const who = identityOf(req)
  if (url.pathname === '/items/7') {
    if (who === 'anonymous') return json(res, 401, { error: 'unauthenticated' })
    if (who === 'bob' && !bobSeesItem7) return json(res, 403, { error: 'forbidden' })
    return json(res, 200, { owner: 'alice', item: 7, private: 'alice-private-item-7' })
  }
  if (url.pathname === '/items/8') {
    if (who === 'bob') return json(res, 403, { error: 'forbidden' })
    if (who === 'anonymous') return json(res, 401, { error: 'unauthenticated' })
    return json(res, 200, { owner: 'alice', item: 8, private: 'alice-private-item-8' })
  }
  if (url.pathname === '/echo') {
    return json(res, 200, { headers: req.headers })
  }
  if (url.pathname === '/panel') {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end('<html><body><div id="panel" class="visible">panel-body</div></body></html>')
    return
  }
  if (url.pathname === '/slow') {
    const base = Math.max(0, Number(url.searchParams.get('ms') ?? '0'))
    const jitter = Math.random() * 6
    await new Promise(resolve => setTimeout(resolve, base + jitter))
    return json(res, 200, { ms: base })
  }
  if (url.pathname === '/health') return json(res, 200, { ok: true, requests: requestCount })
  return json(res, 404, { error: 'not found' })
})

const h2Fixture = createH2Server()
h2Fixture.on('stream', (stream: ServerHttp2Stream, headers) => {
  if (headers[':path'] === '/h2-data') {
    stream.respond({ ':status': 200, 'content-type': 'application/json' })
    stream.end(JSON.stringify({ protocol: 'h2', ok: true }))
    return
  }
  stream.respond({ ':status': 404, 'content-type': 'application/json' })
  stream.end('{"error":"not found"}')
})

const httpPort = await listen(fixture)
const h2Port = await listen(h2Fixture)

test.after(async () => {
  await closeServer(fixture)
  await closeServer(h2Fixture)
})

const mintedTokens = new Set<string>()
const canary: VerifyCanaryBroker = {
  mintCanary(runId, label) {
    const token = `kovo-canary-${randomUUID().replace(/-/g, '').slice(0, 24)}`
    mintedTokens.add(token)
    return { token, httpUrl: `http://canary.local/c/${token}`, url: `http://canary.local/c/${token}`, dnsHost: `${token}.canary.local`, label }
  },
  checkCanary(token) {
    const hit = triggeredTokens.has(token)
    return {
      found: mintedTokens.has(token),
      hit,
      triggered: hit,
      hits: hit ? [{ protocol: 'http', token, remoteIp: '127.0.0.1', timestamp: Date.now() }] : [],
    }
  },
}
const triggeredTokens = new Set<string>()

// ---------------------------------------------------------------------------
// Chunked IPC (Docker-gated): oversized outputs survive, timeouts do not kill the session.
// ---------------------------------------------------------------------------

async function dockerReady(): Promise<boolean> {
  try {
    await execFile('docker', ['info', '--format', '{{.ServerVersion}}'], { timeout: 5_000 })
    const { stdout } = await execFile('docker', ['images', '--format', '{{.Repository}}:{{.Tag}}'], { timeout: 5_000 })
    return stdout.split('\n').includes('kovo-worker:v4')
  } catch {
    return false
  }
}

test('chunked IPC: one-shot output >64 KiB hydrates through a tmpfs pointer', async t => {
  if (!(await dockerReady())) {
    t.skip('docker daemon or kovo-worker:v4 image unavailable')
    return
  }
  const backend = new LinuxWorkerBackend({ runId: 'run-v6-verify-ipc-oneshot' })
  const res = await backend.run({
    assignmentId: randomUUID(),
    files: [{ name: 'big.txt', content: 'b'.repeat(120_000) }],
    command: 'cat /evidence/big.txt',
    outputs: [],
    timeoutMs: 30_000,
  }, AbortSignal.timeout(60_000))
  assert.equal(res.exitCode, 0, res.stderr)
  assert.equal(res.stdout.length, 120_000)
})

test('shell_exec: >64 KiB output spills to scratch without terminating the worker session', async t => {
  if (!(await dockerReady())) {
    t.skip('docker daemon or kovo-worker:v4 image unavailable')
    return
  }
  const backend = new LinuxWorkerBackend({ runId: 'run-v6-verify-ipc' })
  const session = await backend.openSession(randomUUID(), AbortSignal.timeout(90_000))
  const shell = session.shellExec!.bind(session)
  try {
    // A genuinely large output: the combined stream spills to the worker scratch (head/tail + outputPath) instead of
    // tripping the host's 64 KiB NDJSON line guard.
    const large = await shell({ command: 'head -c 100000 /dev/zero | tr "\\0" a', timeoutMs: 30_000 }, AbortSignal.timeout(60_000))
    assert.equal(large.exitCode, 0)
    assert.equal(large.truncated, true)
    assert.equal(large.totalBytes, 100_000)
    assert.ok(large.truncated && large.outputPath.startsWith('/'), 'spilled output carries its scratch locator')

    const alive = await shell({ command: 'echo still-alive', timeoutMs: 10_000 }, AbortSignal.timeout(30_000))
    assert.equal(alive.exitCode, 0)
    assert.equal(alive.truncated ? alive.head : alive.stdout, 'still-alive\n')

    const timedOut = await shell({ command: 'sleep 30', timeoutMs: 1_200 }, AbortSignal.timeout(30_000))
    assert.equal(timedOut.exitCode, 124)
    assert.equal(timedOut.timedOut, true)

    const afterTimeout = await shell({ command: 'echo alive-after-timeout', timeoutMs: 10_000 }, AbortSignal.timeout(30_000))
    assert.equal(afterTimeout.exitCode, 0)
    assert.equal(afterTimeout.truncated ? afterTimeout.head : afterTimeout.stdout, 'alive-after-timeout\n')
  } finally {
    await session.close()
  }
})
