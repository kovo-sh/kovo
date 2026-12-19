/**
 * scripts/durable-blob-sync.mts syncManifest: a Tier-1 push that throws after taking the control-plane lease (a
 * zero-length `--state` file left by a crash mid-write) still releases the lease it owns. Spawns the real script
 * against a 127.0.0.1 loopback Blob stub (lease + Put Blob only; zero live Azure calls).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const SCRIPT = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts/durable-blob-sync.mts',
)
const SAS = 'sv=2023-11-03&sp=cw&sr=c&sig=TESTSIGlease'

/** Lease state of the one control-plane blob, plus every lease action the script sent. */
async function startLeaseStub(t: TestContext) {
  const created = new Set<string>()
  const actions: string[] = []
  let leaseId: string | null = null
  const reply = (res: ServerResponse, status: number, headers: Record<string, string> = {}) =>
    void res.writeHead(status, headers).end()
  const handle = (req: IncomingMessage, res: ServerResponse): void => {
    const url = new URL(req.url ?? '/', 'http://stub')
    const blob = decodeURIComponent(url.pathname.replace(/^\/durable\//, ''))
    if (url.searchParams.get('comp') === 'lease') {
      const action = String(req.headers['x-ms-lease-action'])
      actions.push(action)
      if (action === 'acquire') {
        if (leaseId !== null) return reply(res, 409, { 'x-ms-error-code': 'LeaseAlreadyPresent' })
        leaseId = String(req.headers['x-ms-proposed-lease-id'])
        return reply(res, 201, { 'x-ms-lease-id': leaseId })
      }
      if (req.headers['x-ms-lease-id'] !== leaseId)
        return reply(res, 409, { 'x-ms-error-code': 'LeaseIdMismatchWithLeaseOperation' })
      if (action === 'release') leaseId = null
      return reply(res, 200, leaseId ? { 'x-ms-lease-id': leaseId } : {})
    }
    if (req.headers['if-none-match'] === '*' && created.has(blob))
      return reply(res, 409, { 'x-ms-error-code': 'BlobAlreadyExists' })
    created.add(blob)
    return reply(res, 201, { etag: '"v1"' })
  }
  const listener = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => handle(req, res))
  })
  return { url: `${listener.origin}/durable`, actions, leaseHeld: () => leaseId !== null }
}

function runPush(
  t: TestContext,
  args: readonly string[],
): Promise<{ code: number | null; err: string }> {
  return new Promise(done => {
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [SCRIPT, '--retry-base-ms', '1', ...args],
      {
        env: { PATH: process.env['PATH'] ?? '', KOVO_BLOB_SAS: SAS },
        stdio: ['ignore', 'ignore', 'pipe'],
      },
    )
    let err = ''
    child.stderr?.on('data', (c: Buffer) => (err += c))
    child.on('close', code => done({ code, err }))
  })
}

test('a Tier-1 push whose state file is corrupt releases the lease it took', async t => {
  const home = mkdtempSync(join(tmpdir(), 'blob-sync-corrupt-state-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  mkdirSync(join(home, '.config/kovo'), { recursive: true })
  writeFileSync(join(home, '.config/kovo/pino-rooms.json'), '{"rooms":[]}')
  const stateFile = join(home, 'sync-state.json')
  writeFileSync(stateFile, '') // tmp+rename without fsync: power loss leaves a zero-length state file
  const stub = await startLeaseStub(t)

  const push = await runPush(t, [
    '--tier',
    '1',
    '--home',
    home,
    '--node',
    'n1',
    '--endpoint',
    stub.url,
    '--state',
    stateFile,
  ])

  assert.notEqual(push.code, 0, 'the corrupt state file still fails the push loudly')
  assert.match(push.err, /JSON/, push.err)
  assert.deepEqual(
    stub.actions,
    ['acquire', 'release'],
    'the owned lease is released on the throw path',
  )
  assert.equal(stub.leaseHeld(), false, 'a later push or --failback is not blocked for the 60s TTL')
})
