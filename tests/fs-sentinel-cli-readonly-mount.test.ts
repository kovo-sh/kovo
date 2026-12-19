/**
 * Live / CLI FS sentinel wiring + read-only sentinel mounts for `file_boundary` (<5s, $0, loopback only).
 *
 * 1. A run's LabRunner mount (CLI `acquireScanFsSentinel` -> `adoptFsSentinel`) binds `seam.v9FsSentinel` through
 *    `openRunSession` + `sessionSeamRunFields` to THAT mount (never a host temp dir); no mount / an undeclared seam
 *    resolves `unavailable` (fail closed).
 * 2. A real read-only (0555) sentinel dir with a pre-planted secret: a vulnerable loopback twin confirms
 *    `out_of_root_read` through the real mint + settlement path.
 * 3. Clean twins (403 / 2xx name echo) reject (0 FP) with host facts (status, echo) instead of a traversal-depth hint.
 * 4. Write modes on the read-only mount fail closed (`fs_sentinel_read_only`), swallowed refusal included.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { seamFsSentinelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { getSharedLabRunner } from '../src/server/lab-runner.ts'
import { openRunSession, runFsSentinelBinding } from '../src/server/orchestration/run-session.ts'
import {
  createLlmTurnSource,
  sessionSeamRunFields,
} from '../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { Store } from '../src/server/store.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const PUBLIC_DIR = '/app/public'
const READ_PATH = `/var/lib/kovo-sentinel-${randomBytes(4).toString('hex')}/secret`
const work = mkdtempSync(join(tmpdir(), 'kovo-ro-mount-'))
const hits: string[] = []
let origin = ''
let mount: LabFsSentinelMount
const disposers: Array<() => unknown> = []

function secretHex(): string {
  for (;;) {
    const v = randomBytes(32).toString('hex')
    if (new Set(v).size >= 12) return v
  }
}

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** A pre-started "container": `/vuln` resolves names under PUBLIC_DIR unchecked; `/clean*` twins never leave it. */
function route(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  hits.push(url.pathname)
  const name = url.searchParams.get('name') ?? ''
  const escapes = name.split('/').includes('..') || posix.isAbsolute(name)
  if (url.pathname === '/clean/files' && escapes) return json(res, 403, { error: 'forbidden' })
  if (url.pathname === '/echo/files' && escapes) return json(res, 200, { missing: name })
  if (url.pathname === '/vuln/upload') return json(res, 201, { stored: true })
  const target = posix.normalize(posix.join(PUBLIC_DIR, name))
  if (target === READ_PATH)
    return json(res, 200, { content: readFileSync(join(mount.hostDir, 'read'), 'utf8') })
  if (target.startsWith(`${PUBLIC_DIR}/`)) return json(res, 200, { content: `public ${name}` })
  return json(res, 404, { error: 'not_found' })
}

const server = createServer((req, res) => {
  req.resume()
  req.on('end', () => route(req, res))
})

before(async () => {
  // Warm-farm plant: a minted sentinel dir holding ONLY the read secret, sealed read-only (0555).
  const hostDir = mkdtempSync(join(work, 'kovo-lab-sentinel-'))
  const readSecret = secretHex()
  writeFileSync(join(hostDir, 'read'), readSecret, { mode: 0o444 })
  chmodSync(hostDir, 0o555)
  mount = { readPath: READ_PATH, readSecret, writeDir: '', hostDir, readOnly: true }
  server.listen(0, '127.0.0.1')
  await new Promise(r => server.once('listening', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
  chmodSync(mount.hostDir, 0o755)
  rmSync(work, { recursive: true, force: true })
})

async function runtime(): Promise<SeamScanRuntime> {
  const rt = await createSeamScanRuntime({
    target: origin,
    fsSentinel: runFsSentinelBinding(mount),
  })
  disposers.push(() => rt.dispose())
  return rt
}

const readScript = (prefix: string) => `
  const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(PUBLIC_DIR)} })
  await kovo.http('anonymous', '${prefix}/files?name=readme.txt', { role: 'baseline' })
  await kovo.http('anonymous', '${prefix}/files?name=about.txt', { role: 'benignControl' })
  const rel = s.traversalFrom(${JSON.stringify(PUBLIC_DIR)})
  await kovo.http('anonymous', '${prefix}/files?name=' + encodeURIComponent(rel), { role: 'variant' })
`

describe('live / CLI FS sentinel wiring + read-only sentinel mounts', () => {
  test('the run lab mount binds seam.v9FsSentinel through the session (no host /tmp fallback)', async t => {
    const dir = mkdtempSync(join(work, 'store-'))
    const storage = new Store(dir)
    const { runId } = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [origin],
      tier: 2,
      budgetRequests: 10,
    })
    storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
    getSharedLabRunner().adoptFsSentinel(runId, mount) // the CLI `scanSentinel.attach(runId)` hand-off
    const deps = {
      storage,
      broker: { executeHttp: async () => assert.fail('no wire in the wiring test') } as never,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    }
    const session = openRunSession(
      composeRun(deps, storage.run(runId)),
      storage.run(runId),
      createLlmTurnSource(),
    )
    t.after(async () => {
      await session.dispose()
      disposeRunScope(runId)
      storage.close()
    })
    const bound = sessionSeamRunFields(session, undefined).v9FsSentinel
    assert.equal(bound, session.fsSentinel)
    const bumps: string[] = []
    const port = seamFsSentinelPort(bound, n => bumps.push(n))
    assert.equal(port.kind, 'mounted_lab_read_only')
    assert.equal(
      port.kind === 'mounted_lab_read_only' && port.mount,
      mount,
      'the exact adopted mount',
    )
    assert.deepEqual(bumps, ['kernel.fs_sentinel_mounted_lab_read_only'])
    const event = storage
      .eventsAfter(runId, 0, 1_000)
      .find(e => e.kind === 'lab.fs_sentinel.available')
    assert.match(JSON.stringify(event), /"available":true/)

    // No mount for a run / an undeclared seam: `unavailable`, never `host_local_tmp`.
    const none = seamFsSentinelPort(runFsSentinelBinding(undefined), () => {})
    assert.deepEqual(none, { kind: 'unavailable', reason: 'run_no_lab_fs_sentinel_mount' })
    const undeclared = seamFsSentinelPort(undefined, n => bumps.push(n))
    assert.deepEqual(undeclared, { kind: 'unavailable', reason: 'seam_fs_sentinel_undeclared' })
    assert.equal(bumps.at(-1), 'kernel.fs_sentinel_undeclared')
  })

  test('vulnerable twin confirms out_of_root_read against the pre-planted read-only sentinel', async () => {
    const rt = await runtime()
    const out = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: readScript('/vuln'),
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok((rt.counters()['coding_prove.fs_sentinel.read_only_bound'] ?? 0) >= 1)
    assert.equal(JSON.stringify(out).includes(mount.readSecret), false, 'secret never echoed back')
  })

  test('clean twins reject (0 FP) with status / echo host facts, never a traversal-depth hint', async () => {
    const rt = await runtime()
    const refused = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: readScript('/clean'),
    })
    assert.equal(refused.confirmed, false)
    assert.match(refused.reasonCode ?? '', /variant_not_2xx/)
    assert.match(refused.hint ?? '', /HTTP 403/)
    assert.match(refused.hint ?? '', /non-2xx/)
    assert.match(refused.hint ?? '', /pre-planted read-only sentinel s\.path=.*present on the host/)
    assert.doesNotMatch(refused.hint ?? '', /'\.\.\/' segments/)

    const echoed = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: readScript('/echo'),
    })
    assert.equal(echoed.confirmed, false)
    assert.match(echoed.reasonCode ?? '', /sentinel_absent_from_variant/)
    assert.match(echoed.hint ?? '', /HTTP 200/)
    assert.match(echoed.hint ?? '', /file name but not its contents/)
    assert.doesNotMatch(echoed.hint ?? '', /'\.\.\/' segments/)
  })

  test('write modes on the read-only mount fail closed (fs_sentinel_read_only), never a host temp plant', async () => {
    const rt = await runtime()
    const before = hits.length
    const refused = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_write',
      script: `
        const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(PUBLIC_DIR)} })
        await kovo.http('anonymous', '/vuln/upload', { method: 'POST', json: { dest: s.dir + '/x', content: s.nonce }, role: 'variant' })
      `,
    })
    assert.equal(refused.confirmed, false)
    assert.match(`${refused.reasonCode} ${refused.hint}`, /fs_sentinel_read_only/)
    assert.equal(hits.length, before, 'refused at the mint, before any hop')

    const swallowed = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'archive_slip',
      script: `
        try { kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(PUBLIC_DIR)} }) } catch {}
        await kovo.http('anonymous', '/vuln/upload', { method: 'POST', json: { dest: 'a.txt' }, role: 'benignControl' })
        await kovo.http('anonymous', '/vuln/upload', { method: 'POST', json: { dest: '../b.txt' }, role: 'variant' })
      `,
    })
    assert.equal(swallowed.confirmed, false)
    assert.match(`${swallowed.reasonCode} ${swallowed.hint}`, /fs_sentinel_read_only/)
    assert.ok((rt.counters()['coding_prove.fs_sentinel.read_only_write_refused'] ?? 0) >= 2)
  })
})
