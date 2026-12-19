/**
 * Arena / run-cell data-dir lock isolation: a live Kovo server holding `process-lock.sqlite` under `BEGIN EXCLUSIVE`
 * never blocks an arena race (or its LLM pool), and the source `kovo.sqlite` stays byte-identical.
 *
 *   a) `prepareArenaRunDir` loads the profile pool from ONE lock-free startup snapshot while the lock is held (a
 *      direct `new Store(dataDir)` is refused on that same dir), pins `KOVO_CONTAINER_SCRATCH_DIR`, and leaves no
 *      snapshot (no credential copy) behind; the shared `snapshotDataDir` also backs the recall-canary preflight;
 *   b) the ACTUAL `scripts/arena-race.ts` runs a live in-process LLM cell against a loopback target + Synth-LLM model
 *      with the source data dir locked: the cell dials the model (pool from the snapshot), records `role: 'app'`, and
 *      the source `kovo.sqlite` hash is unchanged.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import { prepareArenaRunDir } from '../scripts/lib/arena-run-dir.ts'
import type { DataDirSnapshot } from '../scripts/lib/data-dir-snapshot.mts'
import { scriptedPolicy } from '../scripts/lib/synth-llm/replay-policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import { REPLAY_PROFILE_NAME, seedReplayDataDir } from '../scripts/lib/warm-farm-llm-replay.ts'
import { Store } from '../src/server/store.ts'

const ROOT = resolve(import.meta.dirname, '..')
/** Typed view of the untyped `recall-canary-collect.mjs` preflight snapshot (delegates to `snapshotDataDir`). */
const { snapshotPreflightDataDir } = (await import(
  pathToFileURL(join(ROOT, 'scripts/lib/recall-canary-collect.mjs')).href
)) as { snapshotPreflightDataDir(sourceDir: string, scratchRoot: string): DataDirSnapshot }
const ARENA = join(ROOT, 'scripts', 'arena-race.ts')
const ENGINE = 'coding-swarm-coordinator'
const APP = 'locked-app'
const SESSION = 'arena-lock-isolation'
const MODEL_KEY = `sk-v9-${'f00dcafe'.repeat(4)}`

const roots: string[] = []
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}
const sha256 = (path: string): string =>
  createHash('sha256').update(readFileSync(path)).digest('hex')

let target: Server
let synth: SynthLlmServer
let targetUrl = ''
let dataDir = ''
let lock: DatabaseSync
let sourceHash = ''

before(async () => {
  target = createServer((req, res) => {
    const ok = req.headers.authorization === 'Bearer tok-lock-alice'
    res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(ok ? [{ id: '1' }] : { error: 'unauthenticated' }))
  })
  await new Promise<void>(done => target.listen(0, '127.0.0.1', done))
  targetUrl = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  synth = await createSynthLlmServer()
  // A host-served builtin: this hermetic suite has no worker image (a sandbox that cannot start fails the cell).
  const turn = {
    kind: 'tool_calls' as const,
    calls: [{ name: 'bash', arguments: { command: 'kovo-board note lock isolation' } }],
  }
  synth.registerSession(SESSION, {
    policy: scriptedPolicy([{ ...turn, label: 'lock-isolation' }]),
    seed: 1,
    secrets: [MODEL_KEY],
  })
  dataDir = join(tempDir('kovo-arena-lock-data-'), 'data')
  await seedReplayDataDir(dataDir, synth.baseUrlFor(SESSION), MODEL_KEY)
  sourceHash = sha256(join(dataDir, 'kovo.sqlite'))
  // The "live server": exactly the lock `Store` takes, held for the whole suite.
  lock = new DatabaseSync(join(dataDir, 'process-lock.sqlite'))
  lock.exec('BEGIN EXCLUSIVE')
})

after(async () => {
  lock.exec('COMMIT')
  lock.close()
  target.closeAllConnections()
  target.close()
  await synth.close()
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

describe('arena data-dir isolation under a held process lock', () => {
  it('a direct Store on the locked source dir is refused (the lock is real)', () => {
    assert.throws(() => new Store(dataDir), /Another Kovo server is using this data directory/)
  })

  it('prepareArenaRunDir loads the pool from one snapshot, pins scratch, and leaves the source untouched', () => {
    const runDir = join(tempDir('kovo-arena-lock-run-'), 'run')
    const env: NodeJS.ProcessEnv = {}
    const run = prepareArenaRunDir({ runDir, sourceDataDir: dataDir, profileFilter: '', env })
    assert.equal(run.runDir, runDir)
    assert.equal(run.llmPool.length, 1)
    assert.equal(run.llmPool[0]!.name, REPLAY_PROFILE_NAME)
    assert.equal(run.llmPool[0]!.endpoint, synth.baseUrlFor(SESSION).replace(/\/+$/, ''))
    assert.equal(env.KOVO_CONTAINER_SCRATCH_DIR, join(runDir, 'scratch'))
    assert.ok(existsSync(run.scratchDir))
    assert.deepEqual(
      readdirSync(runDir),
      ['scratch'],
      'the snapshot (and its credential copy) is removed',
    )
    assert.equal(sha256(join(dataDir, 'kovo.sqlite')), sourceHash)
  })

  it('the recall-canary preflight snapshot delegates to the same lock-free primitive', () => {
    const snap = snapshotPreflightDataDir(dataDir, tempDir('kovo-arena-lock-scratch-'))
    try {
      assert.match(snap.dir, /recall-canary-preflight-/)
      assert.ok(existsSync(join(snap.dir, 'kovo.sqlite')))
      assert.ok(
        !existsSync(join(snap.dir, 'process-lock.sqlite')),
        'the process lock is never copied',
      )
    } finally {
      snap.cleanup()
    }
    assert.equal(existsSync(snap.dir), false)
    assert.equal(sha256(join(dataDir, 'kovo.sqlite')), sourceHash)
  })

  it('the real arena-race runs a live LLM cell while the source data dir is locked', async () => {
    const cfg = tempDir('kovo-arena-lock-cfg-')
    const personasJson = join(cfg, 'personas.json')
    writeFileSync(
      personasJson,
      JSON.stringify({
        alice: { headers: { authorization: 'Bearer tok-lock-alice' }, tenant: 'a', role: 'member' },
      }),
    )
    const out = join(cfg, 'race.json')
    const runDir = join(cfg, 'run')
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      KOVO_ALLOW_LOCAL_MODEL: '1',
      KOVO_TMPDIR: tempDir('kovo-arena-lock-tmp-'),
      KOVO_WORKER_CONCURRENCY: '1',
    }
    delete env.NODE_TEST_CONTEXT
    delete env.KOVO_DATA_DIR
    delete env.KOVO_CONTAINER_SCRATCH_DIR
    const argv = [
      ARENA,
      ...['--engines', ENGINE, '--apps', APP, '--target-urls', `${APP}=${targetUrl}`],
      ...['--personas-json', personasJson, '--data-dir', dataDir, '--run-dir', runDir],
      ...['--budget', '1', '--local', '--skip-smoke', '--out', out],
    ]
    const child = spawn(process.execPath, argv, {
      cwd: ROOT,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stderr = ''
    child.stderr.on('data', (c: Buffer) => (stderr += c.toString('utf8')))
    child.stdout.resume()
    await new Promise<void>(done => child.on('close', () => done()))
    assert.ok(existsSync(out), `no race JSON\n${stderr}`)
    const doc = JSON.parse(readFileSync(out, 'utf8')) as {
      complete: boolean
      errors: unknown[]
      results: Array<Record<string, unknown>>
    }
    assert.deepEqual(doc.errors, [], stderr)
    assert.equal(doc.complete, true)
    assert.equal(doc.results.length, 1)
    assert.equal(doc.results[0]!.role, 'app')
    assert.match(stderr, new RegExp(`run-dir=${runDir} llm-pool=1`))
    assert.doesNotMatch(stderr, /Another Kovo server/)
    assert.ok(
      synth.getTelemetry(SESSION).requests >= 1,
      'the cell dialed the snapshot-loaded model',
    )
    assert.equal(
      sha256(join(dataDir, 'kovo.sqlite')),
      sourceHash,
      'source kovo.sqlite byte-identical',
    )
    const left = existsSync(runDir) ? readdirSync(runDir) : [] // an empty run dir is pruned at exit
    assert.ok(
      !left.some(n => n.startsWith('data-snapshot-')),
      `snapshot removed: ${left.join(',')}`,
    )
  })
})
