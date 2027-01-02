/**
 * Storage GC regression pins (artifact TTL purge + liveness snapshot):
 *
 *  1. TTL evidence unlinks go through the data-dir jail: a symlinked run directory (parent-component
 *     escape) never lets the purge unlink a file outside `<dataDir>`.
 *  2. The protected-evidence snapshot is computed inside the delete transaction: a citation that lands
 *     after the purge started (before its transaction body) still protects the evidence row.
 *  3. A corrupt citation in ANY candidate run rolls the whole evidence stage back before any exchange is
 *     touched (zero deletions).
 *  4. The GC liveness scans run in a read transaction: they succeed while another connection holds the
 *     write lock; only the short pin-sync phase needs it.
 *  5. A liveness reference column holding valid JSON of the wrong shape faults the snapshot (`corrupt_reference`).
 *  6. A GC walk that hits its registered entry ceiling reports `walkTruncated` and degrades completeness.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import {
  ORPHAN_SWEEP_WALK_MAX_ENTRIES,
  TTL_TEMP_PURGE_WALK_MAX_ENTRIES,
} from '../src/server/core/budgets/run-safety-budgets-storage.ts'
import { hiddenText } from '../src/server/core/redact/hidden-text.ts'
import { isEligibleForArtifactTtlPurge } from '../src/server/run-status.ts'
import { purgeExpiredArtifacts } from '../src/server/storage/artifact-ttl.ts'
import type { ArtifactTtlPurgeRequest } from '../src/server/storage/artifact-ttl.ts'
import { collectGcLivenessSnapshot } from '../src/server/storage/repos/evidence-pins.ts'
import { StorageMaintenanceController } from '../src/server/storage/storage-maintenance.ts'
import { tenantBlobSegment } from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { placeRun } from './helpers/place-run.ts'

const ORIGIN = 'https://gc-jail.example.test'
const DAY_MS = 24 * 60 * 60_000

function makeTempStore(
  t: test.TestContext,
  dir = mkdtempSync(join(tmpdir(), 'kovo-gc-jail-')),
): { dir: string; store: Store } {
  const store = new Store(dir)
  t.after(() => {
    try {
      store.close()
    } catch (error) {
      void error
    }
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, store }
}

function seedRun(store: Store, now: number, status: 'complete' | 'running' = 'complete') {
  const projectId = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: `GC ${randomUUID().slice(0, 6)}`,
      seeds: [ORIGIN],
    }),
  ).id
  const created = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId,
      goal: 'Storage GC regression',
      capabilityTier: 2,
    }),
  )
  store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  const discovered = store.run(created.id)
  store.command({
    requestId: randomUUID(),
    runId: created.id,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    capabilityTier: 2,
  })
  const run = store.run(created.id)
  const worker = store.makeWorker(
    run,
    'investigation',
    run.candidates[0]!,
    'GC Worker',
    'Benign canary verification',
  )
  const art = store.addArtifact(run, worker, 'observation', 'aged artifact', 'aged-content')
  store.flushNow()
  placeRun(store, run.id, { status })
  store.client
    .prepare('UPDATE evidence SET created_at = ? WHERE id = ?')
    .run(now - 3 * DAY_MS, art.id)
  return { runId: run.id, evidenceId: art.id }
}

const purgeRequest = (now: number): ArtifactTtlPurgeRequest => ({
  artifactTtlMs: DAY_MS,
  runGuard: { kind: 'terminal_only', protectedRunIds: new Set() },
  pinnedRunIds: new Set(),
  now,
})

const evidenceExists = (store: Store, id: string): boolean =>
  Boolean(store.client.prepare('SELECT 1 AS x FROM evidence WHERE id = ?').get(id))

test('TTL purge never unlinks through a symlinked run directory (parent-component jail escape)', t => {
  const { dir, store } = makeTempStore(t)
  const now = Date.now()
  const seeded = seedRun(store, now)
  const outside = mkdtempSync(join(tmpdir(), 'kovo-gc-outside-'))
  t.after(() => rmSync(outside, { recursive: true, force: true }))
  const bucket = createHash('sha256').update(seeded.evidenceId).digest('hex').slice(0, 2)
  mkdirSync(join(outside, bucket), { recursive: true })
  const victim = join(outside, bucket, `${seeded.evidenceId}.txt`)
  writeFileSync(victim, 'outside-the-data-dir')
  const runDir = join(dir, 'artifacts', seeded.runId)
  rmSync(runDir, { recursive: true, force: true })
  symlinkSync(outside, runDir)

  const result = purgeExpiredArtifacts(store, purgeRequest(now))
  assert.equal(result.artifactsDeleted, 1, 'the aged evidence row itself is still purged')
  assert.equal(existsSync(victim), true, 'file behind the symlinked parent survives')
  assert.equal(
    existsSync(join(outside, bucket)),
    true,
    'shard dir behind the symlink is never removed',
  )
  assert.equal(result.artifactFilesDeleted, 0)
  assert.ok(result.symlinksSkipped >= 1, 'the jail refusal is counted')
})

test('TTL purge computes evidence protection inside the delete transaction (late citation protects)', t => {
  const { store } = makeTempStore(t)
  const now = Date.now()
  const seeded = seedRun(store, now)
  const realTransaction = store.transaction.bind(store)
  let cited = false
  store.transaction = ((fn, options) =>
    realTransaction(() => {
      if (!cited && options?.behavior === 'immediate') {
        cited = true
        store.message(seeded.runId, 'thread-late', 'worker', hiddenText`late citation`, undefined, [
          seeded.evidenceId,
        ])
      }
      return fn()
    }, options)) as Store['transaction']
  const result = purgeExpiredArtifacts(store, purgeRequest(now))
  store.transaction = realTransaction
  assert.equal(cited, true)
  assert.equal(result.artifactsDeleted, 0)
  assert.equal(evidenceExists(store, seeded.evidenceId), true, 'evidence cited mid-purge survives')
})

test('TTL purge: a corrupt citation in any run rolls back every evidence delete before exchanges', t => {
  const { store } = makeTempStore(t)
  const now = Date.now()
  const healthy = seedRun(store, now)
  const corrupt = seedRun(store, now)
  store.message(
    corrupt.runId,
    'thread-corrupt',
    'worker',
    hiddenText`corrupt citation`,
    undefined,
    ['x'],
  )
  store.flushNow()
  store.client
    .prepare('UPDATE messages SET evidence_ids = ? WHERE run_id = ?')
    .run('{not json', corrupt.runId)
  assert.throws(() => purgeExpiredArtifacts(store, { ...purgeRequest(now), exchangeTtlMs: DAY_MS }))
  assert.equal(
    evidenceExists(store, healthy.evidenceId),
    true,
    'healthy run evidence rolled back too',
  )
  assert.equal(evidenceExists(store, corrupt.evidenceId), true)
})

test('GC liveness scans run in a read transaction while another connection holds the write lock', t => {
  const { dir, store } = makeTempStore(t)
  const now = Date.now()
  const active = seedRun(store, now, 'running')
  const locker = new DatabaseSync(join(dir, 'kovo.sqlite'))
  t.after(() => locker.close())
  const phases: string[] = []
  const snapshot = collectGcLivenessSnapshot(store.client, {
    isRunEligibleForGc: isEligibleForArtifactTtlPurge,
    tenantSegment: tenantBlobSegment,
    inWriteTransaction: fn => {
      phases.push('write')
      return store.transaction(fn, { behavior: 'immediate' })
    },
    inReadTransaction: fn => {
      phases.push('read')
      locker.exec('BEGIN IMMEDIATE')
      try {
        return store.transaction(fn, { behavior: 'deferred' })
      } finally {
        locker.exec('ROLLBACK')
      }
    },
    maxBusyAttempts: 1,
    now,
  })
  assert.deepEqual(phases, ['write', 'read'])
  assert.equal(snapshot.status, 'ok')
  if (snapshot.status !== 'ok') return
  assert.equal(snapshot.value.activeRunIds.has(active.runId), true)
  assert.equal(
    snapshot.value.pinnedEvidenceIds.has(active.evidenceId),
    true,
    'read phase sees committed pins',
  )
  assert.ok(snapshot.value.pins.pinned >= 1)
})

test('GC liveness: valid reference JSON of the wrong shape faults; the declared shape protects its ids', t => {
  const { store } = makeTempStore(t)
  seedRun(store, Date.now())
  const snapshotWith = (table: 'findings' | 'facts' | 'retest_runs', raw: string) => {
    const column = table === 'findings' ? 'finding' : 'evidence_ids'
    const client = store.client
    const prepare = client.prepare.bind(client)
    // `retest_runs` needs a replay spec to hold a row, so each table's stored text is served at the read itself.
    client.prepare = (sql =>
      sql === `SELECT ${column} AS raw FROM ${table}`
        ? prepare(`SELECT '${raw}' AS raw`)
        : prepare(sql)) as typeof client.prepare
    try {
      return collectGcLivenessSnapshot(client, {
        isRunEligibleForGc: isEligibleForArtifactTtlPurge,
        tenantSegment: tenantBlobSegment,
        inWriteTransaction: fn => store.transaction(fn, { behavior: 'immediate' }),
        inReadTransaction: fn => store.transaction(fn, { behavior: 'deferred' }),
        maxBusyAttempts: 1,
      })
    } finally {
      client.prepare = prepare
    }
  }
  for (const [table, raw] of [
    ['findings', '["ev-1"]'],
    ['findings', '{"evidenceIds":"ev-1"}'],
    ['findings', '{"evidenceIds":["ev-1",7]}'],
    ['facts', '"ev-1"'],
    ['facts', '{"evidenceIds":["ev-1"]}'],
    ['retest_runs', '{}'],
    ['retest_runs', '[null]'],
  ] as const) {
    const out = snapshotWith(table, raw)
    assert.equal(out.status, 'fault', `${table} ${raw}`)
    if (out.status === 'fault') assert.equal(out.failure.code, 'corrupt_reference')
  }
  for (const [table, raw, cited] of [
    ['findings', '{"id":"f","evidenceIds":[" ev-1 "]}', true],
    ['findings', '{"id":"legacy"}', false],
    ['facts', '["ev-1"]', true],
    ['retest_runs', '["ev-1"]', true],
    ['retest_runs', '[]', false],
  ] as const) {
    const out = snapshotWith(table, raw)
    assert.equal(out.status, 'ok', `${table} ${raw}`)
    if (out.status === 'ok') assert.equal(out.value.referencedArtifacts.has('ev-1'), cited)
  }
})

test('GC walks that hit their registered ceiling report walkTruncated and degrade completeness', t => {
  const { dir, store } = makeTempStore(t, storeScratchDir('kovo-gc-jail-')) // RAM keeps the 75k entries under the 5s budget
  const now = Date.now()
  const tmp = join(dir, 'tmp')
  const scratch = join(dir, 'scratch', 'bulk')
  mkdirSync(tmp, { recursive: true })
  mkdirSync(scratch, { recursive: true })
  for (let i = 0; i <= TTL_TEMP_PURGE_WALK_MAX_ENTRIES; i += 1)
    writeFileSync(join(tmp, `f${i}`), '')
  for (let i = 0; i <= ORPHAN_SWEEP_WALK_MAX_ENTRIES; i += 1)
    writeFileSync(join(scratch, `f${i}`), '')
  const maint = new StorageMaintenanceController({
    store,
    ttlRetention: { kind: 'enabled', policy: { tempFileTtlMs: DAY_MS } },
    walCheckpointIntervalMs: 0,
    maintenanceIntervalMs: 0,
    now: () => now,
  })
  const report = maint.runMaintenanceCycle({ now })
  assert.equal(report.gcAborted, false)
  assert.equal(report.ttl?.walkTruncated, true)
  assert.equal(report.orphans.walkTruncated, true)
  assert.equal(report.completeness.verdict, 'degraded')
  assert.deepEqual(report.completeness.degradedStages, ['gc.walk'])
  assert.deepEqual(
    report.completeness.failures.map(f => [f.stage, f.code]),
    [
      ['gc.ttl', 'walk_truncated'],
      ['gc.orphans', 'walk_truncated'],
    ],
  )
})
