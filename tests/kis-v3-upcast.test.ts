/**
 * c111 W0-B: KIS v3 content-addressed storage (`kis-cas/v3` + `kis_exchanges`) through the single reader.
 *
 *  - A run's growing-ledger capsules store each large exchange body ONCE (`(run_id, sha256)`), not once per attempt.
 *  - Legacy v1 (plain JSON) and v2 (`kis-tagged/v1`) rows upcast deterministically to the very capsule a v3 row hydrates.
 *  - A corrupt or missing `kis_exchanges` body refuses the whole capsule (fail closed), also in `check-kis-flips`.
 *  - `UNIQUE (run_id, attempt_index)` holds, and a legacy DB with a duplicate index is renumbered on reopen.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test, { type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { newRun } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'
import {
  type KernelInputSnapshotV1,
  KIS_RECORD_CODEC,
  readKernelInputSnapshot,
  recordKernelCall,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import {
  KIS_CAS_CODEC,
  sqliteKisExchangeResolvers,
} from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FLIPS_CLI = join(REPO_ROOT, 'scripts', 'check-kis-flips.mts')
const ORIGIN = 'https://app.kis-v3-fixture.example'
/** Distinct multi-KiB HTML bodies (each far above the inline threshold). */
const page = (n: number): string =>
  `<html><body>${`<p>listing row ${n}</p>`.repeat(4000)}</body></html>`

/** A capsule whose ledger cites `attempt + 1` exchanges (the run's growing transcript; storage-only oracle family). */
function capsule(attempt: number): KernelInputSnapshotV1 {
  const facts = Array.from({ length: attempt + 1 }, (_, i) => ({
    exchangeId: `ex-${i}`,
    seq: i,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    actorPersona: null,
    actorTenant: null,
    body: page(i),
  }))
  return {
    schemaVersion: 1,
    oracle: 'kis_v3_storage_fixture',
    opId: `op-${attempt}`,
    outcome: 'rejected',
    reasonCode: 'no_leak',
    failedStage: 'canary',
    facts,
    personas: [],
    claims: { probe: `ex-${attempt}`, anonControls: [], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'no_leak', rejectedBy: 'canary', reason: 'no leak' },
  } as unknown as KernelInputSnapshotV1
}

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kis-v3-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const data = join(dir, 'data')
  const store = new Store(data)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'kis-v3',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const runId = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'kis',
      capabilityTier: 2,
    }),
  ).id
  return { data, dbPath: join(data, 'kovo.sqlite'), store, runId }
}

const count = (store: Store, sql: string): number =>
  Number((store.client.prepare(sql).get() as { n: number }).n)

test('v3: a growing-ledger run stores each exchange body once and hydrates verbatim through the single reader', t => {
  const { store, runId } = harness(t)
  try {
    for (let attempt = 0; attempt < 4; attempt++) {
      const saved = saveKernelInputSnapshot(store, capsule(attempt), { runId })
      assert.equal(saved.saved, true)
    }
    // O(N): 4 attempts cite 1 + 2 + 3 + 4 = 10 bodies, but only the 4 distinct ones are stored.
    assert.equal(count(store, 'SELECT COUNT(*) AS n FROM kis_exchanges'), 4)
    const rows = store.listKernelInputSnapshots(runId)
    assert.deepEqual(
      rows.map(r => r.attemptIndex),
      [0, 1, 2, 3],
    )
    for (const [attempt, row] of rows.entries()) {
      assert.equal(JSON.parse(row.snapshotJson).codec, KIS_CAS_CODEC)
      assert.ok(
        Buffer.byteLength(row.snapshotJson) < 4096,
        'bodies live in kis_exchanges, not snapshot_json',
      )
      const read = readKernelInputSnapshot(row.snapshotJson, sha =>
        store.readKisExchange(runId, sha),
      )
      assert.ok(read.ok, JSON.stringify(read))
      assert.equal(read.storage, 'v3_content_addressed')
      assert.deepEqual(
        read.snapshot,
        parseKernelInputSnapshot(JSON.stringify(sanitizeKernelInputSnapshot(capsule(attempt)))),
      )
      // Without the run's bodies a v3 capsule is refused (never a partially hydrated kernel input).
      assert.equal(parseKernelInputSnapshot(row.snapshotJson), null)
    }
  } finally {
    store.close()
  }
})

test('upcast: legacy v1 plain and v2 tagged rows hydrate to the exact capsule a v3 row does', t => {
  const { store, runId } = harness(t)
  try {
    saveKernelInputSnapshot(store, capsule(2), { runId })
    const [v3Row] = store.listKernelInputSnapshots(runId)
    const v3 = readKernelInputSnapshot(v3Row!.snapshotJson, sha =>
      store.readKisExchange(runId, sha),
    )
    assert.ok(v3.ok)
    const clean = sanitizeKernelInputSnapshot(capsule(2))
    const v2 = readKernelInputSnapshot(
      JSON.stringify(recordKernelCall({ ...clean, codec: KIS_RECORD_CODEC })),
      () => null,
    )
    const v1 = readKernelInputSnapshot(JSON.stringify(clean), () => null)
    assert.ok(v2.ok && v1.ok)
    assert.equal(v2.storage, 'v2_tagged')
    assert.equal(v1.storage, 'v1_plain')
    assert.deepEqual(v2.snapshot, v3.snapshot)
    assert.deepEqual(v1.snapshot, v3.snapshot)
    // Deterministic: re-reading the same legacy bytes yields the same capsule.
    assert.deepEqual(
      readKernelInputSnapshot(JSON.stringify(clean), () => null),
      v1,
    )
    // A v2 record never carries a content-addressed reference; an unknown codec is refused.
    const forged = JSON.stringify({ ...JSON.parse(v3Row!.snapshotJson), codec: KIS_RECORD_CODEC })
    assert.deepEqual(
      readKernelInputSnapshot(forged, sha => store.readKisExchange(runId, sha)),
      { ok: false, reason: 'malformed_record' },
    )
    assert.deepEqual(
      readKernelInputSnapshot(JSON.stringify({ ...clean, codec: 'kis-cas/v999' }), () => null),
      {
        ok: false,
        reason: 'unknown_codec',
      },
    )
  } finally {
    store.close()
  }
})

test('fail closed: a corrupt or missing kis_exchanges body refuses the capsule (reader and check-kis-flips)', async t => {
  const { store, runId, dbPath } = harness(t)
  saveKernelInputSnapshot(store, capsule(1), { runId })
  const [row] = store.listKernelInputSnapshots(runId)
  const resolve = (sha: string) => store.readKisExchange(runId, sha)
  assert.ok(readKernelInputSnapshot(row!.snapshotJson, resolve).ok)
  const [victim] = store.client
    .prepare('SELECT sha256 FROM kis_exchanges ORDER BY sha256 LIMIT 1')
    .all() as Array<{ sha256: string }>
  store.client
    .prepare("UPDATE kis_exchanges SET body = body || ' ' WHERE sha256 = ?")
    .run(victim!.sha256)
  assert.deepEqual(readKernelInputSnapshot(row!.snapshotJson, resolve), {
    ok: false,
    reason: 'digest_mismatch',
  })
  // A legacy-shaped (v1) row in the same run still replays beside it.
  store.client
    .prepare(
      'INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, op_id, outcome, reason_code, ' +
        "snapshot_json, created_at) VALUES ('legacy', ?, 1, 'kis_v3_storage_fixture', NULL, 'rejected', 'no_leak', ?, '2026-01-01')",
    )
    .run(runId, JSON.stringify(sanitizeKernelInputSnapshot(capsule(0))))
  store.close()

  const flips = await spawnAsync(t, process.execPath, [FLIPS_CLI, '--sqlite', dbPath, '--json'], {
    cwd: REPO_ROOT,
    signal: t.signal,
  })
  assert.equal(flips.status, 0, flips.stderr)
  const { totals, integrityReasons } = JSON.parse(flips.stdout) as {
    totals: Record<string, number>
    integrityReasons: Record<string, number>
  }
  assert.equal(totals.snapshots, 2)
  assert.equal(totals.integrityRejected, 1)
  assert.deepEqual(integrityReasons, { digest_mismatch: 1 })
  assert.equal(totals.legacyUpcast, 1)
  assert.equal(totals.unsupportedOracle, 1)

  using raw = new DatabaseSync(dbPath)
  raw.prepare('DELETE FROM kis_exchanges WHERE sha256 = ?').run(victim!.sha256)
  const resolvers = sqliteKisExchangeResolvers(raw)
  assert.deepEqual(readKernelInputSnapshot(row!.snapshotJson, resolvers(runId)), {
    ok: false,
    reason: 'missing_exchange',
  })
})

test('UNIQUE (run_id, attempt_index) holds; a legacy duplicate index is renumbered on reopen', t => {
  const { store, runId, data, dbPath } = harness(t)
  saveKernelInputSnapshot(store, capsule(0), { runId })
  saveKernelInputSnapshot(store, capsule(0), { runId })
  // Re-saving identical bodies is idempotent in kis_exchanges (one row per run digest).
  assert.equal(count(store, 'SELECT COUNT(*) AS n FROM kis_exchanges'), 1)
  const insertDuplicate = () =>
    store.client
      .prepare(
        'INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, ' +
          "op_id, outcome, reason_code, snapshot_json, created_at) VALUES (?, ?, 0, 'tenancy_canary', NULL, 'rejected', NULL, '{}', ?)",
      )
      .run(randomUUID(), runId, '2026-01-01')
  assert.throws(insertDuplicate, /UNIQUE/)
  store.close()

  // A pre-W0-B data dir: plain index, a duplicate attempt index already on disk.
  {
    using raw = new DatabaseSync(dbPath)
    raw.exec(
      'DROP INDEX kernel_input_snapshots_run_attempt; ' +
        'CREATE INDEX kernel_input_snapshots_run ON kernel_input_snapshots (run_id, attempt_index); DROP TABLE kis_exchanges;',
    )
    raw
      .prepare(
        'INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, op_id, outcome, reason_code, snapshot_json, ' +
          "created_at) VALUES ('zz-dup', ?, 1, 'tenancy_canary', NULL, 'rejected', NULL, '{}', '9999-01-01')",
      )
      .run(runId)
  }
  for (let i = 0; i < 2; i++) {
    const reopened = new Store(data)
    try {
      const rows = reopened.listKernelInputSnapshots(runId)
      assert.deepEqual(
        rows.map(r => r.attemptIndex),
        [0, 1, 2, 3].slice(0, 3 + i),
      )
      assert.equal(rows[2]!.id, 'zz-dup')
      assert.doesNotThrow(() => Store.verifySchema(reopened.client))
      const next = saveKernelInputSnapshot(reopened, capsule(0), { runId })
      assert.equal(next.saved && next.row.attemptIndex, 3 + i)
    } finally {
      reopened.close()
    }
  }
})
