/**
 * `KIS_SNAPSHOT_JSON_CEILING` bounds the persisted post-CAS (`kis-cas/v3`) `snapshot_json`, not the logical inline size:
 *  - a capsule > 4 MiB inline (large bodies re-carried across facts / prior-run grants) persists compactly through
 *    content-addressed externalization and hydrates back byte-identically through the single reader;
 *  - large parsed JSON subtrees (many small leaves) are content-addressed too, so they persist compactly as well;
 *  - a capsule whose post-CAS JSON is still > 4 MiB fails closed whole (`snapshot_over_cap`, nothing persisted).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { KIS_SNAPSHOT_JSON_CEILING } from '../src/server/run-safety-budgets.ts'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'
import {
  type KernelInputSnapshotV1,
  KIS_ARM_IDENTITY_SCHEMA_VERSION,
  KIS_RECORD_CODEC,
  type KisStoreLike,
  readKernelInputSnapshot,
  recordKernelCall,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  KIS_CAS_CODEC,
  kisInsertExchangeResolver,
} from '../src/server/verify/replay/kis-v3-store-codec.ts'

const ORIGIN = 'https://app.kis-cas-ceiling.example'

function capsule(bodies: readonly string[]): KernelInputSnapshotV1 {
  return {
    schemaVersion: 1,
    // A post-W1 capture: every fact records its arm identity (none minted here: `fact_log_unbound`).
    armIdentitySchemaVersion: KIS_ARM_IDENTITY_SCHEMA_VERSION,
    oracle: 'kis_cas_ceiling_fixture',
    opId: 'op-0',
    outcome: 'rejected',
    reasonCode: 'no_leak',
    failedStage: 'canary',
    facts: bodies.map((body, i) => ({
      exchangeId: `ex-${i}`,
      seq: i,
      origin: ORIGIN,
      method: 'GET',
      path: '/',
      status: 200,
      actorPersona: null,
      actorTenant: null,
      body,
      armIdentity: { kind: 'unattested', reason: 'fact_log_unbound' },
    })),
    personas: [],
    claims: { probe: 'ex-0', anonControls: [], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'no_leak', rejectedBy: 'canary', reason: 'no leak' },
  } as unknown as KernelInputSnapshotV1
}

function memoryStore() {
  const rows: KernelInputSnapshotRow[] = []
  const inserts: Parameters<KisStoreLike['insertKernelInputSnapshot']>[0][] = []
  const store: KisStoreLike = {
    insertKernelInputSnapshot: insert => {
      inserts.push(insert)
      const row = {
        ...insert,
        id: `kis-${rows.length}`,
        attemptIndex: rows.length,
        createdAt: new Date(0).toISOString(),
      } as KernelInputSnapshotRow
      rows.push(row)
      return row
    },
  }
  return { store, rows, inserts }
}

const inlineBytes = (s: KernelInputSnapshotV1): number =>
  Buffer.byteLength(
    JSON.stringify(
      recordKernelCall({ ...sanitizeKernelInputSnapshot(s), codec: KIS_RECORD_CODEC }),
    ),
  )

test('a > 4 MiB inline capsule of re-carried large bodies persists as compact kis-cas/v3 and hydrates losslessly', () => {
  // 3 distinct 512 KiB bodies, each re-carried 4x (a growing ledger + prior-run grants): ~6 MiB inline.
  const distinct = [0, 1, 2].map(n => `<html>${`<p>row ${n}</p>`.repeat(512 * 80)}</html>`)
  const s = capsule(Array.from({ length: 12 }, (_, i) => distinct[i % 3]!))
  assert.ok(inlineBytes(s) > KIS_SNAPSHOT_JSON_CEILING, 'fixture is over cap inline')
  const { store, rows, inserts } = memoryStore()
  const saved = saveKernelInputSnapshot(store, s, { runId: 'run-cas' })
  assert.equal(saved.saved, true)
  assert.equal(rows.length, 1)
  const [row] = rows
  assert.equal(JSON.parse(row!.snapshotJson).codec, KIS_CAS_CODEC)
  assert.ok(Buffer.byteLength(row!.snapshotJson) <= KIS_SNAPSHOT_JSON_CEILING)
  const bodies = inserts[0]!.exchanges.filter(e => e.body.startsWith('<html>'))
  assert.equal(bodies.length, 3, 'each distinct body is stored once')
  const read = readKernelInputSnapshot(
    row!.snapshotJson,
    kisInsertExchangeResolver(inserts[0]!.exchanges),
  )
  assert.ok(read.ok, JSON.stringify(read))
  assert.equal(read.storage, 'v3_content_addressed')
  assert.equal(JSON.stringify(read.snapshot), JSON.stringify(sanitizeKernelInputSnapshot(s)))
})

test('many distinct sub-4 KiB bodies persist through subtree externalization (no leaf crosses the leaf threshold)', () => {
  const pad = 'y'.repeat(3800)
  const s = capsule(Array.from({ length: 1200 }, (_, i) => `${i}:${pad}`))
  assert.ok(inlineBytes(s) > KIS_SNAPSHOT_JSON_CEILING, 'fixture is over cap inline')
  const { store, rows, inserts } = memoryStore()
  const saved = saveKernelInputSnapshot(store, s, { runId: 'run-cas' })
  assert.equal(saved.saved, true)
  const read = readKernelInputSnapshot(
    rows[0]!.snapshotJson,
    kisInsertExchangeResolver(inserts[0]!.exchanges),
  )
  assert.ok(read.ok, JSON.stringify(read))
  assert.equal(JSON.stringify(read.snapshot), JSON.stringify(sanitizeKernelInputSnapshot(s)))
})

test('a capsule whose post-CAS snapshot JSON is still over the ceiling fails closed whole', () => {
  // The capsule root always stays inline: > 4 MiB of small top-level fields is still over the ceiling post-CAS.
  const wide = Object.fromEntries(
    Array.from({ length: 70_000 }, (_, i) => [`k${i}`, `${'y'.repeat(50)}${i}`]),
  )
  const s = { ...capsule([]), ...wide } as KernelInputSnapshotV1
  const { store, rows } = memoryStore()
  const saved = saveKernelInputSnapshot(store, s, { runId: 'run-cas' })
  assert.ok(!saved.saved && saved.reason === 'snapshot_over_cap')
  assert.ok(saved.bytes > KIS_SNAPSHOT_JSON_CEILING)
  assert.equal(rows.length, 0)
})
