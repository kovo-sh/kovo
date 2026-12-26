/**
 * `kis-cas/v3` externalizes large parsed JSON subtrees (not only large string leaves): a capsule re-carrying hundreds of
 * prior-run grant facts whose parsed `responseJson` trees are made of many SMALL leaves persists far below the 4 MiB
 * `snapshot_over_cap` ceiling, and hydrates back deep-equal through the single reader (digest-verified, fail closed).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { KIS_SNAPSHOT_JSON_CEILING } from '../src/server/run-safety-budgets.ts'
import type { KisExchangeBlob } from '../src/server/store.ts'
import {
  inlineKernelInputSnapshot,
  type KernelInputSnapshotV1,
  KIS_ARM_IDENTITY_SCHEMA_VERSION,
  KIS_RECORD_CODEC,
  type KisStoreLike,
  readKernelInputSnapshot,
  recordKernelCall,
  replayKernelRecord,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  externalizeKisExchanges,
  KIS_CAS_CODEC,
  KIS_INLINE_ONLY,
  kisInsertExchangeResolver,
} from '../src/server/verify/replay/kis-v3-store-codec.ts'

const ORIGIN = 'https://app.kis-subtree.example'

/** One parsed JSON page of `rows` records, every leaf < 64 bytes (no string leaf reaches the 4 KiB leaf threshold). */
function responseJson(grant: number, rows: number): unknown {
  return {
    totalFilteredRecords: rows,
    pageItems: Array.from({ length: rows }, (_, r) => ({
      id: grant * 1000 + r,
      accountNo: `000${grant}-${r}`,
      status: { id: 300, code: 'loanStatusType.active', value: 'Active' },
      principal: 1000 + r,
      tags: new Set([`g${grant}`, `r${r % 7}`]),
      dates: [2026, 12, r % 28],
    })),
  }
}

function priorRunGrantsCapsule(grants: number, rows: number): KernelInputSnapshotV1 {
  return {
    schemaVersion: 1,
    // A post-W1 capture: every fact records its arm identity (none minted here: `fact_log_unbound`).
    armIdentitySchemaVersion: KIS_ARM_IDENTITY_SCHEMA_VERSION,
    oracle: 'flow_canary',
    opId: 'op-0',
    outcome: 'rejected',
    reasonCode: 'no_leak',
    failedStage: 'canary',
    facts: Array.from({ length: grants }, (_, i) => ({
      exchangeId: `ex-${i}`,
      seq: i,
      origin: ORIGIN,
      method: 'GET',
      path: `/api/v1/loans?page=${i}`,
      status: 200,
      actorPersona: null,
      actorTenant: null,
      responseJson: responseJson(i, rows),
      headers: new Map([['content-type', 'application/json']]),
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
  const inserts: Parameters<KisStoreLike['insertKernelInputSnapshot']>[0][] = []
  const store: KisStoreLike = {
    insertKernelInputSnapshot: insert => {
      inserts.push(insert)
      return {
        ...insert,
        id: 'kis-0',
        attemptIndex: 0,
        createdAt: new Date(0).toISOString(),
      } as never
    },
  }
  return { store, inserts }
}

const inlineBytes = (s: KernelInputSnapshotV1): number =>
  Buffer.byteLength(
    JSON.stringify(
      recordKernelCall({ ...sanitizeKernelInputSnapshot(s), codec: KIS_RECORD_CODEC }),
    ),
  )

test('205 prior-run grants of large parsed responseJson (> 4.5 MB inline) persist compactly and hydrate deep-equal', () => {
  const s = priorRunGrantsCapsule(205, 120)
  const rawBytes = inlineBytes(s)
  assert.ok(rawBytes > 4.5e6, `fixture is ${rawBytes} B inline (> 4.5 MB)`)
  const { store, inserts } = memoryStore()
  const saved = saveKernelInputSnapshot(store, s, { runId: 'run-subtree' })
  assert.ok(saved.saved, JSON.stringify(saved))
  const [insert] = inserts
  const persisted = Buffer.byteLength(insert!.snapshotJson)
  assert.ok(persisted < KIS_SNAPSHOT_JSON_CEILING / 100, `snapshot_json is ${persisted} B`)
  assert.equal(JSON.parse(insert!.snapshotJson).codec, KIS_CAS_CODEC)
  // Every blob is bounded: subtree externalization is bottom-up, so no body re-carries an externalized child.
  assert.ok(insert!.exchanges.every(b => b.body.length < rawBytes / 10))
  const read = readKernelInputSnapshot(
    insert!.snapshotJson,
    kisInsertExchangeResolver(insert!.exchanges),
  )
  assert.ok(read.ok, JSON.stringify(read))
  assert.equal(read.storage, 'v3_content_addressed')
  const clean = sanitizeKernelInputSnapshot(s)
  assert.deepStrictEqual(read.snapshot, clean)
  // Replays cleanly into the kernel input (Map / Set leaves restored, not their tagged JSON).
  const facts = read.snapshot.facts as unknown as Array<{
    headers: unknown
    responseJson: { pageItems: Array<{ tags: unknown }> }
  }>
  assert.ok(facts[204]!.headers instanceof Map)
  assert.ok(facts[204]!.responseJson.pageItems[3]!.tags instanceof Set)
  // The hydrated capsule re-encodes to a self-contained (v2) capsule that replays identically with no blob backing.
  const inline = readKernelInputSnapshot(
    JSON.stringify(inlineKernelInputSnapshot(read.snapshot)),
    KIS_INLINE_ONLY,
  )
  assert.ok(inline.ok)
  assert.deepStrictEqual(inline.snapshot, clean)
})

test('subtree externalization is deterministic and deduplicates re-carried facts', () => {
  const s = priorRunGrantsCapsule(4, 80)
  const doubled = { ...s, facts: [...s.facts, ...s.facts] } as KernelInputSnapshotV1
  const enc = recordKernelCall(doubled)
  const a = externalizeKisExchanges(enc),
    b = externalizeKisExchanges(enc)
  assert.equal(JSON.stringify(a.tree), JSON.stringify(b.tree))
  assert.deepEqual(a.exchanges, b.exchanges)
  const once = externalizeKisExchanges(recordKernelCall(s))
  assert.equal(a.exchanges.length, once.exchanges.length, 're-carried facts cite the same blobs')
  assert.ok(once.exchanges.length >= 4, 'each fact responseJson is externalized')
})

test('a missing, tampered, or non-JSON subtree body refuses the whole capsule', () => {
  const s = priorRunGrantsCapsule(3, 80)
  const { store, inserts } = memoryStore()
  assert.ok(saveKernelInputSnapshot(store, s, { runId: 'run-subtree' }).saved)
  const [insert] = inserts
  const json = insert!.snapshotJson
  const blobs = insert!.exchanges
  assert.deepEqual(readKernelInputSnapshot(json, KIS_INLINE_ONLY), {
    ok: false,
    reason: 'missing_exchange',
  })
  const tamper = (f: (b: KisExchangeBlob) => string) =>
    readKernelInputSnapshot(json, sha => {
      const blob = blobs.find(b => b.sha256 === sha)
      return blob ? f(blob) : null
    })
  assert.deepEqual(
    tamper(b => b.body.replace('Active', 'Closed')),
    { ok: false, reason: 'digest_mismatch' },
  )
  // A subtree reference whose (digest-matching) body is not JSON is a malformed record, never a guessed value.
  const body = '{not json'
  const bad: KisExchangeBlob = { sha256: createHash('sha256').update(body).digest('hex'), body }
  const forged = JSON.stringify({
    ...JSON.parse(json),
    facts: { $kis: 'subtree', sha256: bad.sha256 },
  })
  assert.deepEqual(readKernelInputSnapshot(forged, kisInsertExchangeResolver([bad])), {
    ok: false,
    reason: 'malformed_record',
  })
  // A v2 (`kis-tagged/v1`) record never carries a subtree reference.
  assert.throws(() => replayKernelRecord({ $kis: 'subtree', sha256: bad.sha256 }), TypeError)
})
