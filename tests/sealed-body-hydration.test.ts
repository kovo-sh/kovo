/**
 * C105 W0 sealed stored body: a stored exchange body is `complete` only when its content-addressed blob reads back
 * and hashes to the row's `bodySha256`; a missing / unreadable / mismatched blob is `truncated` with a typed reason
 * (never a silent preview), the WorldState backfill feeds such a body only under `x-kovo-truncated` with
 * `v9.worldstate.backfill_body_truncated` telemetry, and verified bodies hydrate past the 8 KiB preview (a 70 KiB body
 * up to the vault's response-body ceiling, cut-flagged there).
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  resolveSealedStoredBody,
  sealedBodyCompleteText,
} from '../src/server/core/http/sealed-stored-body.ts'
import {
  hydrateWireCatalogFromStoredExchanges,
  type WorldStateStore,
} from '../src/server/engine/run-world-state.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://sealed.example'
const sha = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')

function storeWithRun(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sealed-body-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'sealed',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Sealed body.',
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: 1,
    budgetRequests: 50,
    maxRpsPerOrigin: 10,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  const run = store.run(runId)
  const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'Sealed worker', 'Read.')
  const record = (body: string, path = `/api/items/${randomUUID()}`) =>
    store.recordExchange({
      runId,
      assignmentId: worker.id,
      scopeRevision: 1,
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery: path,
      personaHandle: 'persona_a',
      status: 200,
      mediaType: 'application/json',
      reqHeaders: { accept: 'application/json' },
      respHeaders: { 'content-type': 'application/json' },
      body,
      extent: 'whole',
      durationMs: 1,
    })
  return { store, runId, record }
}

test('resolver: complete only on blob read + sha256 match; every other outcome is typed truncation', () => {
  const text = '{"id":"a"}'
  const row = {
    ...{ bodyPreview: text.slice(0, 4), bodyArtifactId: 'blob-x', bodySha256: sha(text) },
    extent: 'whole' as const,
  }
  assert.deepEqual(
    resolveSealedStoredBody(row, () => text),
    { kind: 'complete', text },
  )
  const mismatch = resolveSealedStoredBody(row, () => '{"id":"b"}')
  assert.equal(mismatch.kind, 'truncated')
  assert.equal(mismatch.kind === 'truncated' && mismatch.reason, 'sha256_mismatch')
  assert.equal(mismatch.kind === 'truncated' && mismatch.preview.clippedText, '{"id')
  const unreadable = resolveSealedStoredBody(row, () => {
    throw new Error('ENOENT')
  })
  assert.equal(unreadable.kind === 'truncated' && unreadable.reason, 'blob_unreadable')
  const missing = resolveSealedStoredBody({ ...row, bodyArtifactId: null }, () => text)
  assert.equal(missing.kind === 'truncated' && missing.reason, 'blob_missing')
  assert.deepEqual(
    resolveSealedStoredBody(
      { bodyPreview: '', bodyArtifactId: null, bodySha256: sha(''), extent: 'whole' },
      () => 'x',
    ),
    { kind: 'complete', text: '' },
    'a bodyless row is complete only under the empty digest',
  )
})

test('store getExchange: sealed body is complete on match and typed-truncated on a tampered row', t => {
  const { store, runId, record } = storeWithRun(t)
  const body = `{"items":[${Array.from({ length: 900 }, (_, i) => `{"n":${i}}`).join(',')}]}`
  const saved = record(body)
  const whole = store.getExchange(runId, saved.id)
  assert.deepEqual(whole.sealedBody, { kind: 'complete', text: body })
  assert.equal(sealedBodyCompleteText(whole.sealedBody), body)
  assert.ok(whole.bodyPreview.length < body.length, 'preview is clipped; the sealed body is not')

  store.client
    .prepare('UPDATE broker_exchanges SET body_sha256 = ? WHERE id = ?')
    .run(sha('other'), saved.id)
  const tampered = store.getExchange(runId, saved.id)
  assert.equal(tampered.sealedBody.kind, 'truncated')
  assert.equal(
    tampered.sealedBody.kind === 'truncated' && tampered.sealedBody.reason,
    'sha256_mismatch',
  )

  store.client
    .prepare('UPDATE broker_exchanges SET body_artifact_id = ?, body_sha256 = ? WHERE id = ?')
    .run(`blob-${'0'.repeat(64)}`, sha(body), saved.id)
  const gone = store.getExchange(runId, saved.id)
  assert.equal(gone.sealedBody.kind === 'truncated' && gone.sealedBody.reason, 'blob_unreadable')
})

test('backfill: sealed bodies hydrate past the preview up to the vault ceiling; unverifiable ones are cut-marked', t => {
  const { store, runId, record } = storeWithRun(t)
  const deepId = randomUUID()
  const mid = JSON.stringify({ pad: 'p'.repeat(20 * 1024), item: { id: deepId } })
  const big = JSON.stringify({ pad: 'q'.repeat(70 * 1024) })
  assert.ok(big.length > 70 * 1024)
  const midEx = record(mid, '/api/mid')
  const bigEx = record(big, '/api/big')
  const brokenId = randomUUID()
  const broken = record(JSON.stringify({ id: brokenId }), '/api/broken')
  assert.deepEqual(store.getExchange(runId, bigEx.id).sealedBody, { kind: 'complete', text: big })
  store.client
    .prepare('UPDATE broker_exchanges SET body_sha256 = ? WHERE id = ?')
    .run(sha('x'), broken.id)

  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const storage: WorldStateStore = {
    searchExchanges: (...args) => store.searchExchanges(...args),
    readBlobBytes: (...args) => store.readBlobBytes(...args),
    event: (run, kind, message, detail = {}) => {
      events.push({ kind, detail })
      return store.event(run, kind, message, detail)
    },
  }
  const catalog = new WireTemplateCatalog()
  assert.equal(hydrateWireCatalogFromStoredExchanges(catalog, storage, runId, [ORIGIN], []), 3)

  const frames = catalog.vault.listReplayable()
  const frame = (id: string) => frames.find(f => f.hostExchangeId === id)!
  assert.equal(
    frame(midEx.id).rawResponseBody,
    mid,
    'a 20+ KiB body is kept whole, past the 8 KiB preview',
  )
  assert.equal(frame(midEx.id).responseBodyTruncated, false)
  assert.ok(
    frame(midEx.id).entityIds.includes(deepId),
    'an id beyond the preview window is extracted',
  )
  assert.equal(
    frame(bigEx.id).rawResponseBody?.length,
    64 * 1024,
    '70 KiB hydrates up to the vault ceiling',
  )
  assert.equal(
    frame(bigEx.id).responseBodyTruncated,
    true,
    'the vault ceiling cut is surfaced, never silent',
  )

  assert.equal(frame(broken.id).responseHeaders['x-kovo-truncated'], '1')
  assert.equal(
    frame(broken.id).responseBodyTruncated,
    true,
    'an unverifiable body is never a whole body',
  )

  assert.deepEqual(events, [
    {
      kind: 'v9.worldstate.sealed_blob_hydrated',
      detail: { rows: 2, chars: mid.length + big.length },
    },
    {
      kind: 'v9.worldstate.backfill_body_truncated',
      detail: { rows: 1, reasons: { sha256_mismatch: 1 } },
    },
  ])
})
