/**
 * Schema v16 (<5s, $0): findings fingerprinted while snake_case route words folded to `:id` are re-keyed on open, so a
 * resumed run that confirms the same operation again merges into its stored row and a sibling route stays separate.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import type { Finding } from '../src/domain.ts'
import { computeFindingFingerprint } from '../src/server/core/dedup/finding-fingerprint.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://rekey.example.test'
/** The v15 hash of every `GET /api/<word>` CWE-639 finding. */
const FOLDED_HASH = createHash('sha256').update(`${ORIGIN}|/api/:id|GET||CWE-639`).digest('hex')
const hashOf = (endpoint: string): string =>
  computeFindingFingerprint({ origin: ORIGIN, cwe: 'CWE-639', endpoint, method: 'GET' }).hash

function approvedRun(store: Store) {
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Rekey App',
      environment: 'public',
      seeds: [ORIGIN],
    }),
  )
  const { id: runId } = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Assess',
      capabilityTier: 2,
    }),
  )
  store.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  const discovered = store.run(runId)
  store.command({
    requestId: randomUUID(),
    runId,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    saveProject: true,
    capabilityTier: 2,
  })
  const run = store.run(runId)
  const asset = run.candidates[0]!
  return { run, asset, worker: store.makeWorker(run, 'investigation', asset, 'Worker', 'Probe') }
}

test('v16 re-keys folded fingerprints from recorded exchanges, once and only when unambiguous', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fingerprint-rekey-'))
  let store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run, asset, worker } = approvedRun(store)
  const exchange = (pathAndQuery: string): string =>
    store.recordExchange({
      runId: run.id,
      assignmentId: worker.id,
      scopeRevision: run.scopeRevision,
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery,
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      body: '{}',
      durationMs: 1,
    }).id
  const finding = (endpoint: string, fingerprintHash: string, exchangeIds: string[]) =>
    ({
      id: randomUUID(),
      origin: ORIGIN,
      title: `Cross-account read ${randomUUID()}`,
      status: 'static_verified',
      severity: 'high',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      reason: 'Differential',
      remediation: 'Check ownership',
      evidenceIds: [],
      exchangeIds,
      scopeRevision: run.scopeRevision,
      verificationTier: 'static_verified',
      endpoint,
      method: 'GET',
      fingerprintHash,
    }) as unknown as Finding
  // Rows sharing the folded hash can only coexist in storage when written apart, so each is stamped after its insert.
  const stamp = (endpoint: string, exchangeIds: string[]): string => {
    const f = finding(endpoint, `seed-${randomUUID()}`, exchangeIds)
    store.upsertChainFinding(run, asset.id, f, '', [ORIGIN])
    store.client
      .prepare(
        "UPDATE findings SET fingerprint_hash = ?, finding = json_set(finding, '$.fingerprintHash', ?) WHERE id = ?",
      )
      .run(FOLDED_HASH, FOLDED_HASH, f.id)
    return f.id
  }
  const settings = stamp('/api/:id', [exchange('/health'), exchange('/api/user_settings?x=1')])
  const literal = stamp('/api/export_invoices', [])
  const realId = stamp('/api/:id', [exchange('/api/cus_9fA2bC3dE4')])
  const ambiguous = stamp('/api/:id', [
    exchange('/api/user_profiles'),
    exchange('/api/user_accounts'),
  ])
  store.client.exec('PRAGMA user_version = 15')
  store.close()

  store = new Store(dir)
  assert.deepEqual(
    store.migrationReport.applied.map(a => a.version),
    [16],
  )
  const read = (id: string) => ({
    ...store.client
      .prepare(
        "SELECT fingerprint_hash AS hash, json_extract(finding, '$.fingerprintHash') AS json, " +
          "json_extract(finding, '$.endpoint') AS endpoint FROM findings WHERE id = ?",
      )
      .get(id),
  })
  const keyed = (endpoint: string, hash = hashOf(endpoint)) => ({ hash, json: hash, endpoint })
  assert.deepEqual(read(settings), keyed('/api/user_settings'))
  assert.deepEqual(read(literal), keyed('/api/export_invoices'))
  assert.deepEqual(read(realId), keyed('/api/:id', FOLDED_HASH))
  assert.deepEqual(read(ambiguous), keyed('/api/:id', FOLDED_HASH))

  const guard = store.client
    .prepare("SELECT 1 FROM sqlite_master WHERE name = 'findings_confirmation_evidence_update'")
    .get()
  assert.ok(guard, 'the confirmation guard is reinstalled')

  const confirmAgain = (endpoint: string) =>
    store.upsertChainFinding(run, asset.id, finding(endpoint, hashOf(endpoint), []), '', [ORIGIN])
  assert.equal(confirmAgain('/api/user_settings')?.id, settings)
  assert.notEqual(confirmAgain('/api/user_invoices')?.id, settings)
})
