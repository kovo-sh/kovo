/**
 * Findings write-path integrity (< 5s, in-memory SQLite in a temp dir):
 *  - `upsertFindingRecord` re-writes keep operator triage and never mutate a floor-confirmed row;
 *  - `upsertChainFinding` is run-scoped (a foreign-run id is refused, never updated or deleted);
 *  - a chain dedup merge re-keys the merged-away rows' prove artifacts onto the canonical row.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { and, eq } from 'drizzle-orm'
import { newProject, newRun } from '../src/domain.ts'
import type { Finding, InlineVerifyFeedback } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import * as tables from '../src/server/storage/schema.ts'
import { InvariantError, Store } from '../src/server/store.ts'

const ORIGIN = 'https://findings-integrity.example.test'

function makeStore(t: test.TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-findings-integrity-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

function approvedRun(store: Store, name: string) {
  const project = store.createProject(
    newProject.parse({ requestId: randomUUID(), name, environment: 'public', seeds: [ORIGIN] }),
  )
  const created = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: `Assess ${name}`,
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
    saveProject: true,
    capabilityTier: 2,
  })
  const run = store.run(created.id)
  const asset = run.candidates[0]!
  const worker = store.makeWorker(run, 'investigation', asset, 'Integrity Worker', 'Verify writes')
  const spec = (findingId: string) =>
    store.createReplaySpec(run, worker, findingId, replaySpec(), [ORIGIN]).id
  const confirmedSpec = (findingId: string) =>
    store.createReplaySpec(run, worker, findingId, replaySpec(), [ORIGIN], {
      verifiedInline: true,
      lastVerificationDiff: confirmedDiff(),
    }).id
  return { run, asset, spec, confirmedSpec }
}

function confirmedDiff(): InlineVerifyFeedback {
  return {
    verdict: 'confirmed',
    verificationTier: 'runtime_confirmed',
    controlPassed: true,
    assertionSummary: { observed: '200', expected: '403' },
    stepStatuses: [{ id: 'prb', role: 'probe', status: 200, bodyLen: 32 }],
    retriesRemaining: 0,
  }
}

function replaySpec(): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'Cross-persona object access',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    steps: [
      {
        id: 'prb',
        role: 'probe',
        description: 'Peer replays owner object id',
        request: {
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/api/items/1',
          followRedirects: false,
        },
      },
    ],
  } as unknown as DeclarativeReplaySpec
}

function finding(id: string, over: Partial<Finding> = {}): Finding {
  return {
    id,
    origin: ORIGIN,
    title: `Object access ${id}`,
    status: 'pending',
    severity: 'medium',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    reason: 'Differential probe observed cross-persona read.',
    remediation: 'Enforce ownership checks.',
    evidenceIds: [],
    scopeRevision: 1,
    ...over,
  }
}

function row(store: Store, runId: string, id: string) {
  return store.db
    .select()
    .from(tables.findings)
    .where(and(eq(tables.findings.runId, runId), eq(tables.findings.id, id)))
    .get()
}

function recordInput(runId: string, assetId: string, goalRevision: number, f: Finding) {
  return {
    runId,
    assetId,
    goalRevision,
    findingId: f.id,
    checkId: 'chain',
    caseId: f.id,
    findingKind: 'multi_step_chain' as const,
    sourceOrigins: [ORIGIN],
    verificationTier: null,
    verificationClass: 'open_proof_gap' as const,
    finding: f,
  }
}

test('upsertFindingRecord re-write keeps operator triage (status column + JSON)', t => {
  const store = makeStore(t)
  const { run, asset } = approvedRun(store, 'Triage Keep')
  const id = randomUUID()
  store.upsertFindingRecord(recordInput(run.id, asset.id, run.goalRevision, finding(id)))
  store.findingsRepo.triageFinding(
    id,
    { status: 'false_positive', notes: 'operator note' },
    {
      runId: run.id,
    },
  )

  const rewritten = store.upsertFindingRecord({
    ...recordInput(run.id, asset.id, run.goalRevision, finding(id, { status: 'needs_review' })),
    existingId: id,
  })

  assert.equal(rewritten.operatorTriage?.status, 'false_positive')
  const stored = row(store, run.id, id)!
  assert.equal(stored.triageStatus, 'false_positive')
  assert.equal(stored.finding.status, 'needs_review')
  assert.equal(
    (stored.finding as { operatorTriage?: { notes?: string } }).operatorTriage?.notes,
    'operator note',
  )
})

test('upsertFindingRecord never mutates a floor-confirmed row and refuses an unknown existingId', t => {
  const store = makeStore(t)
  const { run, asset, confirmedSpec } = approvedRun(store, 'Floor Guard')
  const id = randomUUID()
  store.upsertChainFinding(
    run,
    asset.id,
    finding(id, {
      status: 'confirmed',
      severity: 'high',
      verificationTier: 'runtime_confirmed',
      fingerprintHash: 'fp-floor',
    }),
    confirmedSpec(id),
    [ORIGIN],
    { provenance: 'floor', verificationClass: 'runtime_confirmed' },
  )
  assert.equal(row(store, run.id, id)?.finding.status, 'confirmed')

  const kept = store.upsertFindingRecord({
    ...recordInput(
      run.id,
      asset.id,
      run.goalRevision,
      finding(id, { status: 'dismissed', title: 'agent rewrite' }),
    ),
    existingId: id,
    provenance: 'agent_only',
  })

  assert.equal(kept.status, 'confirmed')
  const stored = row(store, run.id, id)!
  assert.equal(stored.finding.status, 'confirmed')
  assert.notEqual(stored.finding.title, 'agent rewrite')
  const preserved = store.db
    .select()
    .from(tables.events)
    .where(and(eq(tables.events.runId, run.id), eq(tables.events.kind, 'finding.floor_preserved')))
    .all()
  assert.equal(preserved.length, 1)

  assert.throws(
    () =>
      store.upsertFindingRecord({
        ...recordInput(run.id, asset.id, run.goalRevision, finding(randomUUID())),
        existingId: 'missing-finding-id',
      }),
    /Finding not found/,
  )

  const other = approvedRun(store, 'Floor Guard Sibling')
  store.upsertFindingRecord({
    ...recordInput(
      other.run.id,
      other.asset.id,
      other.run.goalRevision,
      finding(id, { status: 'dismissed', title: 'cross-run rewrite' }),
    ),
    existingId: id,
  })
  assert.equal(row(store, run.id, id)!.finding.title, stored.finding.title)
  assert.equal(row(store, other.run.id, id), undefined)
  const refused = store.db
    .select()
    .from(tables.events)
    .where(
      and(
        eq(tables.events.runId, other.run.id),
        eq(tables.events.kind, 'finding.cross_run_update_refused'),
      ),
    )
    .all()
  assert.equal(refused.length, 1)
})

test('upsertChainFinding refuses a finding id owned by another run and leaves that run untouched', t => {
  const store = makeStore(t)
  const a = approvedRun(store, 'Run A')
  const b = approvedRun(store, 'Run B')
  const id = randomUUID()
  store.upsertChainFinding(a.run, a.asset.id, finding(id, { title: 'run A row' }), a.spec(id), [
    ORIGIN,
  ])

  assert.throws(
    () =>
      store.upsertChainFinding(
        b.run,
        b.asset.id,
        finding(id, { title: 'run B rewrite', status: 'dismissed' }),
        b.spec(id),
        [ORIGIN],
      ),
    (error: unknown) =>
      error instanceof InvariantError && error.code === 'invariant.cross_run_finding_id',
  )
  const stored = row(store, a.run.id, id)!
  assert.equal(stored.finding.title, 'run A row')
  assert.equal(stored.finding.status, 'pending')
  assert.equal(row(store, b.run.id, id), undefined)
})

test('chain dedup merge re-keys prove artifacts onto the canonical row (later wins) and keeps triage', t => {
  const store = makeStore(t)
  const { run, asset, spec } = approvedRun(store, 'Merge Rekey')
  const canonicalId = randomUUID()
  const redundantId = randomUUID()
  store.upsertChainFinding(
    run,
    asset.id,
    finding(canonicalId, { fingerprintHash: 'fp-shared' }),
    spec(canonicalId),
    [ORIGIN],
  )
  store.upsertChainFinding(
    run,
    asset.id,
    finding(redundantId, { fingerprintHash: 'fp-other', cwe: 'CWE-284' }),
    spec(redundantId),
    [ORIGIN],
  )
  store.findingsRepo.triageFinding(canonicalId, { status: 'accepted_risk' }, { runId: run.id })
  store.findingsRepo.recordProveArtifact(run.id, canonicalId, {
    version: 1,
    artifactJson: '{"older":true}',
    createdAt: 1_000,
  })
  store.findingsRepo.recordProveArtifact(run.id, redundantId, {
    version: 1,
    artifactJson: '{"newer":true}',
    createdAt: 2_000,
  })

  // Same id as the redundant row, same fingerprint as the canonical row: merges into canonical, drops redundant.
  const merged = store.upsertChainFinding(
    run,
    asset.id,
    finding(redundantId, { fingerprintHash: 'fp-shared' }),
    spec(redundantId),
    [ORIGIN],
  )

  assert.equal(merged.id, canonicalId)
  assert.equal(row(store, run.id, redundantId), undefined)
  assert.equal(row(store, run.id, canonicalId)?.triageStatus, 'accepted_risk')
  assert.equal(store.findingsRepo.proveArtifact(run.id, redundantId), null)
  assert.deepEqual(store.findingsRepo.proveArtifact(run.id, canonicalId), {
    version: 1,
    artifactJson: '{"newer":true}',
    createdAt: 2_000,
  })
})
