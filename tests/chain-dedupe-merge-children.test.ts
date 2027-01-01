/**
 * Rung-1 (<5s, $0) regression for the chain-finding canonical-dedupe merge (`writeChainFindingRow`): when an upsert
 * by id collides with a separate canonical duplicate row, the redundant row is deleted. Operator triage, patch
 * proposals and retest runs attached to the deleted row must survive on the canonical row (no lost update), and the
 * same state on an unrelated finding is never touched.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { and, eq } from 'drizzle-orm'
import { newProject, newRun } from '../src/domain.ts'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { FindingCodec } from '../src/server/core/dedup/finding-codec.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://chain-dedupe.example.test'

function makeStore(t: test.TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-chain-dedupe-merge-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

function setupApprovedRun(store: Store) {
  const proj = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Dedupe App',
      environment: 'public',
      seeds: [ORIGIN],
    }),
  )
  const created = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: proj.id,
      goal: 'Assess',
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
  const worker = store.makeWorker(run, 'investigation', asset, 'Dedupe Worker', 'Merge duplicates')
  return { run, asset, worker }
}

function spec(pathAndQuery: string): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: `Cross-persona read · GET ${pathAndQuery}`,
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'Owner vs peer differential.',
    impact: 'Cross-account read.',
    remediation: 'Check ownership.',
    recheckInstructions: 'Replay.',
    assertionsJq: '{ controlPassed: true, confirmed: true, observed: "200", expected: "403" }',
    spaCatchallControl: false,
    steps: [
      {
        id: 'ctrl',
        role: 'control',
        description: 'Owner read',
        request: {
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery,
          persona: 'alice',
          followRedirects: false,
        },
      },
      {
        id: 'prb',
        role: 'probe',
        description: 'Peer read',
        request: {
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery,
          persona: 'bob',
          followRedirects: false,
        },
      },
    ],
  } as unknown as DeclarativeReplaySpec
}

function chainFinding(
  id: string,
  fingerprintHash: string,
  scopeRevision: number,
  title: string,
): Finding {
  return {
    id,
    origin: ORIGIN,
    title,
    status: 'static_verified',
    severity: 'high',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    reason: 'Confirmed',
    remediation: 'Fix',
    evidenceIds: [],
    exchangeIds: [],
    scopeRevision,
    verificationTier: 'static_verified',
    fingerprintHash,
  } as Finding
}

test('canonical-dedupe merge moves triage, patch proposals and retest runs off the deleted redundant row', t => {
  const store = makeStore(t)
  const { run, asset, worker } = setupApprovedRun(store)
  const canonicalId = randomUUID()
  const redundantId = randomUUID()
  const bystanderId = randomUUID()
  const canonicalSpec = store.createReplaySpec(run, worker, canonicalId, spec('/api/a'), [ORIGIN])
  const redundantSpec = store.createReplaySpec(run, worker, redundantId, spec('/api/b'), [ORIGIN])
  const bystanderSpec = store.createReplaySpec(run, worker, bystanderId, spec('/api/c'), [ORIGIN])
  store.upsertChainFinding(
    run,
    asset.id,
    chainFinding(canonicalId, 'fp-x', run.scopeRevision, 'A'),
    canonicalSpec.id,
    [ORIGIN],
  )
  store.upsertChainFinding(
    run,
    asset.id,
    chainFinding(redundantId, 'fp-y', run.scopeRevision, 'B'),
    redundantSpec.id,
    [ORIGIN],
  )
  store.upsertChainFinding(
    run,
    asset.id,
    chainFinding(bystanderId, 'fp-z', run.scopeRevision, 'C'),
    bystanderSpec.id,
    [ORIGIN],
  )

  // Operator + remediation state lands on the row that the merge will delete, and on an unrelated bystander.
  store.findingsRepo.triageFinding(
    redundantId,
    { status: 'accepted_risk', notes: 'Compensating control in place' },
    { runId: run.id },
  )
  const patch = (findingId: string) =>
    store.savePatchProposal({
      runId: run.id,
      findingId,
      repo: 'app-a',
      status: 'draft',
      callerCompatibility: 'attacker_only',
      diff: '--- a\n+++ b\n',
      codeLocations: [],
      reviewNotes: 'draft',
      dynamicRetestVerdict: 'skipped',
    })
  const redundantPatch = patch(redundantId)
  const bystanderPatch = patch(bystanderId)
  const redundantRetest = store.recordRetestRun(
    run,
    redundantId,
    redundantSpec.id,
    'reproduced',
    'still open',
    [],
    [],
  )
  const bystanderRetest = store.recordRetestRun(
    run,
    bystanderId,
    bystanderSpec.id,
    'fixed',
    'fixed',
    [],
    [],
  )

  // Re-upsert the redundant id with the canonical fingerprint: byId=redundant, dupRow=canonical -> merge + delete.
  store.upsertChainFinding(
    run,
    asset.id,
    chainFinding(redundantId, 'fp-x', run.scopeRevision, 'B'),
    redundantSpec.id,
    [ORIGIN],
  )

  const findingRow = (id: string) =>
    store.db
      .select()
      .from(tables.findings)
      .where(and(eq(tables.findings.runId, run.id), eq(tables.findings.id, id)))
      .get()
  assert.equal(findingRow(redundantId), undefined, 'redundant duplicate row is deleted')
  const canonicalRow = findingRow(canonicalId)
  assert.ok(canonicalRow, 'canonical row survives')

  const triage = FindingCodec.fromRow(canonicalRow).operatorTriage
  assert.equal(
    triage?.status,
    'accepted_risk',
    'operator triage from the deleted row survives the merge',
  )
  assert.equal(triage?.notes, 'Compensating control in place')

  const patchRows = store.db
    .select()
    .from(tables.patchProposals)
    .where(eq(tables.patchProposals.runId, run.id))
    .all()
  const patchOwner = new Map(patchRows.map(row => [row.id, row.findingId]))
  assert.equal(
    patchOwner.get(redundantPatch.id),
    canonicalId,
    'patch proposal repoints to the canonical row',
  )
  assert.equal(
    patchOwner.get(bystanderPatch.id),
    bystanderId,
    'bystander patch proposal is untouched',
  )

  const retestRows = store.db
    .select()
    .from(tables.retestRuns)
    .where(eq(tables.retestRuns.runId, run.id))
    .all()
  const retestOwner = new Map(retestRows.map(row => [row.id, row.findingId]))
  assert.equal(
    retestOwner.get(redundantRetest.id),
    canonicalId,
    'retest run repoints to the canonical row',
  )
  assert.equal(
    retestOwner.get(bystanderRetest.id),
    bystanderId,
    'bystander retest run is untouched',
  )

  const orphans = [...patchRows, ...retestRows].filter(row => row.findingId === redundantId)
  assert.deepEqual(orphans, [], 'no child row references the deleted finding id')
  const bystander = findingRow(bystanderId)
  assert.ok(bystander)
  assert.equal(FindingCodec.fromRow(bystander).operatorTriage?.status ?? 'open', 'open')
})
