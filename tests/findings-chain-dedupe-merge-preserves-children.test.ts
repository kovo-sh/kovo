/**
 * `upsertChainFinding` dedupe merge (byId row + separate duplicate row): deleting the redundant row must not
 * drop operator triage, patch proposals, or retest runs that were attached to it — they move onto the
 * surviving canonical row, and authored triage on the survivor is never clobbered by an empty one.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import type { Finding } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-chain-merge-children-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const origin = 'https://merge.example.test'
  const proj = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Merge App',
      environment: 'public',
      seeds: [origin],
    }),
  )
  const created = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: proj.id,
      goal: 'Assess Merge App',
      capabilityTier: 1,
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
    capabilityTier: 1,
  })
  const run = store.run(created.id)
  const asset = run.candidates[0]!
  const worker = store.makeWorker(run, 'investigation', asset, 'Merge Worker', 'Verify controls')
  const spec = store.createReplaySpec(
    run,
    worker,
    randomUUID(),
    {
      version: 1,
      kind: 'http_chain',
      origin,
      title: 'merge',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'r',
      impact: 'i',
      remediation: 'm',
      recheckInstructions: 'replay',
      assertionsJq: '.status == 200',
      spaCatchallControl: false,
      steps: [
        {
          id: 'probe-1',
          role: 'probe',
          description: 'probe',
          request: { origin, method: 'GET', pathAndQuery: '/api/items/1', followRedirects: false },
        },
      ],
    } as never,
    [origin],
  )
  const finding: Finding = {
    id: randomUUID(),
    origin,
    title: 'Chain IDOR',
    status: 'needs_review',
    severity: 'high',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    reason: 'r',
    remediation: 'm',
    evidenceIds: [],
    scopeRevision: run.scopeRevision,
  } as Finding
  store.upsertChainFinding(run, asset.id, finding, spec.id, [origin])
  // A second row with the same dedupe identity (e.g. written before dedupe keys converged).
  const redundantId = randomUUID()
  const cols = (
    store.client.prepare('PRAGMA table_info(findings)').all() as { name: string }[]
  ).map(c => c.name)
  const select = cols.map(c => (c === 'id' || c === 'case_id' ? '?' : c)).join(', ')
  const json = JSON.stringify({ ...finding, id: redundantId })
  store.client
    .prepare(
      `INSERT INTO findings (${cols.join(', ')}) SELECT ${select} FROM findings WHERE id = ?`,
    )
    .run(...cols.flatMap(c => (c === 'id' || c === 'case_id' ? [redundantId] : [])), finding.id)
  store.client.prepare('UPDATE findings SET finding = ? WHERE id = ?').run(json, redundantId)
  return { store, run, asset, origin, spec, canonicalId: finding.id, redundantId, finding }
}

function survivorFinding(
  store: Store,
  id: string,
): Finding & { operatorTriage?: { status: string; notes: string } } {
  const row = store.client.prepare('SELECT finding FROM findings WHERE id = ?').get(id) as {
    finding: string
  }
  return JSON.parse(row.finding) as Finding & { operatorTriage?: { status: string; notes: string } }
}

function childFindingIds(
  store: Store,
  table: 'patch_proposals' | 'retest_runs',
  runId: string,
): string[] {
  return (
    store.client.prepare(`SELECT finding_id FROM ${table} WHERE run_id = ?`).all(runId) as {
      finding_id: string
    }[]
  ).map(r => r.finding_id)
}

test('dedupe merge re-parents patch proposals + retest runs and carries redundant-row triage onto the survivor', t => {
  const { store, run, asset, origin, spec, canonicalId, redundantId, finding } = setup(t)
  store.findingsRepo.triageFinding(
    redundantId,
    { status: 'accepted_risk', notes: 'operator: compensating WAF rule' },
    { runId: run.id },
  )
  store.savePatchProposal({
    runId: run.id,
    findingId: redundantId,
    repo: 'app',
    status: 'draft',
    callerCompatibility: 'attacker_only',
    diff: '--- a\n+++ b\n',
    codeLocations: [],
    reviewNotes: 'keep me',
  })
  store.recordRetestRun(run, redundantId, spec.id, 'reproduced', 'still reproduces', [], [])

  // Upsert by the redundant id: byId = redundant row, dupRow = canonical row → canonical survives.
  store.upsertChainFinding(run, asset.id, { ...finding, id: redundantId, reason: 'r2' }, spec.id, [
    origin,
  ])

  const ids = (
    store.client.prepare('SELECT id FROM findings WHERE run_id = ?').all(run.id) as { id: string }[]
  ).map(r => r.id)
  assert.deepEqual(ids, [canonicalId], 'redundant row deleted, canonical row kept')
  assert.deepEqual(childFindingIds(store, 'patch_proposals', run.id), [canonicalId])
  assert.deepEqual(childFindingIds(store, 'retest_runs', run.id), [canonicalId])
  const survivor = survivorFinding(store, canonicalId)
  assert.equal(survivor.operatorTriage?.status, 'accepted_risk')
  assert.equal(survivor.operatorTriage?.notes, 'operator: compensating WAF rule')
  const col = store.client
    .prepare('SELECT triage_status FROM findings WHERE id = ?')
    .get(canonicalId) as { triage_status: string }
  assert.equal(col.triage_status, 'accepted_risk')
})

test('dedupe merge never overwrites authored survivor triage with an untriaged redundant row', t => {
  const { store, run, asset, origin, spec, canonicalId, redundantId, finding } = setup(t)
  store.findingsRepo.triageFinding(
    canonicalId,
    { status: 'false_positive', notes: 'survivor note' },
    { runId: run.id },
  )

  store.upsertChainFinding(run, asset.id, { ...finding, id: redundantId, reason: 'r2' }, spec.id, [
    origin,
  ])

  const survivor = survivorFinding(store, canonicalId)
  assert.equal(survivor.operatorTriage?.status, 'false_positive')
  assert.equal(survivor.operatorTriage?.notes, 'survivor note')
})
