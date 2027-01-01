/**
 * c60-feecea0243: `triageFinding` must fail closed on an unparseable stored finding body instead of
 * writing back `{operatorTriage}` alone (which erases the body + evidenceIds that pin evidence).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { newProject, newRun } from '../src/domain.ts'
import { OPERATOR_NOTE_MAX_CHARS } from '../src/server/core/budgets/run-safety-budgets-storage.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const ORIGIN = 'https://triage.example.test'

function seedFinding(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-triage-corrupt-'))
  const store = openPrimedStore(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const proj = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'app-a',
      environment: 'public',
      seeds: [ORIGIN],
    }),
  )
  const created = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: proj.id,
      goal: 'Assess app-a',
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
  const worker = store.makeWorker(
    run,
    'investigation',
    run.candidates[0],
    'Inspect',
    'Verify controls',
  )
  const findingId = randomUUID()
  const spec = store.createReplaySpec(
    run,
    worker,
    findingId,
    {
      version: 1,
      kind: 'http_chain',
      origin: ORIGIN,
      title: 'Triage Finding',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'medium',
      severityRationale: 'Access boundary',
      impact: 'Unauthorized access',
      remediation: 'Check ownership',
      recheckInstructions: 'Replay request',
      assertionsJq: '.status == 200',
      spaCatchallControl: false,
      steps: [
        {
          id: 'probe-1',
          role: 'probe',
          description: 'Fetch item 1',
          request: {
            origin: ORIGIN,
            method: 'GET',
            pathAndQuery: '/api/items/1',
            followRedirects: false,
          },
        },
      ],
    },
    [ORIGIN],
  )
  store.upsertChainFinding(
    run,
    run.candidates[0]!.id,
    {
      id: findingId,
      origin: ORIGIN,
      title: 'Triage Finding',
      status: 'pending',
      severity: 'medium',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      reason: 'Initial hypothesis',
      remediation: 'Check ownership',
      evidenceIds: ['ev-0'],
      exchangeIds: ['ex-0'],
      scopeRevision: run.scopeRevision,
    },
    spec.id,
    [ORIGIN],
  )
  return { store, findingId }
}

// The table CHECKs and promoted-column triggers `json_extract` the body, so SQLite rejects new
// malformed writes; a corrupt body can only pre-exist (legacy rows written before those constraints,
// external corruption). Plant one on this throwaway DB with constraints and update triggers disabled.
function plantStoredFinding(
  store: ReturnType<typeof seedFinding>['store'],
  findingId: string,
  body: string,
) {
  store.session.client.exec(
    'DROP TRIGGER IF EXISTS findings_sync_promoted_update; DROP TRIGGER IF EXISTS findings_confirmation_evidence_update;' +
      ' PRAGMA ignore_check_constraints = ON;',
  )
  store.session.client.prepare('UPDATE findings SET finding = ? WHERE id = ?').run(body, findingId)
  store.session.client.exec('PRAGMA ignore_check_constraints = OFF;')
}

function readRawFinding(store: ReturnType<typeof seedFinding>['store'], findingId: string): string {
  const row = store.session.client
    .prepare('SELECT finding FROM findings WHERE id = ?')
    .get(findingId) as {
    finding: string
  }
  return row.finding
}

test('triageFinding fails closed on unparseable stored JSON and leaves the row untouched', t => {
  const { store, findingId } = seedFinding(t)
  const corrupt = '{"evidenceIds":["ev-0"],"title":"Triage Fin'
  plantStoredFinding(store, findingId, corrupt)
  assert.throws(
    () => store.findingsRepo.triageFinding(findingId, { status: 'accepted_risk' }),
    /unparseable stored JSON; refusing to triage/,
  )
  assert.equal(readRawFinding(store, findingId), corrupt)
})

test('triageFinding fails closed on a non-object stored JSON body', t => {
  const { store, findingId } = seedFinding(t)
  plantStoredFinding(store, findingId, '["ev-0"]')
  assert.throws(
    () => store.findingsRepo.triageFinding(findingId, { status: 'accepted_risk' }),
    /stored JSON is not an object; refusing to triage/,
  )
  assert.equal(readRawFinding(store, findingId), '["ev-0"]')
})

test('triageFinding on a well-formed row preserves the body and evidenceIds', t => {
  const { store, findingId } = seedFinding(t)
  store.findingsRepo.triageFinding(findingId, { status: 'accepted_risk', notes: 'ok' })
  const stored = JSON.parse(readRawFinding(store, findingId)) as {
    evidenceIds?: string[]
    title?: string
    operatorTriage?: { status: string }
  }
  assert.deepEqual(stored.evidenceIds, ['ev-0'])
  assert.equal(stored.title, 'Triage Finding')
  assert.equal(stored.operatorTriage?.status, 'accepted_risk')
})

test('triage and patch-review notes are redacted, and an over-ceiling note is rejected, never truncated', t => {
  const { store, findingId } = seedFinding(t)
  const { run_id: runId } = store.session.client
    .prepare('SELECT run_id FROM findings WHERE id = ?')
    .get(findingId) as { run_id: string }
  const patch = store.findingsRepo.savePatchProposal({
    runId,
    findingId,
    repo: 'app-a',
    status: 'draft',
    callerCompatibility: 'attacker_only',
    diff: '',
    codeLocations: [],
    reviewNotes: '',
    dynamicRetestVerdict: 'skipped',
  })
  const writers = [
    (note: string) =>
      store.findingsRepo.triageFinding(findingId, { notes: note }).operatorTriage?.notes,
    (note: string) =>
      store.findingsRepo.updatePatchProposalReview(patch.id, {
        status: 'pending',
        reviewNotes: note,
      }).reviewNotes,
  ]
  const credential = randomBytes(24).toString('hex')
  for (const write of writers) {
    const stored = write(` seen with\nAuthorization: Bearer ${credential}`) ?? ''
    assert.ok(!stored.includes(credential))
    assert.match(stored, /^seen with/)
    assert.throws(() => write('n'.repeat(OPERATOR_NOTE_MAX_CHARS + 1)), /the ceiling is 4000/)
    const full = 'n'.repeat(OPERATOR_NOTE_MAX_CHARS)
    assert.equal(write(full), full)
    assert.equal(write('  '), '')
  }
})
