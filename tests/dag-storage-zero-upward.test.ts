/**
 * Storage zero-upward DAG (Council 15 Phase 2B), runtime half: the helpers storage used to reach upward for now live
 * in `core/ports/storage-upward.ts` or storage leaves, and every former owner re-exports the SAME binding (one
 * authoritative path, zero clones). The import-edge half (`storage/**` and `store.ts` import nothing above storage)
 * is `scripts/static-invariants/dag-storage-zero-upward.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { newRun, runCommand } from '../src/domain.ts'
import * as accessPolicyChecks from '../src/server/access-policy-checks.ts'
import * as assignmentClaim from '../src/server/assignment-claim.ts'
import * as vault from '../src/server/boundary/custody/vault.ts'
import * as port from '../src/server/core/ports/storage-upward.ts'
import * as evidenceChecks from '../src/server/evidence-checks.ts'
import * as responseChecks from '../src/server/response-checks.ts'
import { restrictAccessVerification } from '../src/server/storage/repos/runs-access-verification.ts'
import * as runsClaim from '../src/server/storage/repos/runs-claim.ts'
import * as checkRules from '../src/server/storage/store-session-check-rules.ts'
import { untestedCoverage, untestedReason } from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app.example.test'
const LAB_ORIGIN = 'https://app.localhost'

describe('former upward owners re-export the one authoritative binding', () => {
  test('verify-layer check modules forward the storage check rules', () => {
    assert.equal(responseChecks.responseReview, checkRules.responseReview)
    assert.equal(accessPolicyChecks.accessPolicyReviews, checkRules.accessPolicyReviews)
    assert.equal(evidenceChecks.checkCoverage, port.checkCoverage)
  })

  test('vault and assignment-claim facades forward the moved primitives', () => {
    assert.equal(vault.deletePersonaCredentialFiles, port.deletePersonaCredentialFiles)
    assert.equal(assignmentClaim.claimAssignment, runsClaim.claimAssignment)
    assert.equal(assignmentClaim.AssignmentClaimRegistry, runsClaim.AssignmentClaimRegistry)
  })
})

describe('moved primitives keep their behavior', () => {
  const snapshot = {
    origin: ORIGIN,
    recordedAt: '2026-01-01T00:00:00.000Z',
    expected: [
      { caseId: 'case-1', role: 'viewer', capability: 'export', decision: 'deny' as const },
    ],
    observed: [{ caseId: 'case-1', decision: 'allow' as const }],
  }

  test('untested coverage lists selected response checks then per-case access policy rows', () => {
    const asset = {
      id: randomUUID(),
      origin: ORIGIN,
      source: 'Operator',
      thirdParty: false,
      accessPolicy: snapshot,
    }
    const rows = untestedCoverage(asset, {
      checks: ['nosniff', 'hsts', 'access-policy'],
      source: 'standard',
    })
    assert.deepEqual(
      rows.map(row => [row.id, row.caseId ?? null, row.status]),
      [
        ['hsts', null, 'untested'],
        ['nosniff', null, 'untested'],
        ['access-policy', 'case-1', 'untested'],
      ],
    )
    assert.ok(rows.every(row => row.observed === null && row.reason === untestedReason))
    const foreign = untestedCoverage(
      { ...asset, origin: 'https://other.example.test' },
      { checks: ['access-policy'], source: 'standard' },
    )
    assert.deepEqual(
      foreign.map(row => row.caseId ?? null),
      [null],
    )
  })

  test('retained access verification binds the receipt to its source record and origin', () => {
    const sourceId = randomUUID()
    const source = { id: sourceId, content: JSON.stringify({ origin: ORIGIN, snapshot }) }
    const saved = JSON.stringify({
      origin: ORIGIN,
      inputEvidence: [sourceId],
      exitStatus: 0,
      checks: [{ id: 'access-policy', caseId: 'case-1', status: 'gap' }],
      comparisons: [
        { id: 'access-policy:case-1', observed: 'allow', baseline: { allowed: ['deny'] } },
      ],
    })
    const restricted = restrictAccessVerification(saved, source, ORIGIN)
    assert.deepEqual(
      restricted?.receipt.checks.map(check => [check.caseId, check.status]),
      [['case-1', 'gap']],
    )
    assert.deepEqual(restricted?.receipt.inputEvidence, [sourceId])
    assert.equal(restrictAccessVerification(saved, source, 'https://other.example.test'), undefined)
    assert.equal(
      restrictAccessVerification(saved, { ...source, id: randomUUID() }, ORIGIN),
      undefined,
    )
    assert.equal(restrictAccessVerification('not json', source, ORIGIN), undefined)
  })

  test('persona credential cleanup removes every sidecar and skips unsafe ids', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-storage-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const credDir = join(dir, 'credentials')
    mkdirSync(credDir)
    for (const name of ['persona-a', 'persona-a.session', 'persona-a.headers', 'keep']) {
      writeFileSync(join(credDir, name), 'x', { mode: 0o600 })
    }
    assert.deepEqual(
      port.deletePersonaCredentialFiles(dir, ['persona-a', '', '../keep', 'a/b', 'missing']),
      [],
    )
    assert.deepEqual(readdirSync(credDir), ['keep'])
  })

  test('vault persona listing delegates to the storage-owned projection', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-storage-store-'))
    const store = new Store(dir)
    t.after(() => {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { id: projectId } = store.projectsRepo.createProject({
      requestId: randomUUID(),
      name: 'DAG persona projection',
      seeds: [ORIGIN],
      environment: 'public',
    })
    const created = vault.createProjectPersona(store, {
      requestId: randomUUID(),
      projectId,
      handle: 'user_a',
      roleLabel: 'User A',
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      secret: `benign-canary-${randomUUID()}`,
      canaryMarkers: [],
    })
    const listed = vault.listProjectPersonas(store, projectId)
    assert.deepEqual(listed, store.session.listProjectPersonas(projectId))
    assert.deepEqual(
      listed.map(p => [p.id, p.handle]),
      [[created.id, 'user_a']],
    )
    assert.ok(listed.every(p => !('credentialId' in p) && !('workspaceId' in p)))
    assert.throws(() => vault.listProjectPersonas(store, randomUUID()))
    assert.ok(existsSync(join(dir, 'credentials')))
  })

  test('a repository claim settles its paired chain step and readies the dependent step', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-storage-claim-'))
    const store = new Store(dir)
    t.after(() => {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'claim port',
      seeds: [LAB_ORIGIN],
      environment: 'local-lab',
    })
    const { id: runId } = store.createRun(
      newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'g' }),
    )
    store.command(
      runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }),
    )
    const run = store.run(runId)
    const asset = run.candidates[0]!
    const stepInput = { hypothesis: 'h', targetAssetIds: [asset.id], sourceOrigins: [LAB_ORIGIN] }
    const parent = store.addChainStep(run, { ...stepInput, title: 'parent' })
    const child = store.addChainStep(run, {
      ...stepInput,
      title: 'child',
      dependsOnStepIds: [parent.id],
    })
    assert.equal(child.status, 'pending')
    const worker = store.makeWorker(run, 'investigation', asset, 'worker', 'g')
    store.updateChainStep(parent.id, { status: 'running', assignedWorkerId: worker.id })

    const claim = store.runsRepo.claimAssignment({ runId, assignmentId: worker.id })
    assert.ok(claim)
    const result = claim.settle({
      status: 'complete',
      stepId: parent.id,
      stepStatus: 'complete',
    })
    assert.equal(result.settled, true)
    const statusById = new Map(
      store.listChainSteps(runId, run.goalRevision).map(s => [s.id, s.status]),
    )
    assert.equal(statusById.get(parent.id), 'complete')
    assert.equal(statusById.get(child.id), 'ready')
  })
})
