/**
 * An `export_blocked` patch (its stored diff holds credential placeholders, not the verified bytes) stays blocked
 * through every operator review; only a new check (`savePatchProposal`) clears it. Ordinary patches review freely.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { eq } from 'drizzle-orm'
import { newProject, newRun, type PatchProposalStatus } from '../src/domain.ts'
import { isGate6CertifiedPatch } from '../src/server/execution.ts'
import { exportablePatchDiff } from '../src/server/remediation/patch-code-redaction.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'

function setup(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-patch-review-block-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'app-a',
      environment: 'public',
      seeds: ['https://app-a.example.test'],
    }),
  )
  const run = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Assess',
      capabilityTier: 2,
    }),
  )
  const save = (status: PatchProposalStatus, id: string = randomUUID()) =>
    store.savePatchProposal({
      id,
      runId: run.id,
      findingId: 'finding-a',
      repo: 'app-a',
      status,
      callerCompatibility: 'attacker_only',
      diff: '--- a/x.ts\n+++ b/x.ts\n@@ -1 +1 @@\n-a\n+[REDACTED]\n',
      codeLocations: [],
      reviewNotes: '',
      dynamicRetestVerdict: 'fixed',
    })
  const review = (id: string, status: 'approved' | 'rejected' | 'pending') =>
    store.findingsRepo.updatePatchProposalReview(
      id,
      { status, reviewNotes: `note ${status}` },
      { runId: run.id },
    )
  return { store, run, save, review }
}

test('an export-blocked patch stays blocked through reject, pending and approve', t => {
  const { store, run, save, review } = setup(t)
  const { id } = save('export_blocked')
  // A sibling's later clean check must not clear this patch's block.
  save('draft')
  for (const status of ['rejected', 'pending', 'rejected'] as const) {
    const reviewed = review(id, status)
    assert.equal(reviewed.status, 'export_blocked', `after ${status}`)
    assert.equal(reviewed.reviewNotes, `note ${status}`)
    assert.throws(() => review(id, 'approved'), /export-blocked/)
    const stored = store.getPatchProposal(run.id, id)
    assert.equal(exportablePatchDiff(stored), null)
    assert.equal(isGate6CertifiedPatch(stored), false)
  }
})

test('a row whose block an earlier review already erased cannot be approved', t => {
  const { store, save, review } = setup(t)
  const { id } = save('export_blocked')
  store.db
    .update(tables.patchProposals)
    .set({ status: 'rejected' })
    .where(eq(tables.patchProposals.id, id))
    .run()
  assert.throws(() => review(id, 'approved'), /export-blocked/)
  assert.equal(review(id, 'pending').status, 'export_blocked')
})

test('a new clean check clears the block', t => {
  const { save, review } = setup(t)
  const { id } = save('export_blocked')
  review(id, 'rejected')
  save('draft', id)
  assert.equal(review(id, 'approved').status, 'approved')
})

test('ordinary patches still move freely; a withheld patch returns to withheld, not draft', t => {
  const { save, review } = setup(t)
  const draft = save('draft').id
  assert.equal(review(draft, 'rejected').status, 'rejected')
  assert.equal(review(draft, 'approved').status, 'approved')
  assert.equal(review(draft, 'pending').status, 'draft')
  const withheld = save('withheld').id
  assert.equal(review(withheld, 'rejected').status, 'rejected')
  assert.equal(review(withheld, 'pending').status, 'withheld')
  assert.equal(review(withheld, 'approved').status, 'approved')
})
