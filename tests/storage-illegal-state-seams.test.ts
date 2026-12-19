/**
 * Storage illegal-state seams (SEAM-ADT-AUDIT Lens 11):
 *  - pinned-evidence runs survive every TTL run guard, including the `hard_wipe` ZDR sweep;
 *  - a real SQL fault on `approval_leases` propagates instead of reporting `leasesUpdated: 0`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import {
  purgeExpiredArtifacts,
  type ArtifactTtlRunGuard,
} from '../src/server/storage/artifact-ttl.ts'
import { applyRunStatusCoTransitions } from '../src/server/storage/repos/lifecycle-persistence.ts'
import type { RunCoTransitionContext } from '../src/server/storage/repos/lifecycle-persistence.ts'
import { Store } from '../src/server/store.ts'

const DAY_MS = 24 * 60 * 60_000

function tempStore(t: { after: (fn: () => void) => void }): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-storage-seams-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir)
  t.after(() => store.close())
  return store
}

/** A terminal run owning one aged evidence artifact (eligible for every TTL guard absent a pin). */
function seedAgedTerminalArtifact(store: Store) {
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Seam App',
      environment: 'public',
      seeds: ['https://seam.example'],
    }),
  )
  const created = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Assess',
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
    run.candidates[0]!,
    'Seam Worker',
    'Verify controls',
  )
  const artifact = store.addArtifact(run, worker, 'observation', 'Pinned evidence', 'keep-me')
  store.client
    .prepare('UPDATE evidence SET created_at = ? WHERE id = ?')
    .run(Date.now() - 10 * DAY_MS, artifact.id)
  store.updateRun(run.id, { status: 'complete' })
  return { runId: run.id, artifactId: artifact.id }
}

const evidenceCount = (store: Store, id: string) =>
  (store.client.prepare('SELECT count(*) AS c FROM evidence WHERE id = ?').get(id) as { c: number })
    .c

test('artifact TTL: pinned run survives terminal_only and hard_wipe guards; unpinned hard_wipe purges', t => {
  const store = tempStore(t)
  const { runId, artifactId } = seedAgedTerminalArtifact(store)
  const guards: ArtifactTtlRunGuard[] = [
    { kind: 'terminal_only', protectedRunIds: new Set() },
    { kind: 'hard_wipe', reason: 'zdr' },
  ]
  for (const runGuard of guards) {
    for (const scope of [{ runId }, {}]) {
      const res = purgeExpiredArtifacts(store, {
        ...scope,
        artifactTtlMs: DAY_MS,
        preserveConfirmedEvidence: false,
        runGuard,
        pinnedRunIds: new Set([runId]),
      })
      assert.equal(
        res.runsScanned,
        0,
        `${runGuard.kind}: pinned run must never be a purge candidate`,
      )
      assert.equal(res.artifactsDeleted, 0)
      assert.equal(
        evidenceCount(store, artifactId),
        1,
        `${runGuard.kind}: pinned evidence must survive`,
      )
    }
  }

  // Discriminating control: the same hard_wipe without the pin does delete the aged evidence.
  const wiped = purgeExpiredArtifacts(store, {
    runId,
    artifactTtlMs: DAY_MS,
    preserveConfirmedEvidence: false,
    runGuard: { kind: 'hard_wipe', reason: 'zdr' },
    pinnedRunIds: new Set(),
  })
  assert.equal(wiped.artifactsDeleted, 1)
  assert.equal(evidenceCount(store, artifactId), 0)
})

function coTransitionCtx(store: Store): RunCoTransitionContext {
  return { client: store.client, event: () => undefined, refreshReadyChainSteps: () => undefined }
}

test('approval_leases: a real SQL fault propagates instead of reporting leasesUpdated 0', t => {
  const store = tempStore(t)
  const { runId } = seedAgedTerminalArtifact(store)
  store.updateRun(runId, { status: 'running' })
  const run = store.run(runId)
  // Forced fault: the table exists but is missing the `updated_at` column the revoke UPDATE writes.
  store.client.exec('DROP TABLE approval_leases')
  store.client.exec('CREATE TABLE approval_leases (id TEXT PRIMARY KEY, run_id TEXT, status TEXT)')
  assert.throws(
    () => applyRunStatusCoTransitions(coTransitionCtx(store), run, 'stopped'),
    /updated_at/,
  )
})

test('approval_leases: an explicitly absent legacy table reports zero leases without faulting', t => {
  const store = tempStore(t)
  const { runId } = seedAgedTerminalArtifact(store)
  store.updateRun(runId, { status: 'running' })
  const run = store.run(runId)
  store.client.exec('DROP TABLE approval_leases')
  const report = applyRunStatusCoTransitions(coTransitionCtx(store), run, 'stopped')
  assert.equal(report.leasesUpdated, 0)
})
