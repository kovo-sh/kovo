/**
 * A run reassigned to a foreign tenant (`setRunTenant`) must stay invisible to, and undeletable by,
 * the project's owning tenant scope: `forTenant(t).projectDetail` filters runs/counts/rollups by the
 * effective run tenant, and `forTenant(t).deleteProject` fails closed before touching any row or file.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { TenantIsolationError } from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'

function setup() {
  const root = mkdtempSync(join(tmpdir(), 'kovo-project-tenant-runs-'))
  const storage = new Store(join(root, 'data'))
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Tenant Run Isolation',
    seeds: ['example.com'],
    environment: 'public',
  })
  const createRun = (goal: string) =>
    storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal,
      sourceMode: 'public',
      capabilityTier: 2,
      budgetUsd: 1,
      budgetRequests: 10,
      maxRpsPerOrigin: 1,
      workerConcurrency: 1,
      workerMaxTurns: 1,
    }).id
  const ownRunId = createRun('own run')
  const foreignRunId = createRun('foreign run')
  storage.setRunTenant(foreignRunId, 'tenant-x')
  const foreignArtifactDir = join(storage.directory, 'artifacts', foreignRunId)
  mkdirSync(foreignArtifactDir, { recursive: true })
  writeFileSync(join(foreignArtifactDir, 'sentinel.txt'), 'keep', 'utf8')
  const cleanup = () => {
    storage.close()
    rmSync(root, { recursive: true, force: true })
  }
  return { storage, projectId, ownRunId, foreignRunId, foreignArtifactDir, cleanup }
}

describe('project tenant run isolation', () => {
  test('scoped projectDetail excludes runs whose effective tenant is foreign', () => {
    const { storage, projectId, ownRunId, foreignRunId, cleanup } = setup()
    try {
      const scoped = storage.forTenant('default').projectDetail(projectId)
      assert.deepEqual(
        scoped.runs.map(r => r.id),
        [ownRunId],
      )
      // Unscoped admin view still sees both runs.
      const unscoped = storage.projectDetail(projectId).runs.map(r => r.id)
      assert.deepEqual(new Set(unscoped), new Set([ownRunId, foreignRunId]))
    } finally {
      cleanup()
    }
  })

  test('scoped deleteProject fails closed and leaves the foreign run and its artifacts intact', () => {
    const { storage, projectId, ownRunId, foreignRunId, foreignArtifactDir, cleanup } = setup()
    try {
      assert.throws(
        () => storage.forTenant('default').deleteProject(projectId),
        (err: unknown) =>
          err instanceof TenantIsolationError &&
          err.resourceId === foreignRunId &&
          err.resourceTenant === 'tenant-x',
      )
      assert.equal(storage.run(foreignRunId).id, foreignRunId)
      assert.equal(storage.run(ownRunId).id, ownRunId)
      assert.equal(storage.project(projectId).id, projectId)
      assert.ok(existsSync(join(foreignArtifactDir, 'sentinel.txt')))
    } finally {
      cleanup()
    }
  })

  test('clean twin: scoped deleteProject succeeds when every run shares the tenant', () => {
    const { storage, projectId, foreignRunId, cleanup } = setup()
    try {
      storage.setRunTenant(foreignRunId, 'default')
      const result = storage.forTenant('default').deleteProject(projectId)
      assert.equal(result.deleted, true)
      assert.equal(result.deletedRuns, 2)
    } finally {
      cleanup()
    }
  })
})
