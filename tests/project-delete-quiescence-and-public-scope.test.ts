/**
 * Project-delete integrity + environment-switch scope pins:
 * - `deleteProjectWithActiveGuard` re-checks run quiescence inside the IMMEDIATE delete transaction,
 *   so a run reactivated during the dispose wait aborts (rolls back) the cascade.
 * - the guard no longer swallows pre-read storage/tenant errors as `deleted: false`.
 * - `updateProject` local-lab -> public re-validates default scope, inventory hosts, and the sandbox
 *   write allowlist; leaving public clears wildcard `includeSubdomains` grants.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { newRun } from '../src/domain.ts'
import { RunDeleteBusyError, Store, deleteProjectWithActiveGuard } from '../src/server/store.ts'
import * as tables from '../src/server/storage/schema.ts'
import { makeDeleteControls } from './helpers/delete-controls.ts'

function withStore(fn: (store: Store) => Promise<void> | void) {
  return async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-project-delete-quiescence-'))
    const store = new Store(dir)
    const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
    try {
      await fn(store)
    } finally {
      if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
      store.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

function seedProjectRun(store: Store) {
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Quiescence Target',
    seeds: ['https://quiet.example.com'],
    environment: 'public',
  })
  const run = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Idle run',
      capabilityTier: 1,
    }),
  )
  return { projectId: project.id, runId: run.id }
}

describe('project delete in-transaction quiescence', () => {
  test(
    'a run reactivated during the dispose wait aborts the project delete and keeps every row',
    withStore(async store => {
      const { projectId, runId } = seedProjectRun(store)
      const { exec, lab } = makeDeleteControls({
        exec: {
          // Concurrent resume + worker claim lands while the guard awaits disposal.
          disposeRun: async id => {
            store.client.prepare(`UPDATE runs SET status = 'running' WHERE id = ?`).run(id)
            store.db
              .insert(tables.assignments)
              .values({
                id: randomUUID(),
                runId: id,
                phase: 'investigation',
                status: 'running',
                scopeRevision: 1,
                goalRevision: 1,
                sessionId: `sess-${randomUUID()}`,
                parentFactIds: [],
                sourceOrigins: ['https://quiet.example.com'],
                title: 'Reclaimed worker',
                objective: 'Probe',
                createdAt: Date.now(),
              })
              .run()
            return null
          },
        },
      })
      await assert.rejects(
        () => deleteProjectWithActiveGuard(store, exec, lab, { projectId, waitTimeoutMs: 50 }),
        (err: unknown) =>
          err instanceof RunDeleteBusyError &&
          err.activeRunIds.length === 1 &&
          err.activeRunIds[0] === runId &&
          /reactivated/.test(err.message),
      )
      assert.equal(store.project(projectId).id, projectId)
      assert.equal(store.run(runId).status, 'running')
    }),
  )

  test(
    'a quiescent project still deletes, and an absent project reports deleted: false',
    withStore(async store => {
      const { projectId } = seedProjectRun(store)
      const { exec, lab } = makeDeleteControls()
      assert.deepEqual(await deleteProjectWithActiveGuard(store, exec, lab, { projectId }), {
        deleted: true,
        projectId,
        deletedRuns: 1,
      })
      assert.deepEqual(await deleteProjectWithActiveGuard(store, exec, lab, { projectId }), {
        deleted: false,
        projectId,
        deletedRuns: 0,
      })
    }),
  )

  test(
    'pre-read storage errors propagate instead of being reported as an already-deleted project',
    withStore(async store => {
      const { projectId } = seedProjectRun(store)
      const { exec, lab } = makeDeleteControls()
      store.projectsRepo.projectRunIdsForDelete = () => {
        throw new Error('database disk image is malformed')
      }
      await assert.rejects(
        () => deleteProjectWithActiveGuard(store, exec, lab, { projectId }),
        /disk image is malformed/,
      )
    }),
  )
})

describe('project environment switch scope re-validation', () => {
  test(
    'local-lab -> public rejects loopback inventory hosts and allowlist origins until removed',
    withStore(store => {
      process.env.KOVO_ALLOW_LOCAL_LAB = '1'
      const { id: projectId } = store.createProject({
        requestId: randomUUID(),
        name: 'Lab Twin',
        seeds: ['https://lab.example.com'],
        environment: 'local-lab',
      })
      const { id: assetId } = store.addProjectAsset({
        requestId: randomUUID(),
        projectId,
        origin: 'http://127.0.0.1:3000',
        source: 'Operator',
        thirdParty: false,
      })
      assert.ok(store.project(projectId).defaultScope.includes('http://127.0.0.1:3000'))
      const toPublic = () =>
        store.projectsRepo.updateProject({
          requestId: randomUUID(),
          projectId,
          environment: 'public',
        })
      assert.throws(toPublic, /Cannot switch project to public: .*http:\/\/127\.0\.0\.1:3000/)
      assert.equal(store.project(projectId).environment, 'local-lab')

      store.projectsRepo.deleteProjectAsset({ requestId: randomUUID(), projectId, assetId })
      store.projectsRepo.updateProjectSandboxWriteAllowlist({
        requestId: randomUUID(),
        projectId,
        sandboxWriteAllowlist: [
          { origin: 'http://127.0.0.1:3000', method: 'POST', pathPattern: '/api/*' },
        ],
      })
      assert.throws(toPublic, /incompatible scope\/inventory\/allowlist origin/)

      store.projectsRepo.updateProjectSandboxWriteAllowlist({
        requestId: randomUUID(),
        projectId,
        sandboxWriteAllowlist: [],
      })
      assert.equal(toPublic().environment, 'public')
      assert.deepEqual(store.project(projectId).defaultScope, ['https://lab.example.com'])
    }),
  )

  test(
    'local-lab -> public with replacement seeds drops the removed lab-only seed hosts from inventory',
    withStore(store => {
      process.env.KOVO_ALLOW_LOCAL_LAB = '1'
      const { id: projectId } = store.createProject({
        requestId: randomUUID(),
        name: 'Lab Seeds',
        seeds: ['http://127.0.0.1:3000'],
        environment: 'local-lab',
      })
      const switched = store.projectsRepo.updateProject({
        requestId: randomUUID(),
        projectId,
        environment: 'public',
        seeds: ['https://prod.example.com'],
      })
      assert.deepEqual(switched.defaultScope, ['https://prod.example.com'])
      assert.deepEqual(
        store.projectDetail(projectId).assets.map(asset => asset.origin),
        ['https://prod.example.com'],
      )
    }),
  )

  test(
    'public -> local-lab clears wildcard includeSubdomains grants on every inventory host',
    withStore(store => {
      const { id: projectId } = store.createProject({
        requestId: randomUUID(),
        name: 'Wildcard Public',
        seeds: ['https://wild.example.com'],
        environment: 'public',
        includeSubdomains: true,
      })
      const includeFlags = () =>
        store.db
          .select({ includeSubdomains: tables.projectAssets.includeSubdomains })
          .from(tables.projectAssets)
          .all()
          .map(row => Boolean(row.includeSubdomains))
      assert.deepEqual(includeFlags(), [true])
      store.projectsRepo.updateProject({
        requestId: randomUUID(),
        projectId,
        environment: 'local-lab',
      })
      assert.deepEqual(includeFlags(), [false])
    }),
  )
})
