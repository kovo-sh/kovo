/**
 * `createInProcessExecutionSeam` setup failures leave no orphan cell rows: a failed white-box repo mount or a failed
 * run approval deletes the cell's freshly created project (cascading its personas / run) before the error propagates.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  createInProcessExecutionSeam,
  type InProcessExecutionSeamOptions,
} from '../src/server/app/in-process-execution-seam.ts'
import { Store } from '../src/server/store.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

function withStore(fn: (storage: Store, dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'in-process-cell-cleanup-'))
  const storage = new Store(dir)
  return fn(storage, dir).finally(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
}

function cellOptions(
  storage: Store,
  overrides: Partial<InProcessExecutionSeamOptions>,
): InProcessExecutionSeamOptions {
  return {
    storage,
    repo: { kind: 'blackbox' },
    // Setup fails before any service is touched.
    services: {} as InProcessExecutionSeamOptions['services'],
    target: 'http://127.0.0.1:9',
    environment: 'local-lab',
    capabilityTier: 1,
    goal: 'setup cleanup probe',
    personas: [
      {
        id: 'member_one',
        tenantId: 'org-a',
        role: 'member',
        privilegeTier: 'low',
        authKind: 'bearer',
        secret: 'tok-member-one',
      },
    ],
    budgetUsd: 1,
    maxDurationMs: 5_000,
    signal: new AbortController().signal,
    ...overrides,
  }
}

describe('in-process cell setup cleanup', () => {
  it('a failed run approval deletes the cell project and its persona rows', () =>
    withStore(async storage => {
      await assert.rejects(
        createInProcessExecutionSeam(cellOptions(storage, { budgetUsd: 0 })),
        /budgetUsd/,
      )
      assert.deepEqual(storage.listWorkspace().projects, [], 'no orphan cell project row')
    }))

  it('a failed white-box repo mount deletes the cell project', () =>
    withStore(async (storage, dir) => {
      const missing = join(dir, 'no-such-repo')
      await assert.rejects(
        createInProcessExecutionSeam(
          cellOptions(storage, { repo: { kind: 'whitebox', repoDir: missing } }),
        ),
        { code: 'ENOENT' },
      )
      assert.deepEqual(storage.listWorkspace().projects, [], 'no orphan cell project row')
    }))
})
