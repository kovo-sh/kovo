// @live-state: migrates a temp copy of the local .kovo smoke DB when one is present
import assert from 'node:assert/strict'
import { copyFileSync, existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { Store } from '../src/server/store.ts'

test('Store.initV3Schema auto-migrates existing .kovo/dyad-v2-smoke SQLite cleanly', () => {
  const sourceDir = resolve('.kovo/dyad-v2-smoke/data')
  const sourceDb = join(sourceDir, 'kovo.sqlite')
  if (!existsSync(sourceDb)) {
    // Skip gracefully only if smoke DB does not exist in a fresh checkout
    return
  }

  const tempDir = mkdtempSync(join(tmpdir(), 'kovo-migrate-smoke-'))
  try {
    copyFileSync(sourceDb, join(tempDir, 'kovo.sqlite'))
    for (const suffix of ['-wal', '-shm']) {
      if (existsSync(sourceDb + suffix)) {
        copyFileSync(sourceDb + suffix, join(tempDir, 'kovo.sqlite' + suffix))
      }
    }

    const migrated = new Store(tempDir)
    try {
      const runCols = (migrated.client.prepare('PRAGMA table_info(runs)').all() as Array<{ name: string }>).map(r => r.name)
      assert.ok(runCols.includes('approval_policy'))
      assert.ok(runCols.includes('approved_endpoint_patterns'))

      const approvalCols = (migrated.client.prepare('PRAGMA table_info(approval_requests)').all() as Array<{ name: string }>).map(r => r.name)
      assert.ok(approvalCols.includes('policy_note'))
      assert.ok(approvalCols.includes('risk_level'))

      const ws = migrated.listWorkspace()
      for (const proj of ws.projects) {
        const detail = migrated.projectDetail(proj.id)
        for (const r of detail.runs) {
          const full = migrated.run(r.id)
          assert.ok(['auto_review', 'yolo', 'strict'].includes(full.approvalPolicy))
        }
      }
    } finally {
      migrated.close()
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true })
  }
})
