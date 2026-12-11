/**
 * Guard: the retired host `search_repo` compute task stays deleted. Its only production caller (the optional
 * `repo.search` seam port) is gone, so the task kind, its scanner module and the host-only `/repos` stager must not
 * come back as hollow wiring.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { UntrustedTaskKind } from '../src/server/runtime/sandbox/untrusted-compute-pool-contract.ts'
import * as facade from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'

/** Compile-time pin: `tsc` rejects this file if `search_repo` re-enters the task-kind contract. */
type SearchRepoKindAbsent = [Extract<UntrustedTaskKind, 'search_repo'>] extends [never]
  ? true
  : false
const searchRepoKindAbsent: SearchRepoKindAbsent = true

test('untrusted compute task kinds exclude search_repo', async t => {
  t.after(() => facade.closeSharedUntrustedComputePool())
  assert.equal(searchRepoKindAbsent, true)
  assert.equal('executeSearchRepoScan' in facade, false)
  await assert.rejects(
    facade.runUntrustedTask('search_repo', { realTarget: '.', query: 'x' }),
    /Unsupported untrusted compute task kind: search_repo/,
  )
})

test('retired search_repo scanner and host repo stager modules stay deleted', async () => {
  for (const spec of [
    '../src/server/runtime/sandbox/untrusted-compute-pool-search-repo.ts',
    '../src/server/runtime/sandbox/repo-mount-stage.ts',
    '../src/server/core/fs/read-regular-file.ts',
  ]) {
    await assert.rejects(
      import(spec),
      { code: 'ERR_MODULE_NOT_FOUND' },
      `${spec} must stay deleted`,
    )
  }
})
