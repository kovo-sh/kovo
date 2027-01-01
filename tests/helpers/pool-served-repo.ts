/**
 * Makes a test's small repository one that the pool serves: post-job-placement.mts asks only whether a repository holds the
 * root commit of this one. Its raw object is enough, so no test needs a copy of this repository's files or history.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { POOL_REPO_GENESIS } from '../../scripts/lib/post-job-placement.mts'

const REPO = resolve(import.meta.dirname, '../..')

export function serveFromPool(repo: string): void {
  const genesis = spawnSync('git', ['-C', REPO, 'cat-file', 'commit', POOL_REPO_GENESIS])
  const args = ['-C', repo, 'hash-object', '-t', 'commit', '-w', '--stdin', '--literally']
  const written = spawnSync('git', args, { input: genesis.stdout, encoding: 'utf8' })
  assert.equal(written.stdout.trim(), POOL_REPO_GENESIS, `${genesis.stderr}${written.stderr}`)
}
