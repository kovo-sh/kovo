/**
 * Makes a test's small repository one that the pool serves: post-job-placement.mts asks only whether a repository holds the
 * root commit of this one. Its raw object is enough, so no test needs a copy of this repository's files or history. The
 * object is written out here: a git read of this checkout would make every test that uses it run on each landing.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { POOL_REPO_GENESIS } from '../../scripts/lib/post-job-placement.mts'

const GENESIS_COMMIT = `tree c26b0dfc95c3185374c70061fe75bc8504ed67aa
author Will Chen <admin@keppo.ai> 1797641929 -0800
committer Will Chen <admin@keppo.ai> 1797641929 -0800

chore: initial clean public repository root
`

export function serveFromPool(repo: string): void {
  const args = ['-C', repo, 'hash-object', '-t', 'commit', '-w', '--stdin', '--literally']
  const written = spawnSync('git', args, { input: GENESIS_COMMIT, encoding: 'utf8' })
  assert.equal(written.stdout.trim(), POOL_REPO_GENESIS, written.stderr)
}
