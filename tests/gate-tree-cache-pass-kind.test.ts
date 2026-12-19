/**
 * refs/notes/gate-cache PASS kinds (scripts/lib/gate-tree-cache.mts `recordGatePass`): an attested residual gate PASS
 * (pre-enqueue-tree-attestation.mts) is the merge gate's own verdict on the tree and is cached like a full run (the
 * default gate used to skip it, so almost no PASS was recorded and the hit rate sat near 4%); a FAST_IMPACT_P0 closure
 * PASS is never cached. A train merge commit re-issued with its folded regen files (same tree, another sha) hits.
 * Real git in a temp repo.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gateCacheKey, lookupGateCache, recordGatePass } from '../scripts/lib/gate-tree-cache.mts'

const ENV = {
  ...process.env,
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
}
const git = (
  cwd: string,
  args: string[],
  o: { env?: NodeJS.ProcessEnv; allowFail?: boolean } = {},
) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...ENV, ...o.env } })
  if (r.status !== 0 && !o.allowFail) throw new Error(`git ${args.join(' ')}: ${r.stderr}`)
  return { ok: r.status === 0, out: (r.stdout || '').trim(), err: r.stderr }
}

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-gate-pass-kind-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  git(repo, ['init', '-q', '-b', 'main'])
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git(repo, ['add', '-A'])
  git(repo, ['commit', '-q', '-m', 'base'])
  const base = git(repo, ['rev-parse', 'HEAD']).out
  writeFileSync(join(repo, 'b.txt'), 'b\n')
  git(repo, ['add', '-A'])
  git(repo, ['commit', '-q', '-m', 'Merge agents/x (merge batch)'])
  const tip = git(repo, ['rev-parse', 'HEAD']).out
  const key = (tipSha: string) =>
    gateCacheKey(git, repo, { baseSha: base, tipSha, gateCmd: 'bash scripts/worker-gate.sh' })
  return { repo, base, tip, key }
}

test('an attested residual PASS is recorded and a re-issued commit with the same tree hits', t => {
  const s = setup(t)
  const key = s.key(s.tip)
  assert.equal(lookupGateCache(git, s.repo, key, {}).hit, false)
  assert.equal(recordGatePass(git, s.repo, key, { kind: 'attested_residual' }), true)
  const tree = git(s.repo, ['rev-parse', `${s.tip}^{tree}`]).out
  const msg = ['-m', 'Merge agents/x (merge batch)', '-m', 'Reset to base and rebuilt: x']
  const reissued = git(s.repo, ['commit-tree', tree, '-p', s.base, ...msg]).out
  assert.notEqual(reissued, s.tip)
  assert.equal(lookupGateCache(git, s.repo, s.key(reissued), {}).hit, true)
})

test('a FAST_IMPACT_P0 closure PASS is never cached', t => {
  const s = setup(t)
  const key = s.key(s.tip)
  assert.equal(recordGatePass(git, s.repo, key, { kind: 'fast_impact_p0' }), false)
  assert.equal(lookupGateCache(git, s.repo, key, {}).hit, false)
  assert.equal(git(s.repo, ['notes', '--ref=refs/notes/gate-cache', 'list'], {}).out, '')
})
