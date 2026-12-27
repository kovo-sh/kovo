/**
 * Main's first-parent line lists its landings. A branch that had merged main in and landed as it was took that line
 * over (2026-12-27): every landing since the fork moved behind a second parent, and an already settled kernel review ran
 * again over the branch's own sync merge.
 *   - `buildTip` lands such a branch as a merge onto main; a branch that only builds on main's tip still lands as it is.
 *   - `landingRange` reads the stamped main tips, so a line taken over before the fix still names the right landing.
 * Real git repos.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { type Git, landingRange } from '../scripts/lib/kernel-post-review-supersession.mts'
import { buildTip } from '../scripts/lib/merge-batch-build-tip.mts'

/** `main` = init, then `other` landed as a merge; `feature` forked before that landing and merged main in after it. */
function synced(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-first-parent-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const env = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid' },
    ...{ GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid' },
    ...{ GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
  }
  const run: Git = args => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    return { ok: r.status === 0, out: r.stdout.trim() }
  }
  const git = (...args: string[]) => {
    const r = run(args)
    assert.ok(r.ok, `git ${args.join(' ')}`)
    return r.out
  }
  const commit = (branch: string, file: string) => {
    if (git('symbolic-ref', '--short', 'HEAD') !== branch) git('switch', '-q', branch)
    writeFileSync(join(repo, file), `${file}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', file)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const init = commit('main', 'init.txt')
  git('branch', 'feature')
  git('branch', 'other')
  commit('feature', 'feature.txt')
  const pending = commit('other', 'other.txt')
  git('switch', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge other', 'other')
  const landed = git('rev-parse', 'HEAD')
  git('switch', '-q', 'feature')
  git('merge', '-q', '-m', 'Merge main into feature', 'main')
  const feature = git('rev-parse', 'HEAD')
  return { repo, run, git, commit, init, pending, landed, feature }
}

test('a branch that merged main in lands as a merge that keeps main its first parent', t => {
  const r = synced(t)
  const built = buildTip(r.repo, r.landed, [{ name: 'agents/feature', sha: r.feature }])
  assert.deepEqual([built.conflicts, built.faults], [[], []])
  assert.equal(r.git('rev-parse', `${built.tip}^@`), `${r.landed}\n${r.feature}`)
  assert.equal(r.git('diff', '--stat', built.tip, r.feature), '', 'the gated tree is the branch')
})

test('a branch built on the main tip still lands as it is', t => {
  const r = synced(t)
  r.git('branch', 'follow', r.landed)
  const sha = r.commit('follow', 'follow.txt')
  const built = buildTip(r.repo, r.landed, [{ name: 'agents/follow', sha }])
  assert.equal(built.tip, sha)
})

test('a line a synced branch took over still gives each review the landing it was filed for', t => {
  const r = synced(t)
  // The old landing: main moved straight to the branch head.
  for (const tip of [r.init, r.landed, r.feature])
    r.git('notes', '--ref=refs/notes/merge-gate', 'add', '-m', 'merge-gate: PASS', tip)
  const line = r.git('rev-list', '--first-parent', r.feature).split('\n')
  assert.ok(!line.includes(r.landed), 'precondition: the landing left the first-parent line')
  assert.deepEqual(landingRange(r.run, r.pending, r.feature), { base: r.init, head: r.landed })
  assert.deepEqual(landingRange(r.run, r.feature, r.feature), { base: r.landed, head: r.feature })
})

test('a stamp left on a tip whose push was refused is never taken for the main tip before a landing', t => {
  const r = synced(t)
  const stamp = (tip: string) =>
    r.git('notes', '--ref=refs/notes/merge-gate', 'add', '-m', 'merge-gate: PASS', tip)
  const refused = r.git('rev-parse', 'feature~1') // gated and stamped on init, then main moved under its push
  const head = r.commit('feature', 'later.txt')
  for (const tip of [r.init, refused, r.landed, head]) stamp(tip)
  assert.match(String(landingRange(r.run, head, head)), /no stamped main tip bounds the branch/)
  // Landed as the train now lands it, the first parent settles which tip was main.
  r.git('notes', '--ref=refs/notes/merge-gate', 'remove', head)
  const { tip } = buildTip(r.repo, r.landed, [{ name: 'agents/feature', sha: head }])
  stamp(tip)
  assert.deepEqual(landingRange(r.run, head, tip), { base: r.landed, head: tip })
})

test('each branch of a batch landing keeps its own review range', t => {
  const r = synced(t)
  r.git('branch', 'second', r.init)
  const second = r.commit('second', 'second.txt')
  const { tip } = buildTip(r.repo, r.init, [
    { name: 'agents/other', sha: r.pending },
    { name: 'agents/second', sha: second },
  ])
  for (const sha of [r.init, tip])
    r.git('notes', '--ref=refs/notes/merge-gate', 'add', '-m', 'merge-gate: PASS', sha)
  assert.deepEqual(landingRange(r.run, second, tip), {
    base: r.git('rev-parse', `${tip}^1`),
    head: tip,
  })
  assert.deepEqual(landingRange(r.run, r.pending, tip), { base: r.init, head: r.pending })
})
