/**
 * QA 518c92719 (P1 data loss): a KEEP_OUT=1 job dir (REMOTE_JOB_KEPT: the out.bundle step failed) has no out.bundle,
 * so the remote tmp GC used to remove its worktree and dir; the next job's `prune_stale_job_refs` then deleted the now
 * unattached `kovo-job-<runId>` branch, the only ref to the finished commits. The GC result state is now typed
 * (`bundle | kept | none`): a kept dir and its job branch survive both the GC and the stale-ref sweep, while a dead dir
 * whose result was consumed (`none`) is still collected. Real processes over real git repos.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { STALE_JOB_REF_PRUNE_CALL, staleJobRefPruneDefinition } from '../scripts/lib/pool-stale-job-refs.mts'
import { REMOTE_OUT_KEPT_FILE, REMOTE_TMP_GC_JS, REMOTE_TMP_GC_MIN_AGE_MS } from '../scripts/lib/remote-tmp-gc.mts'

const OTHER_BOOT = '00000000-1111-2222-3333-444444444444'
const HOURS = 3600 * 1000
const OLD_STAMP = String(Date.now() - 3 * HOURS) // a runId stamp past the stale-ref TTL

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'remote-tmp-gc-kept-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-qm', 'base')
  const kt = join(dir, 'tmp')
  mkdirSync(kt)
  /** A dead (prior-boot owner) job dir whose worktree holds a finished commit on its job branch. */
  const jobDir = (name: string, runId: string, kept: boolean) => {
    const d = join(kt, `kovo-remote-${name}`)
    mkdirSync(d)
    const branch = `kovo-job-${runId}`
    git(repo, 'worktree', 'add', '-q', '-b', branch, join(d, 'wt'), 'HEAD')
    git(join(d, 'wt'), 'commit', '-q', '--allow-empty', '-m', `finished ${name}`)
    writeFileSync(join(d, 'kovo-owner'), `${OTHER_BOOT} 4242\n`)
    if (kept) writeFileSync(join(d, REMOTE_OUT_KEPT_FILE), `refs/heads/${branch}\n`)
    const when = new Date(Date.now() - 3 * HOURS)
    utimesSync(d, when, when)
    return { dir: d, branch, sha: git(join(d, 'wt'), 'rev-parse', 'HEAD') }
  }
  const gc = () => {
    const r = spawnSync(process.execPath, ['-e', REMOTE_TMP_GC_JS, '--', kt, String(REMOTE_TMP_GC_MIN_AGE_MS), '-'], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout
  }
  const prune = () => {
    const script = [staleJobRefPruneDefinition(), `REMOTE_REPO='${repo}'`, `REMOTE_TMP='${kt}/kovo-remote-NEXT01'`, STALE_JOB_REF_PRUNE_CALL]
    const r = spawnSync('sh', ['-c', script.join('\n')], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stderr
  }
  const hasBranch = (b: string) =>
    spawnSync('git', ['-C', repo, 'rev-parse', '--verify', '-q', `refs/heads/${b}`]).status === 0
  return { repo, jobDir, gc, prune, hasBranch }
}

test('GC keeps a KEEP_OUT=1 dir and its worktree; a dead consumed dir is still collected', t => {
  const { repo, jobDir, gc, hasBranch } = sandbox(t)
  const kept = jobDir('KEPT01', `${OLD_STAMP}-11-aa`, true)
  const done = jobDir('DONE01', `${OLD_STAMP}-22-bb`, false)
  const report = gc()
  assert.match(report, /^remote-tmp-gc: scanned=2 removed=1 young=0 live=0 kept=1 stranded=0 failed=0 boot=/m)
  assert.match(report, /removed .*kovo-remote-DONE01 \(prior boot /)
  assert.ok(existsSync(join(kept.dir, 'wt', 'a.txt')), 'kept worktree intact')
  assert.equal(existsSync(done.dir), false, 'consumed dir collected')
  const list = git(repo, 'worktree', 'list', '--porcelain')
  assert.ok(list.includes(`branch refs/heads/${kept.branch}`), 'kept job branch stays checked out')
  assert.ok(!list.includes('kovo-remote-DONE01'), 'collected worktree pruned')
  assert.ok(hasBranch(kept.branch))
})

test('prune_stale_job_refs never deletes the branch of a kept job dir, even once unattached', t => {
  const { repo, jobDir, prune, hasBranch } = sandbox(t)
  const kept = jobDir('KEPT01', `${OLD_STAMP}-11-aa`, true)
  const done = jobDir('DONE01', `${OLD_STAMP}-22-bb`, false)
  // Worst case: both worktrees are gone (e.g. removed before this fix), so neither branch is checked out.
  for (const j of [kept, done]) git(repo, 'worktree', 'remove', '--force', '--force', join(j.dir, 'wt'))
  const stderr = prune()
  assert.match(stderr, /KOVO_STALE_JOB_REFS_PRUNED 1/)
  assert.ok(hasBranch(kept.branch), 'kept job branch survives the stale-ref sweep')
  assert.equal(git(repo, 'rev-parse', `refs/heads/${kept.branch}`), kept.sha, 'finished commit still reachable')
  assert.equal(hasBranch(done.branch), false, 'an unkept stale job branch is still pruned')
  // Consumed: once the host takes the result (dir / marker removed), the branch is ordinary stale garbage again.
  rmSync(kept.dir, { recursive: true, force: true })
  assert.match(prune(), /KOVO_STALE_JOB_REFS_PRUNED 1/)
  assert.equal(hasBranch(kept.branch), false)
})
