/**
 * Post-merge reviews reuse pooled detached worktrees (scripts/lib/post-merge-review-worktree-pool.mts): a second
 * review on a reused worktree writes only the changed paths and sees exactly the `<head>` tree; a faulted or dirty
 * worktree is discarded, never reviewed; a dead owner's claim is swept. Real git, real files, no network.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import {
  acquireReviewWorktree,
  releaseReviewWorktree,
} from '../scripts/lib/post-merge-review-worktree-pool.mts'
import { ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'
import { defaultReview } from '../scripts/lib/post-merge-review.mts'
import { withReviewHostUnit } from './helpers/review-host-unit.ts'

type Ctx = { after: (fn: () => void) => void }

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

/** A repo with 20 tracked files (`f<i>.txt`) + scripts/a.mjs, and the env pointing the kovo tmp dir inside it. */
function fixture(t: Ctx) {
  const dir = mkdtempSync(join(tmpdir(), 'pmr-pool-'))
  t.after(() => {
    spawnSync('chmod', ['-R', 'u+rwx', dir])
    rmSync(dir, { recursive: true, force: true })
  })
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q')
  for (let i = 0; i < 20; i += 1) writeFileSync(join(repo, `f${i}.txt`), `file ${i}\n`)
  writeFileSync(join(repo, '.gitignore'), 'cache/\n')
  writeFileSync(join(repo, 'scripts', 'a.mjs'), 'export const a = 0\n')
  git(repo, 'add', '.')
  git(repo, 'commit', '-qm', 'base')
  const env = { ...process.env, KOVO_TMPDIR: join(dir, 'tmp') }
  const commit = (msg: string, edit: () => void) => {
    edit()
    git(repo, 'add', '-A')
    git(repo, 'commit', '-qm', msg)
    return git(repo, 'rev-parse', 'HEAD')
  }
  return { dir, repo, env, base: git(repo, 'rev-parse', 'HEAD'), commit }
}

const registered = (repo: string): string[] =>
  git(repo, 'worktree', 'list', '--porcelain')
    .split('\n')
    .filter(l => l.startsWith('worktree '))
    .map(l => l.slice('worktree '.length))

/** The worktree's checkout is exactly `head`: HEAD, tracked paths, contents, and nothing else on disk. */
function assertExactTree(repo: string, wt: string, head: string): void {
  assert.equal(git(wt, 'rev-parse', 'HEAD'), head)
  assert.equal(git(wt, 'status', '--porcelain', '--ignored', '--untracked-files=all'), '')
  assert.deepEqual(
    git(wt, 'ls-files').split('\n'),
    git(repo, 'ls-tree', '-r', '--name-only', head).split('\n'),
  )
  for (const f of git(wt, 'ls-files').split('\n'))
    assert.equal(readFileSync(join(wt, f), 'utf8'), git(repo, 'show', `${head}:${f}`) + '\n', f)
}

function acquire(repo: string, rev: string, env: NodeJS.ProcessEnv) {
  const a = acquireReviewWorktree(repo, rev, env)
  assert.ok(a.ok, a.ok ? '' : a.err)
  return a.worktree
}

test('a reused worktree writes only the changed paths and sees exactly the new head', t => {
  const f = fixture(t)
  const first = acquire(f.repo, f.base, f.env)
  assert.equal(first.reused, false)
  assertExactTree(f.repo, first.wt, f.base)
  // Review leftovers: an untracked file and an ignored cache dir.
  writeFileSync(join(first.wt, 'scratch.txt'), 'x\n')
  mkdirSync(join(first.wt, 'cache'))
  writeFileSync(join(first.wt, 'cache', 'blob'), 'y\n')
  releaseReviewWorktree(first)
  const head = f.commit('head', () => {
    writeFileSync(join(f.repo, 'f1.txt'), 'changed\n')
    rmSync(join(f.repo, 'f2.txt'))
    writeFileSync(join(f.repo, 'new.txt'), 'new\n')
  })
  // Backdate every unchanged file: a rewrite would give it a new inode or a fresh mtime.
  const old = new Date('2020-01-01T00:00:00Z')
  const unchanged = git(f.repo, 'ls-tree', '-r', '--name-only', head)
    .split('\n')
    .filter(p => p !== 'f1.txt' && p !== 'new.txt')
  for (const p of unchanged) utimesSync(join(first.wt, p), old, old)
  const before = new Map(unchanged.map(p => [p, statSync(join(first.wt, p))]))
  const second = acquire(f.repo, head, f.env)
  assert.equal(second.wt, first.wt)
  assert.equal(second.reused, true)
  assertExactTree(f.repo, second.wt, head)
  for (const p of unchanged) {
    const now = statSync(join(second.wt, p))
    assert.equal(now.ino, before.get(p)!.ino, `${p} rewritten`)
    assert.equal(now.mtimeMs, before.get(p)!.mtimeMs, `${p} rewritten`)
  }
  assert.equal(existsSync(join(second.wt, 'f2.txt')), false)
  assert.equal(existsSync(join(second.wt, 'scratch.txt')), false)
  assert.equal(existsSync(join(second.wt, 'cache')), false)
  releaseReviewWorktree(second)
})

test('concurrent reviews each claim their own worktree; the pool grows only when none is idle', t => {
  const f = fixture(t)
  const a = acquire(f.repo, f.base, f.env)
  const b = acquire(f.repo, f.base, f.env)
  assert.notEqual(a.wt, b.wt)
  releaseReviewWorktree(a)
  const c = acquire(f.repo, f.base, f.env)
  assert.equal(c.wt, a.wt)
  assert.equal(c.reused, true)
  releaseReviewWorktree(b)
  releaseReviewWorktree(c)
})

test('a faulted idle worktree (stale index.lock) is discarded and a fresh exact one is reviewed', t => {
  const f = fixture(t)
  const first = acquire(f.repo, f.base, f.env)
  releaseReviewWorktree(first)
  const gitDir = resolve(first.wt, git(first.wt, 'rev-parse', '--git-dir'))
  writeFileSync(join(gitDir, 'index.lock'), '')
  const head = f.commit('head', () => writeFileSync(join(f.repo, 'f3.txt'), 'changed\n'))
  const next = acquire(f.repo, head, f.env)
  assert.notEqual(next.wt, first.wt)
  assert.equal(next.reused, false)
  assertExactTree(f.repo, next.wt, head)
  assert.equal(existsSync(first.wt), false)
  assert.equal(registered(f.repo).includes(first.wt), false)
  releaseReviewWorktree(next)
})

test('a dirty idle worktree that cannot be cleaned is never reviewed', t => {
  const f = fixture(t)
  const first = acquire(f.repo, f.base, f.env)
  mkdirSync(join(first.wt, 'stuck'))
  writeFileSync(join(first.wt, 'stuck', 'file'), 'x\n')
  chmodSync(join(first.wt, 'stuck'), 0o555)
  releaseReviewWorktree(first)
  const next = acquire(f.repo, f.base, f.env)
  assert.notEqual(next.wt, first.wt)
  assertExactTree(f.repo, next.wt, f.base)
  releaseReviewWorktree(next)
  // The leftover stays claimed (never handed out as idle) until it is removed.
  chmodSync(join(first.wt, 'stuck'), 0o755)
  const again = acquire(f.repo, f.base, f.env)
  assert.notEqual(again.wt, first.wt)
  releaseReviewWorktree(again)
})

test('a claim held by a dead owner is swept with its worktree', t => {
  const f = fixture(t)
  const first = acquire(f.repo, f.base, f.env)
  const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  }).stdout
  writeFileSync(`${first.wt}.claim`, `kovo-review-pool owner pid=${dead}\n`)
  const next = acquire(f.repo, f.base, f.env)
  assert.notEqual(next.wt, first.wt)
  assert.equal(existsSync(first.wt), false)
  assert.equal(existsSync(`${first.wt}.claim`), false)
  assert.equal(registered(f.repo).includes(first.wt), false)
  releaseReviewWorktree(next)
})

test('a claim whose owner PID was recorded on another boot is swept even while that PID is live', t => {
  const f = fixture(t)
  const first = acquire(f.repo, f.base, f.env)
  assert.match(
    readFileSync(`${first.wt}.claim`, 'utf8'),
    /^kovo-review-pool owner pid=\d+ host=\S+ boot=\S* start=\S*$/m,
  )
  const stale = `host=${hostname()} boot=old-boot start=`
  writeFileSync(`${first.wt}.claim`, `kovo-review-pool owner pid=${process.pid} ${stale}\n`)
  const next = acquire(f.repo, f.base, f.env)
  assert.notEqual(next.wt, first.wt)
  assert.equal(existsSync(first.wt), false)
  assert.equal(existsSync(`${first.wt}.claim`), false)
  releaseReviewWorktree(next)
})

test('defaultReview: the second review runs on the reused worktree at exactly its head', async t => {
  const f = fixture(t)
  const seen = join(f.dir, 'seen')
  const pass = JSON.stringify({ verdict: 'PASS', findings: [] })
  // defaultReview reads the host env (consumer unit PATH, kovo tmp dir) from process.env: set it for this file.
  const saved = { ...process.env }
  t.after(() => {
    for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]
    Object.assign(process.env, saved)
  })
  Object.assign(
    process.env,
    withReviewHostUnit(t, {
      ...f.env,
      KOVO_GATE_STATE_DIR: join(f.dir, 'state'),
      KOVO_OPUS_REVIEW_CMD: `pwd >> '${seen}'; git status --porcelain --ignored >> '${seen}'; echo '${pass}'`,
      KOVO_OPUS_REVIEW_CACHE_DIR: join(f.dir, 'cache'),
    }),
  )
  const review = (baseSha: string, headSha: string) =>
    defaultReview({
      ...{ tier: 'opus', repo: f.repo, baseSha, headSha },
      ...{ queueFile: join(f.dir, 'queue.json'), signal: null },
    })
  const h1 = f.commit('one', () =>
    writeFileSync(join(f.repo, 'scripts', 'a.mjs'), 'export const a = 1\n'),
  )
  assert.equal((await review(f.base, h1)).verdict, 'PASS')
  const h2 = f.commit('two', () =>
    writeFileSync(join(f.repo, 'scripts', 'a.mjs'), 'export const a = 2\n'),
  )
  assert.equal((await review(h1, h2)).verdict, 'PASS')
  const [wt1, wt2, ...rest] = readFileSync(seen, 'utf8').trim().split('\n')
  assert.equal(wt2, wt1)
  assert.deepEqual(rest, [], 'the reviewer saw a dirty tree')
  assertExactTree(f.repo, wt2!, h2)
})

test('the real review child reuses the pooled worktree on its second range (real process)', t => {
  const f = fixture(t)
  const state = join(f.dir, 'state')
  const seen = join(f.dir, 'seen')
  const pass = JSON.stringify({ verdict: 'PASS', findings: [] })
  const stub = `pwd >> '${seen}'; git rev-parse HEAD >> '${seen}'; echo '${pass}'`
  const env = withReviewHostUnit(t, {
    ...f.env,
    KOVO_GATE_STATE_DIR: state,
    KOVO_OPUS_REVIEW_CMD: stub,
    KOVO_OPUS_REVIEW_CACHE_DIR: join(f.dir, 'cache'),
    // A shadow review would claim a pooled worktree of its own (tests/opus56-shadow-review.test.ts covers it).
    KOVO_OPUS56_SHADOW: '0',
  })
  const run = (base: string, head: string) => {
    const argv = ['scripts/lib/post-merge-review.mts', 'run', '--repo', f.repo, '--base', base]
    argv.push('--head', head, '--state-dir', state, '--queue-file', join(f.dir, 'queue.json'))
    argv.push('--branch', `agents/x=${head}`)
    const r = spawnSync(process.execPath, argv, { env, encoding: 'utf8' })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    return r.stderr
  }
  const h1 = f.commit('one', () =>
    writeFileSync(join(f.repo, 'scripts', 'a.mjs'), 'export const a = 1\n'),
  )
  const h2 = f.commit('two', () =>
    writeFileSync(join(f.repo, 'scripts', 'a.mjs'), 'export const a = 2\n'),
  )
  assert.match(run(f.base, h1), /reused=false/)
  assert.match(run(h1, h2), /reused=true/)
  const lines = readFileSync(seen, 'utf8').trim().split('\n')
  assert.equal(lines[0], lines[2], 'second review ran in the same worktree')
  assert.deepEqual([lines[1], lines[3]], [h1, h2])
  const done = readLedger(ledgerPath(state)).records.filter(r => r.kind === 'review_done')
  assert.deepEqual(
    done.map(r => r.head),
    [h1, h2],
  )
})
