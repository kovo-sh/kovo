/**
 * R305-FLOOD-HOLISTIC-FIX (b): an approved async R3-05 closer (`agents/r305-close-<id>-<epoch>`) is reviewed at the
 * landing commit M but lands from FRESH main: settle `recutCloserOnMain` replays its own commits (`M..branch`) onto
 * the current `main` with git plumbing (messages / authors verbatim, CAS ref move), so the merge train gates only the
 * closer's additive parity-pin diff. A conflict or a merge commit fails closed and never moves the branch.
 * Real git in a temp repo.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { recutCloserOnMain } from '../scripts/lib/post-merge-review-kernel-settle.mts'

const BRANCH = 'agents/r305-close-r305-x-1700000000'
const PIN = 'tests/parity/corpus/r305-x-fp.json'
const SIG = 'tests/parity/pin-signatures/r305-x-fp.json'

function sandbox(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-closer-recut-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{
      GIT_AUTHOR_NAME: 'main',
      GIT_AUTHOR_EMAIL: 'main@t',
      GIT_COMMITTER_NAME: 'c',
      GIT_COMMITTER_EMAIL: 'c@t',
    },
    ...{ GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
  const git = (args: string[], extra: NodeJS.ProcessEnv = {}) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: { ...env, ...extra } })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
  }
  git(['init', '-q', '-b', 'main'])
  write('src/k.ts', 'export const k = 1\n')
  git(['add', '-A'])
  git(['commit', '-q', '-m', 'base'])
  write('src/k.ts', 'export const k = 2\n')
  git(['commit', '-qam', 'landing M'])
  const m = git(['rev-parse', 'HEAD'])
  // The reviewer's closer at M: pin + signature, then the trailer commit.
  git(['checkout', '-q', '-b', BRANCH])
  write(PIN, '{"id":"r305-x-fp","side":"fp","expected":{"confirmed":false}}\n')
  write(SIG, '{"id":"r305-x-fp","signature":"alpha"}\n')
  git(['add', '-A'])
  git(['commit', '-q', '-m', 'test: pin r305-x-fp\n\nAuthor-model: claude-opus-5-5'], {
    GIT_AUTHOR_NAME: 'reviewer',
  })
  const trailer =
    'review: close\n\nReviewed-by: claude-opus-5-5 r305-x-fp\nCloses-post-review: r305-x'
  git(['commit', '-q', '--allow-empty', '-m', trailer], { GIT_AUTHOR_NAME: 'reviewer' })
  git(['checkout', '-q', 'main'])
  // Main moves on after M (later landings).
  write('src/later.ts', 'export const later = true\n')
  git(['add', '-A'])
  git(['commit', '-q', '-m', 'later landing'])
  return {
    repo,
    env,
    git,
    write,
    m,
    main: git(['rev-parse', 'HEAD']),
    old: git(['rev-parse', BRANCH]),
  }
}

test('an approved closer is recut onto fresh main with its own commits verbatim', t => {
  const s = sandbox(t)
  const r = recutCloserOnMain({ repoDir: s.repo, env: s.env }, BRANCH, s.m)
  assert.equal(r.kind, 'recut', JSON.stringify(r))
  if (r.kind !== 'recut') return
  assert.deepEqual([r.main, r.commits], [s.main, 2])
  assert.equal(s.git(['rev-parse', BRANCH]), r.tip)
  assert.equal(s.git(['rev-parse', `${BRANCH}~2`]), s.main, 'cut from fresh main')
  const diff = s.git(['diff', '--name-status', 'main', BRANCH]).split('\n')
  assert.deepEqual(diff, [`A\t${PIN}`, `A\t${SIG}`], 'only the additive parity pins')
  const msg = s.git(['log', '-1', '--format=%B', BRANCH])
  assert.match(msg, /Reviewed-by: claude-opus-5-5 r305-x-fp\nCloses-post-review: r305-x/)
  assert.equal(s.git(['log', '-1', '--format=%an', BRANCH]), 'reviewer')
})

test('a conflicting main or a merge commit fails closed and never moves the branch', t => {
  const s = sandbox(t)
  s.write(PIN, '{"id":"other"}\n')
  s.git(['add', '-A'])
  s.git(['commit', '-q', '-m', 'same pin name landed on main'])
  const r = recutCloserOnMain({ repoDir: s.repo, env: s.env }, BRANCH, s.m)
  assert.equal(r.kind, 'failed')
  assert.equal(s.git(['rev-parse', BRANCH]), s.old)

  const u = sandbox(t)
  u.git(['checkout', '-q', BRANCH])
  u.git(['merge', '-q', '--no-ff', '-m', 'merge main', 'main'])
  u.git(['checkout', '-q', 'main'])
  const before = u.git(['rev-parse', BRANCH])
  const m = recutCloserOnMain({ repoDir: u.repo, env: u.env }, BRANCH, u.m)
  assert.equal(m.kind === 'failed' && /merge commit/.test(m.detail), true, JSON.stringify(m))
  assert.equal(u.git(['rev-parse', BRANCH]), before)
})
