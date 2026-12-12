import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  extractFixesTrailerIds,
  loadPlanDocuments,
  resolveIdInPlans,
} from '../scripts/check-fix-provenance.ts'
import {
  FIXES_HOOK_DIR_NAME,
  installFixesCommitMsgHook,
  removeFixesCommitMsgHook,
  validateFixesId,
} from '../scripts/lib/dispatch-fixes-hook.mts'

const FIXES_ID = 'FIXHOOK-07'

// Hermetic git: ignore the operator's global/system config (hooksPath, gpgsign, templates) in-process and in hooks.
process.env.GIT_CONFIG_GLOBAL = '/dev/null'
process.env.GIT_CONFIG_NOSYSTEM = '1'
for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR'])
  delete process.env[key]
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'fixture',
  GIT_AUTHOR_EMAIL: 'fixture@example.test',
  GIT_COMMITTER_NAME: 'fixture',
  GIT_COMMITTER_EMAIL: 'fixture@example.test',
}

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    env: GIT_ENV,
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()
}

function writeExecutable(path: string, body: string): void {
  writeFileSync(path, body)
  chmodSync(path, 0o755)
}

/** Repo with `core.hooksPath=.githooks` (commit-msg + post-commit markers) and one linked worktree. */
function fixtureRepo(t: TestContext): { root: string; wt: string; gitDir: string } {
  const root = mkdtempSync(join(tmpdir(), 'kovo-fixes-hook-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'plans'), { recursive: true })
  mkdirSync(join(repo, '.githooks'))
  writeFileSync(
    join(repo, 'plans', 'FIXHOOK.md'),
    `# Hook fixture\n\n- ${FIXES_ID}: dispatch trailer automation\n`,
  )
  writeExecutable(
    join(repo, '.githooks', 'commit-msg'),
    '#!/bin/sh\ntouch "$(git rev-parse --git-dir)/chained-commit-msg"\n',
  )
  writeExecutable(
    join(repo, '.githooks', 'post-commit'),
    '#!/bin/sh\ntouch "$(git rev-parse --git-dir)/chained-post-commit"\n',
  )
  git(root, 'init', '-q', '-b', 'trunk', 'repo')
  git(repo, 'config', 'core.hooksPath', '.githooks')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const wt = join(root, 'wt')
  git(repo, 'worktree', 'add', '-q', wt, '-b', 'agents/fixture')
  return { root, wt, gitDir: git(wt, 'rev-parse', '--path-format=absolute', '--git-dir') }
}

function commit(wt: string, file: string, message: string): string {
  writeFileSync(join(wt, file), `${file}\n`)
  git(wt, 'add', file)
  git(wt, 'commit', '-q', '-m', message)
  return git(wt, 'log', '-1', '--format=%B')
}

test('commit without Fixes gets the trailer appended inside the existing trailer block', t => {
  const { wt, gitDir } = fixtureRepo(t)
  const installed = installFixesCommitMsgHook({ gitDir, fixesId: FIXES_ID })
  assert.deepEqual(installed.planFiles, ['plans/FIXHOOK.md'])
  assert.deepEqual(installed.chainedHooks, ['post-commit'])
  assert.equal(
    git(wt, 'rev-parse', '--path-format=absolute', '--git-path', 'hooks'),
    installed.hookDir,
  )

  const plain = commit(wt, 'a.txt', 'feat: kernel tweak')
  assert.equal(plain, `feat: kernel tweak\n\nFixes: ${FIXES_ID}`)

  const coAuthored = commit(
    wt,
    'b.txt',
    'feat: second\n\nBody text.\n\nCo-Authored-By: Bot <bot@example.test>',
  )
  assert.equal(
    coAuthored,
    `feat: second\n\nBody text.\n\nCo-Authored-By: Bot <bot@example.test>\nFixes: ${FIXES_ID}`,
  )

  // Contract with the real checker: the appended trailer parses and resolves exactly like check-fix-provenance does.
  assert.deepEqual(extractFixesTrailerIds(coAuthored), [FIXES_ID])
  assert.deepEqual(resolveIdInPlans(FIXES_ID, loadPlanDocuments(wt)), ['plans/FIXHOOK.md'])

  // The previously effective core.hooksPath (.githooks) still runs: commit-msg chained, post-commit shimmed.
  assert.ok(existsSync(join(gitDir, 'chained-commit-msg')))
  assert.ok(existsSync(join(gitDir, 'chained-post-commit')))
})

test('commit already carrying Fixes (any case, body or trailer) and merge commits are untouched', t => {
  const { wt, gitDir } = fixtureRepo(t)
  installFixesCommitMsgHook({ gitDir, fixesId: FIXES_ID })

  const trailer = 'fix: explicit\n\nReviewed-by: someone\nFixes: R3-01'
  assert.equal(commit(wt, 'a.txt', trailer), trailer)
  const lower = 'fix: lower\n\nfixes: R3-02 in body\n\nmore text'
  assert.equal(commit(wt, 'b.txt', lower), lower)

  git(wt, 'switch', '-q', '-c', 'side', 'HEAD~1')
  commit(wt, 'side.txt', 'side work')
  git(wt, 'switch', '-q', 'agents/fixture')
  git(wt, 'merge', '--no-ff', '-q', '-m', 'Merge side (merge batch)', 'side')
  assert.equal(git(wt, 'log', '-1', '--format=%B'), 'Merge side (merge batch)')
})

test('unknown or malformed fixesId fails closed and install refuses it', t => {
  const { wt, gitDir } = fixtureRepo(t)
  const unknown = validateFixesId({ fixesId: 'FIXHOOK-99', repoDir: wt })
  assert.equal(unknown.ok, false)
  assert.match(
    unknown.ok ? '' : unknown.error,
    /^fixes_id_unresolved: FIXHOOK-99 not found in plans\/\*\.md/,
  )
  // A prefix of a real ID must not resolve (checker uses identifier boundaries).
  assert.equal(validateFixesId({ fixesId: 'FIXHOOK-0', repoDir: wt }).ok, false)
  for (const bad of ['', 'A B', `X'; rm -rf /`, 'R3-01,', 'R3-01.']) {
    const res = validateFixesId({ fixesId: bad, repoDir: wt })
    assert.match(res.ok ? '' : res.error, /^fixes_id_malformed:/, bad)
  }
  assert.deepEqual(validateFixesId({ fixesId: FIXES_ID, repoDir: wt }), {
    ok: true,
    fixesId: FIXES_ID,
    planFiles: ['plans/FIXHOOK.md'],
  })
  assert.throws(
    () => installFixesCommitMsgHook({ gitDir, fixesId: 'FIXHOOK-99' }),
    /fixes_id_unresolved/,
  )
  assert.equal(existsSync(join(gitDir, FIXES_HOOK_DIR_NAME)), false)
})

test('remove restores the prior hooksPath and later commits stay unstamped', t => {
  const { root, wt, gitDir } = fixtureRepo(t)
  assert.throws(
    () => installFixesCommitMsgHook({ gitDir: join(root, 'repo', '.git'), fixesId: FIXES_ID }),
    /not a linked-worktree/,
  )
  installFixesCommitMsgHook({ gitDir, fixesId: FIXES_ID })
  installFixesCommitMsgHook({ gitDir, fixesId: FIXES_ID }) // re-install keeps the original chain target
  assert.deepEqual(removeFixesCommitMsgHook({ gitDir }), { removed: true })
  assert.deepEqual(removeFixesCommitMsgHook({ gitDir }), { removed: false })
  assert.equal(existsSync(join(gitDir, FIXES_HOOK_DIR_NAME)), false)
  assert.equal(
    git(wt, 'rev-parse', '--path-format=absolute', '--git-path', 'hooks'),
    join(wt, '.githooks'),
  )
  assert.equal(commit(wt, 'c.txt', 'chore: after removal'), 'chore: after removal')
})
