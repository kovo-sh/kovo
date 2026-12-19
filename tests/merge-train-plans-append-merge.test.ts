/**
 * Append-only `plans/*.md` ledger conflicts (scripts/lib/merge-train-manifest-conflict.mts -> merge-train-plans-append.mts):
 * two branches that each append a section to the same ledger resolve through the ONE train resolver (CLI and the
 * detached path merge-batch buildTip / sibling rebase / pre-enqueue call) as ours + blank line + theirs; a hunk where a
 * side edited a base line, or a ledger plus code conflict, stays a conflict. Hermetic temp git repos; the row check and
 * kernel review commands are stubs.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { TIMINGS_SEED_REL } from '../scripts/lib/fast-test-timings-refresh.mts'
import {
  isGeneratedJsonOnlyConflict,
  mergeTreeConflictPaths,
  resolveManifestConflictDetached,
} from '../scripts/lib/merge-train-manifest-conflict.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HELPER = join(ROOT, 'scripts', 'lib', 'merge-train-manifest-conflict.mts')
const LEDGER = 'plans/C1-LEDGER.md'
const BASE_LEDGER = '# C1 ledger\n\n## Fix 0\n\nbase entry\n'
const SECTION_A = '\n## Fix A\n\nbranch entry\n'
const SECTION_B = '\n## Fix B\n\nmain entry\n'

type Files = Record<string, string>
const seed = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`

function setup(t: TestContext, branch: Files, main: Files) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtpa-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const reviewLog = join(dir, 'review.log')
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_MANIFEST_TIMINGS_CHECK_CMD: JSON.stringify([process.execPath, '-e', '']),
    KOVO_MANIFEST_REVIEW_CMD: JSON.stringify([
      process.execPath,
      '-e',
      `require('fs').writeFileSync(${JSON.stringify(reviewLog)}, 'reviewed')`,
      '--',
    ]),
  }
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Files, msg: string) => {
    for (const [f, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), body)
    }
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', msg)
  }
  git(repo, 'init', '-q', '-b', 'main')
  commit(
    {
      [LEDGER]: BASE_LEDGER,
      'a.ts': 'export const a = 0\n',
      [TIMINGS_SEED_REL]: seed({ 'tests/a.test.ts': 100 }),
      'tests/a.test.ts': 'a\n',
    },
    'base',
  )
  git(repo, 'checkout', '-q', '-b', 'agents/x')
  commit(branch, 'x')
  git(repo, 'checkout', '-q', 'main')
  commit(main, 'main side')
  return {
    dir,
    repo,
    env,
    git,
    reviewLog,
    base: git(repo, 'rev-parse', 'main'),
    sha: git(repo, 'rev-parse', 'agents/x'),
  }
}

/** The real resolver CLI on an in-progress conflicted merge (merge-stream.sh's invocation). */
function runCli(f: ReturnType<typeof setup>) {
  const wt = join(f.dir, 'wt')
  f.git(f.repo, 'worktree', 'add', '-q', '--detach', wt, f.base)
  const m = spawnSync('git', ['merge', '--no-edit', '-q', f.sha], {
    cwd: wt,
    encoding: 'utf8',
    env: f.env,
  })
  assert.notEqual(m.status, 0, 'fixture merge must conflict')
  const r = spawnSync(
    process.execPath,
    [HELPER, '--worktree', wt, '--base', f.base, '--branch', 'agents/x', '--deps-source', f.repo],
    { cwd: wt, encoding: 'utf8', env: f.env },
  )
  return { ...r, wt }
}

const appended = () => ({
  branch: { [LEDGER]: BASE_LEDGER + SECTION_A },
  main: { [LEDGER]: BASE_LEDGER + SECTION_B },
})

test('two appended ledger sections resolve with both kept (ours, blank line, theirs)', t => {
  const { branch, main } = appended()
  const f = setup(t, branch, main)
  assert.deepEqual(mergeTreeConflictPaths(f.repo, f.base, f.sha), [LEDGER])
  assert.equal(isGeneratedJsonOnlyConflict([LEDGER]), true)
  const r = runCli(f)
  assert.equal(r.status, 0, r.stderr)
  assert.ok(r.stderr.includes(`PLANS_APPEND_RESOLVED path=${LEDGER} hunks=1\n`), r.stderr)
  assert.equal(readFileSync(join(r.wt, LEDGER), 'utf8'), `${BASE_LEDGER}${SECTION_B}\n${SECTION_A}`)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD'), r.stdout.trim())
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^1'), f.base)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^2'), f.sha)
  assert.equal(f.git(r.wt, 'status', '--porcelain', '--untracked-files=no'), '')
  assert.equal(readFileSync(f.reviewLog, 'utf8'), 'reviewed', 'kernel review still runs')
})

test('detached train path (batch merge / sibling rebase / pre-enqueue) resolves ledger + registry JSON', t => {
  const { branch, main } = appended()
  const f = setup(
    t,
    { ...branch, [TIMINGS_SEED_REL]: seed({ 'tests/a.test.ts': 500 }) },
    { ...main, [TIMINGS_SEED_REL]: seed({ 'tests/a.test.ts': 300 }) },
  )
  const conflicted = mergeTreeConflictPaths(f.repo, f.base, f.sha) ?? []
  assert.deepEqual([...conflicted].sort(), [LEDGER, TIMINGS_SEED_REL].sort())
  assert.equal(isGeneratedJsonOnlyConflict(conflicted), true)
  const r = resolveManifestConflictDetached({
    repo: f.repo,
    head: f.base,
    branch: { name: 'agents/x', sha: f.sha },
    message: 'Merge agents/x (merge batch)',
    env: f.env,
  })
  assert.ok(r.ok, r.ok ? '' : r.reason)
  assert.equal(
    f.git(f.repo, 'show', `${r.sha}:${LEDGER}`) + '\n',
    `${BASE_LEDGER}${SECTION_B}\n${SECTION_A}`,
  )
  assert.equal(
    f.git(f.repo, 'show', `${r.sha}:${TIMINGS_SEED_REL}`) + '\n',
    seed({ 'tests/a.test.ts': 500 }),
  )
})

test('a hunk where a side edits a base line stays a conflict; worktree reset to base', t => {
  const f = setup(
    t,
    { [LEDGER]: BASE_LEDGER.replace('base entry', 'edited entry') + SECTION_A },
    { [LEDGER]: BASE_LEDGER + SECTION_B },
  )
  assert.deepEqual(mergeTreeConflictPaths(f.repo, f.base, f.sha), [LEDGER])
  const r = runCli(f)
  assert.equal(r.status, 1, r.stderr)
  assert.match(
    r.stderr,
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(plans\/C1-LEDGER\.md: not an append-only ledger conflict/,
  )
  assert.doesNotMatch(r.stderr, /PLANS_APPEND_RESOLVED/)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD'), f.base)
  assert.equal(f.git(r.wt, 'status', '--porcelain', '--untracked-files=no'), '')
})

test('a ledger plus code conflict stays a conflict', t => {
  const { branch, main } = appended()
  const f = setup(
    t,
    { ...branch, 'a.ts': 'export const a = 1\n' },
    { ...main, 'a.ts': 'export const a = 2\n' },
  )
  const conflicted = mergeTreeConflictPaths(f.repo, f.base, f.sha) ?? []
  assert.deepEqual([...conflicted].sort(), [LEDGER, 'a.ts'].sort())
  assert.equal(isGeneratedJsonOnlyConflict(conflicted), false)
  assert.equal(isGeneratedJsonOnlyConflict(['plans/nested/X.md']), false)
  const r = runCli(f)
  assert.equal(r.status, 1, r.stderr)
  assert.match(
    r.stderr,
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(conflicts beyond the generated-JSON registry/,
  )
  assert.doesNotMatch(r.stderr, /PLANS_APPEND_RESOLVED/)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD'), f.base)
})

test('a git merge-file killed by a signal is an infra fault (exit 75), never a conflict refusal', t => {
  const { branch, main } = appended()
  const f = setup(t, branch, main)
  const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
  const bin = join(f.dir, 'bin')
  mkdirSync(bin)
  const shim = `#!/bin/sh\n[ "$1" = merge-file ] && kill -KILL $$\nexec ${JSON.stringify(realGit)} "$@"\n`
  writeFileSync(join(bin, 'git'), shim, { mode: 0o755 })
  const env = Object.assign({}, f.env, { PATH: `${bin}:${process.env.PATH ?? ''}` })
  const r = runCli({ ...f, env })
  assert.equal(r.status, 75, r.stderr)
  assert.match(
    r.stderr,
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(plans\/C1-LEDGER\.md: git merge-file: killed by SIGKILL/,
  )
  assert.match(r.stderr, / infra_fault=crash\n/)
  assert.doesNotMatch(r.stderr, /not an append-only ledger conflict|PLANS_APPEND_RESOLVED/)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD'), f.base)
})
