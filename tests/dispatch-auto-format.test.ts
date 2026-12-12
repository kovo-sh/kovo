import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { afterEach, describe, test } from 'node:test'
import {
  AUTO_FORMAT_COMMIT_SUBJECT,
  autoFormatLeasedFiles,
  spawnRunCmd,
  type RunCmd,
} from '../scripts/lib/dispatch-auto-format.mts'

const UGLY = 'export const x = {a:1,b:[1,2]};\n'
const PRETTY = 'export const x = { a: 1, b: [1, 2] }\n'
const IDENT = ['-c', 'user.name=t', '-c', 'user.email=t@localhost', '-c', 'commit.gpgsign=false']

const repos: string[] = []
afterEach(() => {
  for (const dir of repos.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function git(cwd: string, args: string[]): string {
  const r = spawnSync('git', [...IDENT, ...args], { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

function write(repo: string, rel: string, text: string) {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), text)
}

/** Repo whose `main` holds `base` files and whose HEAD (a branch) commits `branch` files with `message`. */
function repoWith(base: Record<string, string>, branch: Record<string, string>, message: string) {
  const repo = mkdtempSync(join(tmpdir(), 'dispatch-auto-format-'))
  repos.push(repo)
  git(repo, ['init', '-q', '-b', 'main'])
  for (const [rel, text] of Object.entries({ 'README.txt': 'base\n', ...base }))
    write(repo, rel, text)
  git(repo, ['add', '-A'])
  git(repo, ['commit', '-q', '-m', 'base'])
  git(repo, ['switch', '-q', '-c', 'agents/s'])
  for (const [rel, text] of Object.entries(branch)) write(repo, rel, text)
  git(repo, ['add', '-A'])
  git(repo, ['commit', '-q', '-m', message])
  return repo
}

/** Real git + real format gate; records every command so tests can assert what never ran. */
function recordingRunCmd(calls: string[]): RunCmd {
  return (cmd, args, opts) => {
    calls.push([cmd, ...args].join(' '))
    return spawnRunCmd(cmd, cmd === 'git' ? [...IDENT, ...args] : args, opts)
  }
}

const read = (repo: string, rel: string) => readFileSync(join(repo, rel), 'utf8')

describe('dispatch auto-format of touched leased files', () => {
  test('an unformatted leased file is formatted into one new style commit keeping Fixes', () => {
    const repo = repoWith({}, { 'scripts/lib/new.mts': UGLY }, 'feat: add\n\nFixes: kovo-123')
    const before = git(repo, ['rev-parse', 'HEAD'])
    const r = autoFormatLeasedFiles({
      worktreeDir: repo,
      baseRef: 'main',
      leasedFiles: ['scripts/lib/new.mts'],
      runCmd: recordingRunCmd([]),
    })
    assert.equal(r.formatted, true)
    assert.deepEqual(r.files, ['scripts/lib/new.mts'])
    assert.equal(read(repo, 'scripts/lib/new.mts'), PRETTY)
    assert.equal(git(repo, ['rev-parse', 'HEAD~1']), before, 'original commit kept, not amended')
    assert.equal(r.formatted && r.commitSha, git(repo, ['rev-parse', 'HEAD']))
    assert.equal(
      git(repo, ['log', '-1', '--format=%B']),
      `${AUTO_FORMAT_COMMIT_SUBJECT}\n\nFixes: kovo-123`,
    )
    assert.equal(git(repo, ['show', '--name-only', '--format=', 'HEAD']), 'scripts/lib/new.mts')
    assert.equal(git(repo, ['status', '--porcelain']), '')
  })

  test('already-formatted leased files are a clean no-op', () => {
    const repo = repoWith({}, { 'scripts/lib/new.mts': PRETTY }, 'feat: add')
    const before = git(repo, ['rev-parse', 'HEAD'])
    const r = autoFormatLeasedFiles({
      worktreeDir: repo,
      baseRef: 'main',
      leasedFiles: ['scripts/lib/**'],
      runCmd: recordingRunCmd([]),
    })
    assert.deepEqual(r, { formatted: false, skippedReason: 'already_formatted', files: [] })
    assert.equal(git(repo, ['rev-parse', 'HEAD']), before)
    assert.equal(git(repo, ['status', '--porcelain']), '')
  })

  test('a branch carrying a Reviewed-by trailer is never formatted or committed', () => {
    const msg = 'fix: kernel\n\nFixes: kovo-9\nReviewed-by: claude-opus-5-5 r-abc123'
    const repo = repoWith({}, { 'scripts/lib/new.mts': UGLY }, msg)
    const before = git(repo, ['rev-parse', 'HEAD'])
    const calls: string[] = []
    const r = autoFormatLeasedFiles({
      worktreeDir: repo,
      baseRef: 'main',
      leasedFiles: ['scripts/lib/new.mts'],
      runCmd: recordingRunCmd(calls),
    })
    assert.deepEqual(r, { formatted: false, skippedReason: 'already_kernel_reviewed', files: [] })
    assert.equal(git(repo, ['rev-parse', 'HEAD']), before)
    assert.equal(read(repo, 'scripts/lib/new.mts'), UGLY)
    assert.deepEqual(
      calls.filter(c => !c.startsWith('git --literal-pathspecs log ')),
      [],
    )
  })

  test('unleased and legacy (non-canonical on base) files are never touched', () => {
    const legacyBase = 'export const y = {a:1};\n'
    const repo = repoWith(
      { 'scripts/legacy.mts': legacyBase },
      {
        'scripts/lib/new.mts': UGLY,
        'scripts/other.mts': UGLY,
        'scripts/legacy.mts': `${legacyBase}export const z = 2;\n`,
      },
      'feat: mixed',
    )
    const r = autoFormatLeasedFiles({
      worktreeDir: repo,
      baseRef: 'main',
      leasedFiles: ['scripts/lib/new.mts', 'scripts/legacy.mts'],
      runCmd: recordingRunCmd([]),
    })
    assert.equal(r.formatted, true)
    assert.deepEqual(r.files, ['scripts/lib/new.mts'])
    assert.equal(read(repo, 'scripts/other.mts'), UGLY, 'unleased file untouched')
    assert.equal(read(repo, 'scripts/legacy.mts'), `${legacyBase}export const z = 2;\n`)
    assert.equal(git(repo, ['status', '--porcelain']), '')
  })

  test('uncommitted edits in a leased file skip the pass instead of being swept into the commit', () => {
    const repo = repoWith({}, { 'scripts/lib/new.mts': UGLY }, 'feat: add')
    write(repo, 'scripts/lib/new.mts', `${UGLY}export const wip = {c:3};\n`)
    const calls: string[] = []
    const r = autoFormatLeasedFiles({
      worktreeDir: repo,
      baseRef: 'main',
      leasedFiles: ['scripts/**'],
      runCmd: recordingRunCmd(calls),
    })
    assert.deepEqual(r, {
      formatted: false,
      skippedReason: 'uncommitted_leased_changes',
      files: [],
    })
    assert.equal(read(repo, 'scripts/lib/new.mts'), `${UGLY}export const wip = {c:3};\n`)
    assert.ok(!calls.some(c => c.startsWith(process.execPath)), 'format gate never spawned')
  })
})
