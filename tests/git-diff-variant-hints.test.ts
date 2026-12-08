/**
 * Hermetic git-history regression-prioritization hints: a temp `git init` repo with a release tag, a structured
 * fix commit on one filter, an unedited sibling filter sharing its helper import, and a post-tag route file.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { after, before, describe } from 'node:test'
import {
  buildGitPrioritySurface,
  collectFixVariantSiblingHints,
  collectReleaseDiffHints,
} from '../src/server/discovery/git-diff-variant-hints.ts'

const GIT_ENV = {
  ...process.env,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_AUTHOR_NAME: 'fixture',
  GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
  GIT_COMMITTER_NAME: 'fixture',
  GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
}

function git(dir: string, ...args: string[]): string {
  return execFileSync('git', ['-C', dir, ...args], { env: GIT_ENV, encoding: 'utf8' })
}

function write(dir: string, rel: string, text: string): void {
  const full = join(dir, rel)
  mkdirSync(join(full, '..'), { recursive: true })
  writeFileSync(full, text)
}

const HELPER_IMPORT = "import { scopeToOwner } from '../shared/scope-helper'\n"

describe('git-diff-variant-hints', () => {
  let root = ''
  let repo = ''
  let plain = ''

  before(() => {
    root = mkdtempSync(join(tmpdir(), 'kovo-git-hints-'))
    repo = join(root, 'repo')
    plain = join(root, 'plain')
    mkdirSync(repo)
    mkdirSync(plain)
    git(repo, 'init', '-q', '-b', 'main')
    write(repo, 'src/shared/scope-helper.ts', 'export const scopeToOwner = (q: unknown) => q\n')
    write(repo, 'src/filters/contacts-filter.ts', `${HELPER_IMPORT}export const contacts = 1\n`)
    write(
      repo,
      'src/filters/conversations-filter.ts',
      `${HELPER_IMPORT}export const conversations = 1\n`,
    )
    write(repo, 'src/filters/unrelated.ts', 'export const unrelated = 1\n')
    write(repo, 'src/filters/notes.py', 'x = 1\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'chore: initial import')
    git(repo, 'tag', 'v1.0.0')

    write(
      repo,
      'src/filters/contacts-filter.ts',
      `${HELPER_IMPORT}export function contacts(q: unknown) {\n  return scopeToOwner(q)\n}\n`,
    )
    git(repo, 'add', '-A')
    git(
      repo,
      'commit',
      '-q',
      '-m',
      'fix(filters): apply owner scope to contact listing\n\nRefs: ghsa-2C3f-4g5h-6j7m',
    )
    write(
      repo,
      'src/routes/reports.controller.ts',
      'export function listReports() {\n  return []\n}\n',
    )
    write(repo, 'tests/reports.test.ts', 'export {}\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'feat: reports listing')
  })

  after(() => rmSync(root, { recursive: true, force: true }))

  test('release diff resolves the previous tag and ranks the new route file first', async () => {
    const hints = await collectReleaseDiffHints(repo, '', {
      routeFiles: new Set(['src/routes/reports.controller.ts']),
    })
    assert.equal(hints.ok, true)
    assert.equal(hints.sinceRef, 'refs/tags/v1.0.0')
    assert.equal(hints.sinceRefSource, 'previous_tag')
    assert.deepEqual(
      hints.files.map(f => [f.path, f.status]),
      [
        ['src/routes/reports.controller.ts', 'added'],
        ['src/filters/contacts-filter.ts', 'modified'],
      ],
    )
    const route = hints.files[0]!
    assert.equal(route.tier, 0)
    assert.equal(route.hostsRoutes, true)
    assert.equal(route.addedLines, 3)
    assert.equal(hints.noiseFilesSkipped, 1)
    assert.deepEqual(hints.truncated, [])
  })

  test('explicit and invalid refs', async () => {
    const explicit = await collectReleaseDiffHints(repo, 'HEAD~1')
    assert.deepEqual(
      explicit.files.map(f => f.path),
      ['src/routes/reports.controller.ts'],
    )
    assert.equal(explicit.sinceRefSource, 'explicit')
    for (const bad of ['no-such-ref', '--output=/tmp/x', '']) {
      const hints = await collectReleaseDiffHints(plain, bad)
      assert.equal(hints.ok, false)
    }
    const missing = await collectReleaseDiffHints(repo, 'no-such-ref')
    assert.equal(missing.ok, false)
    assert.equal(missing.reason, 'invalid_ref')
    const injected = await collectReleaseDiffHints(repo, '--output=/tmp/x')
    assert.equal(injected.reason, 'invalid_ref')
  })

  test('fix commit surfaces the unedited sibling sharing the helper import', async () => {
    const hints = await collectFixVariantSiblingHints(repo)
    assert.equal(hints.ok, true)
    assert.equal(hints.commitsScanned, 3)
    assert.equal(hints.fixCommits.length, 1)
    const fix = hints.fixCommits[0]!
    assert.deepEqual(fix.signals, ['advisory_id', 'conventional_fix'])
    assert.deepEqual(fix.advisoryIds, ['GHSA-2c3f-4g5h-6j7m'])
    assert.deepEqual(fix.files, ['src/filters/contacts-filter.ts'])
    assert.deepEqual(
      hints.siblings.map(s => s.path),
      ['src/filters/conversations-filter.ts'],
    )
    const sibling = hints.siblings[0]!
    assert.deepEqual(sibling.fixedPaths, ['src/filters/contacts-filter.ts'])
    assert.deepEqual(sibling.sharedImports, ['src/shared/scope-helper'])
    assert.equal(sibling.sameRole, true)
    assert.deepEqual(sibling.commits, [fix.commit])

    const windowed = await collectFixVariantSiblingHints(repo, { commitWindow: 1 })
    assert.equal(windowed.commitsScanned, 1)
    assert.equal(windowed.fixCommits.length, 0)
    assert.deepEqual(windowed.siblings, [])
  })

  test('combined surface is JSON-serializable with an ordered focus list', async () => {
    const surface = await buildGitPrioritySurface(repo)
    assert.equal(surface.schema, 'kovo.git-priority-hints/v1')
    assert.deepEqual(surface.focus, [
      'src/routes/reports.controller.ts',
      'src/filters/contacts-filter.ts',
      'src/filters/conversations-filter.ts',
    ])
    assert.deepEqual(JSON.parse(JSON.stringify(surface)), surface)
  })

  test('non-git directories and repos without tags degrade to structured reasons', async () => {
    const surface = await buildGitPrioritySurface(plain)
    assert.equal(surface.releaseDiff.reason, 'not_a_git_repo')
    assert.equal(surface.fixVariants.reason, 'not_a_git_repo')
    assert.deepEqual(surface.focus, [])
    const missingDir = await buildGitPrioritySurface(join(root, 'does-not-exist'))
    assert.equal(missingDir.releaseDiff.reason, 'not_a_git_repo')

    const untagged = join(root, 'untagged')
    mkdirSync(untagged)
    git(untagged, 'init', '-q')
    write(untagged, 'a.ts', 'export {}\n')
    git(untagged, 'add', '-A')
    git(untagged, 'commit', '-q', '-m', 'chore: init')
    const hints = await collectReleaseDiffHints(untagged, '')
    assert.equal(hints.ok, false)
    assert.equal(hints.reason, 'no_release_ref')
    assert.match(hints.headCommit ?? '', /^[0-9a-f]{40}$/)
  })

  test('a shallow clone boundary commit is never treated as a whole-tree fix', async () => {
    const source = join(root, 'shallow-src')
    mkdirSync(source)
    git(source, 'init', '-q')
    write(source, 'src/a-filter.ts', `${HELPER_IMPORT}export {}\n`)
    write(source, 'src/b-filter.ts', `${HELPER_IMPORT}export {}\n`)
    git(source, 'add', '-A')
    git(source, 'commit', '-q', '-m', 'chore: init')
    write(source, 'src/a-filter.ts', `${HELPER_IMPORT}export const a = 1\n`)
    git(source, 'add', '-A')
    git(source, 'commit', '-q', '-m', 'fix: tighten a')
    const shallow = join(root, 'shallow')
    execFileSync('git', ['clone', '-q', '--depth', '1', `file://${source}`, shallow], {
      env: GIT_ENV,
    })
    const hints = await collectFixVariantSiblingHints(shallow)
    assert.equal(hints.ok, true)
    assert.equal(hints.commitsScanned, 1)
    assert.equal(hints.parentlessCommitsSkipped, 1)
    assert.deepEqual(hints.fixCommits, [])
    assert.deepEqual(hints.siblings, [])
    const full = await collectFixVariantSiblingHints(source)
    assert.equal(full.parentlessCommitsSkipped, 1)
    assert.deepEqual(
      full.siblings.map(s => s.path),
      ['src/b-filter.ts'],
    )
  })

  test('an aborted signal fails closed without spawning', async () => {
    const controller = new AbortController()
    controller.abort()
    const hints = await collectReleaseDiffHints(repo, 'v1.0.0', { signal: controller.signal })
    assert.equal(hints.reason, 'aborted')
  })
})
