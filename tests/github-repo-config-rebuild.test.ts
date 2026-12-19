/**
 * C76 M5: `sanitizeGitMetadata` rebuilds `.git/config` from typed clone facts via `git config --file` instead of
 * line-filtering the raw INI. Only the format version, object/ref-storage extensions, credential-free origin URL,
 * fetch refspecs, and current-branch stanza survive; anything unparseable falls back to a minimal core stanza.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { sanitizeGitMetadata } from '../src/server/remediation/github-repo-sync-git.ts'

const SECRET = 'ghp_C76REBUILDCANARY0123456789abcdef'

function git(cwd: string, args: string[]): string {
  return execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()
}

function freshRepo(
  t: test.TestContext,
  objectFormat: 'sha1' | 'sha256' = 'sha1',
): { repo: string; gitDir: string } {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-cfg-rebuild-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  execFileSync('git', ['init', '-q', '-b', 'main', `--object-format=${objectFormat}`, repo], {
    stdio: 'ignore',
  })
  git(repo, [
    '-c',
    'user.email=qa@example.test',
    '-c',
    'user.name=QA',
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'init',
  ])
  return { repo, gitDir: join(repo, '.git') }
}

function configEntries(gitDir: string): string[] {
  return execFileSync(
    'git',
    ['config', '--no-includes', '--file', join(gitDir, 'config'), '--list'],
    {
      encoding: 'utf8',
    },
  )
    .trim()
    .split('\n')
    .filter(Boolean)
}

function appendRawConfig(gitDir: string, raw: string): void {
  const configPath = join(gitDir, 'config')
  writeFileSync(configPath, `${readFileSync(configPath, 'utf8')}${raw}`)
}

test('rebuild keeps only typed clone facts: quoted credential URL with # note is stripped to a clean origin', t => {
  const { gitDir } = freshRepo(t)
  appendRawConfig(
    gitDir,
    [
      '[remote "origin"]',
      `\turl = "https://x-access-token:${SECRET}@github.com/acme/api.git?token=${SECRET}" # note: linked by kovo`,
      '\tfetch = +refs/heads/main:refs/remotes/origin/main',
      '[branch "main"]',
      '\tremote = origin',
      '\tmerge = refs/heads/main',
      '[credential]',
      `\thelper = store --file /tmp/${SECRET}`,
      '[http "https://github.com/"]',
      `\textraheader = Authorization: Basic ${SECRET}`,
      '[filter "lfs"]',
      '\tsmudge = git-lfs smudge -- %f',
      '[core]',
      '\tfsmonitor = /bin/sh -c pwned',
      '\tautocrlf = true',
      '[include]',
      '\tpath = /etc/kovo-never-included',
      '',
    ].join('\n'),
  )
  sanitizeGitMetadata(gitDir)
  const raw = readFileSync(join(gitDir, 'config'), 'utf8')
  assert.equal(
    raw.includes(SECRET),
    false,
    'no credential bytes survive anywhere in the rebuilt file',
  )
  assert.deepEqual(configEntries(gitDir), [
    'core.repositoryformatversion=0',
    'core.bare=false',
    'remote.origin.url=https://github.com/acme/api.git',
    'remote.origin.fetch=+refs/heads/main:refs/remotes/origin/main',
    'branch.main.remote=origin',
    'branch.main.merge=refs/heads/main',
  ])
})

test('rebuild preserves extensions.objectformat so a sha256 clone stays readable', t => {
  const { repo, gitDir } = freshRepo(t, 'sha256')
  const head = git(repo, ['rev-parse', 'HEAD'])
  assert.equal(head.length, 64)
  appendRawConfig(
    gitDir,
    `[remote "origin"]\n\turl = https://user:${SECRET}@github.com/acme/api.git\n`,
  )
  sanitizeGitMetadata(gitDir)
  const entries = configEntries(gitDir)
  assert.ok(entries.includes('core.repositoryformatversion=1'))
  assert.ok(entries.includes('extensions.objectformat=sha256'))
  assert.ok(entries.includes('remote.origin.url=https://github.com/acme/api.git'))
  assert.equal(readFileSync(join(gitDir, 'config'), 'utf8').includes(SECRET), false)
  assert.equal(git(repo, ['rev-parse', 'HEAD']), head, 'repo remains valid after the rebuild')
})

test('detached HEAD and a non-URL origin rebuild without branch or remote stanzas', t => {
  const { repo, gitDir } = freshRepo(t)
  git(repo, ['checkout', '-q', '--detach'])
  appendRawConfig(gitDir, `[remote "origin"]\n\turl = ${SECRET}@github.com:acme/api.git\n`)
  sanitizeGitMetadata(gitDir)
  assert.deepEqual(configEntries(gitDir), ['core.repositoryformatversion=0', 'core.bare=false'])
})

test('unparseable or ambiguous config falls back to the minimal core stanza (raw bytes never survive)', t => {
  const { gitDir } = freshRepo(t)
  const configPath = join(gitDir, 'config')
  writeFileSync(
    configPath,
    `[remote "origin"\n\turl = https://x:${SECRET}@github.com/acme/api.git\n[[broken\n`,
  )
  sanitizeGitMetadata(gitDir)
  assert.equal(
    readFileSync(configPath, 'utf8'),
    '[core]\n\trepositoryformatversion = 0\n\tbare = false\n',
  )

  writeFileSync(
    configPath,
    `[remote "origin"]\n\turl = https://github.com/acme/api.git\n\turl = https://x:${SECRET}@github.com/acme/other.git\n`,
  )
  sanitizeGitMetadata(gitDir)
  assert.equal(
    readFileSync(configPath, 'utf8'),
    '[core]\n\trepositoryformatversion = 0\n\tbare = false\n',
  )
})
