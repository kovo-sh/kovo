/**
 * `scripts/lib/registry-base.mts` reads its `Verdict-flip:` / `Registry-add:` allow trailers with the one trailer
 * grammar (`git-commit-trailers.mts`): a trailer-shaped subject or an indented body line never allows a demotion, while
 * a trailer paragraph followed by a separate co-author paragraph still does. Real process over a loopback git repo.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const CLI = resolve(fileURLToPath(new URL('..', import.meta.url)), 'scripts/lib/registry-base.mts')
const DIR = 'tests/registry'

test('only a body trailer paragraph allows dropping an active record', t => {
  const repo = mkdtempSync(join(tmpdir(), 'registry-base-trailers-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_GATE_BASE_REF: '' }
  for (const k of Object.keys(env)) if (k.startsWith('GIT_')) delete env[k]
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args],
      {
        cwd: repo,
        encoding: 'utf8',
        env,
      },
    )
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, DIR), { recursive: true })
  writeFileSync(join(repo, DIR, 'a.json'), '{"id":"a","status":"active"}\n')
  writeFileSync(join(repo, DIR, 'b.json'), '{"id":"b"}\n')
  git('add', '.')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'work')
  unlinkSync(join(repo, DIR, 'a.json'))
  git('add', '-A')
  git('commit', '-q', '-m', 'Verdict-flip: retire a (subject line)')
  const gate = () =>
    spawnSync(process.execPath, [CLI, '--dir', DIR, '--base', 'main'], {
      cwd: repo,
      encoding: 'utf8',
      env,
    })
  for (const msg of [null, 'drop a\n\n  Verdict-flip: retire a (indented)']) {
    if (msg !== null) git('commit', '-q', '--amend', '-m', msg)
    const res = gate()
    assert.equal(res.status, 1, `${msg}\n${res.stdout}${res.stderr}`)
  }
  git(
    'commit',
    '-q',
    '--amend',
    '-m',
    'drop a\n\nverdict-flip: retire a\n\nCo-Authored-By: x <x@x>',
  )
  const ok = gate()
  assert.equal(ok.status, 0, ok.stdout + ok.stderr)
})
