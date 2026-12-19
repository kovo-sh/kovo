/**
 * A failed `git worktree list` is a setup fault, never a throw: `openTempWorktree` skips the pre-open sweep and returns
 * `ok: false` (so `withTempWorktree` reaches `addFailed`), and `closeTempWorktree` reports the unproven removal on stderr
 * instead of throwing out of a caller's `finally`. Git is real; only `worktree list` fails, via a PATH shim.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  closeTempWorktree,
  openTempWorktree,
  withTempWorktree,
} from '../scripts/lib/merge-infra-temp-worktree.mts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'

const PREFIX = 'kovo-merge-manifest-'

/** A PATH dir whose `git` fails `worktree list` (exit 128) and runs the real git for everything else. */
function listFailingGit(dir: string): string {
  const realGit = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  const bin = join(dir, 'bin')
  mkdirSync(bin, { recursive: true })
  const shim = join(bin, 'git')
  writeFileSync(
    shim,
    [
      '#!/bin/sh',
      'if [ "$1" = worktree ] && [ "$2" = list ]; then echo "fatal: injected list fault" >&2; exit 128; fi',
      `exec ${JSON.stringify(realGit)} "$@"`,
      '',
    ].join('\n'),
  )
  chmodSync(shim, 0o755)
  return bin
}

test('a failing `git worktree list` gives a setup fault (sweep skipped), never a throw', () => {
  const root = mkdtempSync(join(resolveKovoTmpDir(), 'temp-wt-list-fault-'))
  try {
    const { repo } = makeFixtureRepo('initial-commit', { repo: join(root, 'repo') })
    const tmp = join(root, 'tmp')
    const env = {
      ...process.env,
      KOVO_TMPDIR: tmp,
      PATH: `${listFailingGit(root)}:${process.env.PATH ?? ''}`,
    }

    const o = openTempWorktree(repo, 'HEAD', PREFIX, env)
    assert.equal(o.ok, false)
    assert.match(o.ok ? '' : o.err, /git worktree list failed: fatal: injected list fault/)
    assert.ok(
      !existsSync(join(repo, '.git', 'worktrees')),
      'no worktree added after a failed listing',
    )
    assert.deepEqual(existsSync(tmp) ? readdirSync(tmp).filter(n => n.startsWith(PREFIX)) : [], [])

    const verdict = withTempWorktree(
      repo,
      'HEAD',
      { prefix: PREFIX, env },
      () => 'ran',
      err => `setup: ${err}`,
    )
    assert.match(verdict, /^setup: git worktree list failed/)

    // close with an unreadable listing: removes what it can, reports, never throws
    const good = openTempWorktree(repo, 'HEAD', PREFIX, { ...process.env, KOVO_TMPDIR: tmp })
    assert.ok(good.ok, good.ok ? '' : good.err)
    const writes: string[] = []
    const orig = process.stderr.write.bind(process.stderr)
    process.stderr.write = ((chunk: string | Uint8Array) => {
      writes.push(String(chunk))
      return true
    }) as typeof process.stderr.write
    try {
      closeTempWorktree(repo, good.wt, env)
    } finally {
      process.stderr.write = orig
    }
    assert.ok(!existsSync(good.wt), 'worktree removed')
    assert.match(writes.join(''), /git worktree list failed/)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
