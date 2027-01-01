/**
 * Merge-infra temp worktrees never outlive their owner: the next open sweeps a worktree whose owner pid is dead (a
 * SIGKILLed owner whose finally never ran), removes an unowned one git left locked "initializing" (a killed add; a
 * single `--force` refuses it), and keeps a live owner's worktree. A failed `git worktree list` is a setup fault, never a
 * throw: open skips the sweep and returns `ok: false` (so `withTempWorktree` reaches `addFailed`), and close reports the
 * unproven removal on stderr instead of throwing out of a caller's `finally` (real git; a PATH shim fails only the list).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { hostname } from 'node:os'
import { delimiter, isAbsolute, join, resolve } from 'node:path'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  closeTempWorktree,
  openTempWorktree,
  withTempWorktree,
} from '../scripts/lib/merge-infra-temp-worktree.mts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'

const PREFIX = 'kovo-merge-manifest-'
const OWNER_TAG = 'kovo-temp-worktree owner pid='

/** No process ever has this pid: it is above the highest one of Linux (2^22) and of macOS (99999). */
const DEAD_PID = 0x3fffffff

/** Rewrite the worktree's git lock reason (`$GIT_DIR/worktrees/<id>/locked`) as a killed process would leave it. */
function setLock(wt: string, reason: string): void {
  const gitdir = readFileSync(join(wt, '.git'), 'utf8')
    .replace(/^gitdir: /, '')
    .trim()
  const admin = isAbsolute(gitdir) ? gitdir : resolve(wt, gitdir)
  assert.ok(
    readFileSync(join(admin, 'locked'), 'utf8').startsWith(OWNER_TAG),
    'helper locks with its owner pid',
  )
  writeFileSync(join(admin, 'locked'), reason)
}

/** A PATH dir whose `git` fails `worktree <verb>` (exit 128) and runs the real git (first on PATH) otherwise. */
function failingGit(dir: string, verb: 'list' | 'remove'): string {
  const realGit = (process.env.PATH ?? '')
    .split(delimiter)
    .map(d => join(d, 'git'))
    .find(existsSync)
  assert.ok(realGit, 'git on PATH')
  const bin = join(dir, 'bin')
  mkdirSync(bin, { recursive: true })
  const shim = join(bin, 'git')
  writeFileSync(
    shim,
    [
      '#!/bin/sh',
      'if [ "$1" = worktree ] && [ "$2" = ' +
        `${verb} ]; then echo "fatal: injected ${verb} fault" >&2; exit 128; fi`,
      `exec ${JSON.stringify(realGit)} "$@"`,
      '',
    ].join('\n'),
  )
  chmodSync(shim, 0o755)
  return bin
}

function captureStderr(): { readonly writes: string[]; readonly restore: () => void } {
  const writes: string[] = []
  const orig = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    writes.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  return { writes, restore: () => void (process.stderr.write = orig) }
}

function open(repo: string, env: NodeJS.ProcessEnv): string {
  const o = openTempWorktree(repo, 'HEAD', PREFIX, env)
  assert.ok(o.ok, o.ok ? '' : o.err)
  return o.wt
}

test('a dead owner is swept, an "initializing" orphan is removed, a live owner is kept', () => {
  const root = mkdtempSync(join(resolveKovoTmpDir(), 'temp-wt-test-'))
  try {
    const { repo } = makeFixtureRepo('initial-commit', { repo: join(root, 'repo') })
    const env = { ...process.env, KOVO_TMPDIR: join(root, 'tmp') }

    const [killed, orphan, live] = [open(repo, env), open(repo, env), open(repo, env)]
    setLock(killed, `${OWNER_TAG}${DEAD_PID}`)
    setLock(orphan, 'initializing') // `live` keeps this (live) test process as owner
    assert.ok([killed, orphan, live].every(existsSync))

    const next = open(repo, env)
    assert.ok(!existsSync(killed), 'dead owner swept')
    assert.ok(!existsSync(orphan), 'initializing orphan removed')
    assert.ok(existsSync(live), 'live owner kept')

    for (const wt of [live, next]) closeTempWorktree(repo, wt, env)
    assert.ok(!existsSync(live) && !existsSync(next), 'own worktrees removed')
    assert.ok(!existsSync(join(repo, '.git', 'worktrees')), 'every registration pruned')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('an owner PID recorded on another boot is swept even while that PID is live (power-cut PID reuse)', () => {
  const root = mkdtempSync(join(resolveKovoTmpDir(), 'temp-wt-reused-pid-'))
  try {
    const { repo } = makeFixtureRepo('initial-commit', { repo: join(root, 'repo') })
    const env = { ...process.env, KOVO_TMPDIR: join(root, 'tmp') }

    const [reused, legacy] = [open(repo, env), open(repo, env)]
    setLock(reused, `${OWNER_TAG}${process.pid} host=${hostname()} boot=old-boot start=`)
    setLock(legacy, `${OWNER_TAG}${process.pid}`) // pre-identity record: PID probe alone, live

    const next = open(repo, env)
    assert.ok(!existsSync(reused), 'a recycled owner PID is no owner')
    assert.ok(existsSync(legacy), 'a legacy live-PID record is kept')
    for (const wt of [legacy, next]) closeTempWorktree(repo, wt, env)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('a temp folder behind a link: orphans are swept, and a registration left behind is reported', () => {
  const root = mkdtempSync(join(resolveKovoTmpDir(), 'temp-wt-link-'))
  try {
    const { repo } = makeFixtureRepo('initial-commit', { repo: join(root, 'repo') })
    mkdirSync(join(root, 'real'))
    symlinkSync(join(root, 'real'), join(root, 'tmp')) // as /tmp is on macOS: git lists the real path
    const env = { ...process.env, KOVO_TMPDIR: join(root, 'tmp') }
    const [killed, orphan] = [open(repo, env), open(repo, env)]
    setLock(killed, `${OWNER_TAG}${DEAD_PID}`)
    setLock(orphan, 'initializing')
    const next = open(repo, env)
    assert.deepEqual([killed, orphan, next].map(existsSync), [false, false, true])

    // The folder goes, but git keeps the locked registration: prune skips it.
    const PATH = `${failingGit(root, 'remove')}:${process.env.PATH ?? ''}`
    const { writes, restore } = captureStderr()
    try {
      closeTempWorktree(repo, next, { ...env, PATH })
    } finally {
      restore()
    }
    assert.ok(!existsSync(next))
    assert.match(writes.join(''), /failed to remove .*injected remove fault/)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('a failing `git worktree list` gives a setup fault (sweep skipped), never a throw', () => {
  const root = mkdtempSync(join(resolveKovoTmpDir(), 'temp-wt-list-fault-'))
  try {
    const { repo } = makeFixtureRepo('initial-commit', { repo: join(root, 'repo') })
    const tmp = join(root, 'tmp')
    const env = {
      ...process.env,
      KOVO_TMPDIR: tmp,
      PATH: `${failingGit(root, 'list')}:${process.env.PATH ?? ''}`,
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
    const { writes, restore } = captureStderr()
    try {
      closeTempWorktree(repo, good.wt, env)
    } finally {
      restore()
    }
    assert.ok(!existsSync(good.wt), 'worktree removed')
    assert.match(writes.join(''), /git worktree list failed/)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
