/**
 * scripts/lib/warm-gate-worktree-pool.mts slot locks: a gate that judged a slot lock dead must never move a live
 * gate's fresh lock aside. The old rename-to-tombstone + link-back reclaim did, so a third gate created the slot lock
 * in that gap and two gates held one warm slot. Real gate processes race the real pool (real git, on-disk pool dir);
 * the in-process gate is paused at its dead-owner read (< 5s).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { acquireWarmGateWorktree, runGit } from '../scripts/lib/warm-gate-worktree-pool.mts'
import { deadPid, runReclaimRace } from './helpers/lock-reclaim-race.ts'

const MOD = pathToFileURL(
  join(import.meta.dirname, '..', 'scripts', 'lib', 'warm-gate-worktree-pool.mts'),
).href

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.hooksPath=/dev/null', ...args],
    {
      cwd,
      encoding: 'utf8',
    },
  )
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

test('a dead slot lock is reclaimed by one gate at a time; no third gate shares the warm slot', async t => {
  // On-disk scratch: the pool refuses the RAM-backed /tmp.
  const root = mkdtempSync(join(resolveKovoTmpDir(process.env), 'warm-gate-race-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const deps = join(root, 'deps')
  const marks = join(root, 'marks')
  mkdirSync(repo)
  mkdirSync(marks)
  mkdirSync(join(deps, 'node_modules'), { recursive: true })
  git(repo, 'init', '--quiet', '-b', 'main')
  writeFileSync(join(repo, '.gitignore'), 'node_modules\n/.kovo/\n')
  git(repo, 'add', '.gitignore')
  git(repo, 'commit', '--quiet', '-m', 'one')
  const sha = git(repo, 'rev-parse', 'HEAD')
  const poolDir = join(root, 'pool')
  mkdirSync(poolDir)
  const lock = join(poolDir, 'slot-0.lock')
  const staleText = `${hostname()}\t${deadPid()}\tdeadbeef0000\n`
  writeFileSync(lock, staleText)
  const cfgSrc = `{ repoRoot: ${JSON.stringify(repo)}, poolDir: ${JSON.stringify(poolDir)}, slots: 1,
    depSource: ${JSON.stringify(deps)}, git: (cwd, a) => runGit(cwd, ['-c', 'core.hooksPath=/dev/null', ...a]),
    emit: () => {} }`
  const res = await runReclaimRace(t, {
    dir: marks,
    lock,
    staleText,
    childBody: `
      const { acquireWarmGateWorktree, runGit } = await import(${JSON.stringify(MOD)})
      const lease = acquireWarmGateWorktree(${cfgSrc}, ${JSON.stringify(sha)})
      try { if (lease.kind === 'warm') critical(dir, name) } finally { lease.release() }
      return lease.kind`,
    parentAcquire: critical => {
      const lease = acquireWarmGateWorktree(
        {
          repoRoot: repo,
          poolDir,
          slots: 1,
          depSource: deps,
          git: (cwd, a) => runGit(cwd, ['-c', 'core.hooksPath=/dev/null', ...a]),
          emit: () => {},
        },
        sha,
      )
      try {
        if (lease.kind === 'warm') critical()
      } finally {
        lease.release()
      }
      return lease.kind
    },
  })
  assert.deepEqual(
    res.violations,
    [],
    `two gates on one warm slot: ${JSON.stringify(res.outcomes)}`,
  )
  const warm = Object.values(res.outcomes).filter(o => o === 'warm').length
  assert.ok(warm >= 1, `the reclaimed slot is used: ${JSON.stringify(res.outcomes)}`)
  for (const o of Object.values(res.outcomes)) assert.match(o, /^(warm|ephemeral)$/)
})
