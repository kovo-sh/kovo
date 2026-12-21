/**
 * warm-gate-worktree-pool (C12): the sharded gate's local tip-plan checkout leases a reusable slot. Hermetic, < 1s,
 * one shared two-commit repo under the kovo scratch dir (never `/tmp`, which the pool refuses):
 *   - a cold slot fills (`warm_fill`); the next lease of another SHA reuses it (`warm_reuse`): HEAD moves, every tracked
 *     edit / untracked / ignored file is wiped, only the root `.kovo/` survives;
 *   - a corrupt slot (lost `.git` link) is evicted fail-closed and the gate gets a fresh ephemeral worktree;
 *   - every slot busy falls back to an ephemeral worktree that `release()` removes;
 *   - `warmGatePoolFor` keeps one pool dir per repository under `~/.cache/kovo/gate-worktrees`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  acquireWarmGateWorktree,
  defaultWarmGatePoolDir,
  runGit,
  warmGatePoolFor,
  type WarmGatePoolConfig,
  type WarmPoolEvent,
} from '../scripts/lib/warm-gate-worktree-pool.mts'

for (const k of Object.keys(process.env)) if (k.startsWith('GIT_')) delete process.env[k]

const root = mkdtempSync(join(resolveKovoTmpDir(), 'warm-gate-pool-test-'))
after(() => rmSync(root, { recursive: true, force: true }))

const sh = (cwd: string, ...args: string[]) =>
  execFileSync(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@e', '-c', 'commit.gpgsign=false', ...args],
    {
      cwd,
      encoding: 'utf8',
    },
  ).trim()

const repo = join(root, 'repo')
mkdirSync(join(repo, 'node_modules'), { recursive: true })
sh(repo, 'init', '--quiet')
writeFileSync(join(repo, '.gitignore'), 'build/\n')
writeFileSync(join(repo, 'a.txt'), 'one\n')
sh(repo, 'add', '.')
sh(repo, 'commit', '--quiet', '-m', 'one')
const sha1 = sh(repo, 'rev-parse', 'HEAD')
writeFileSync(join(repo, 'a.txt'), 'two\n')
sh(repo, 'commit', '--quiet', '-am', 'two')
const sha2 = sh(repo, 'rev-parse', 'HEAD')

/** One pool (its own dir + event log) over the shared two-commit repo. */
function fixture(name: string) {
  const events: WarmPoolEvent[] = []
  const cfg = (slots = 1): WarmGatePoolConfig => ({
    repoRoot: repo,
    poolDir: join(root, name, 'pool'),
    slots,
    depSource: repo,
    git: runGit,
    emit: e => events.push(e),
  })
  return { repo, sha1, sha2, events, cfg }
}

test('a filled slot is reused at another SHA: dirt wiped, root .kovo + build/ kept, deps re-linked', () => {
  const f = fixture('reuse')
  const a = acquireWarmGateWorktree(f.cfg(), f.sha1)
  assert.equal(a.kind, 'warm')
  assert.equal(f.events.at(-1)?.kind, 'warm_fill')
  writeFileSync(join(a.worktree, 'a.txt'), 'tracked edit\n')
  writeFileSync(join(a.worktree, 'stray.txt'), 'untracked\n')
  mkdirSync(join(a.worktree, 'build'))
  writeFileSync(join(a.worktree, 'build', 'out.js'), 'ignored\n')
  mkdirSync(join(a.worktree, '.kovo'))
  writeFileSync(join(a.worktree, '.kovo', 'tsc.tsbuildinfo'), 'warm\n')
  a.release()
  a.release() // idempotent

  const b = acquireWarmGateWorktree(f.cfg(), f.sha2)
  assert.equal(b.kind, 'warm')
  assert.equal(b.worktree, a.worktree)
  assert.equal(f.events.at(-1)?.kind, 'warm_reuse')
  assert.equal(sh(b.worktree, 'rev-parse', 'HEAD'), f.sha2)
  assert.equal(readFileSync(join(b.worktree, 'a.txt'), 'utf8'), 'two\n')
  assert.equal(existsSync(join(b.worktree, 'stray.txt')), false)
  // build/ survives for worker-gate's stamp-checked reuse (gate-build-reuse.sh decides whether it is trusted).
  assert.equal(readFileSync(join(b.worktree, 'build', 'out.js'), 'utf8'), 'ignored\n')
  assert.equal(readFileSync(join(b.worktree, '.kovo', 'tsc.tsbuildinfo'), 'utf8'), 'warm\n')
  assert.equal(existsSync(join(b.worktree, 'node_modules')), true)
  b.release()
})

test('a build/ symlink is dropped on reuse (its shared target untouched): never trusted across slots', () => {
  const f = fixture('build-link')
  const a = acquireWarmGateWorktree(f.cfg(), f.sha1)
  const shared = join(root, 'shared-build-link-target')
  mkdirSync(shared, { recursive: true })
  writeFileSync(join(shared, 'server.js'), 'shared\n')
  symlinkSync(shared, join(a.worktree, 'build'))
  a.release()
  const b = acquireWarmGateWorktree(f.cfg(), f.sha2)
  assert.equal(b.kind, 'warm')
  assert.equal(existsSync(join(b.worktree, 'build')), false)
  assert.equal(readFileSync(join(shared, 'server.js'), 'utf8'), 'shared\n')
  b.release()
})

test('a corrupt slot is evicted fail-closed; the gate gets a fresh ephemeral worktree, then the slot refills', () => {
  const f = fixture('corrupt')
  const a = acquireWarmGateWorktree(f.cfg(), f.sha1)
  a.release()
  rmSync(join(a.worktree, '.git')) // the slot lost its worktree link: git would discover an enclosing repo
  const b = acquireWarmGateWorktree(f.cfg(), f.sha2)
  assert.equal(b.kind, 'ephemeral')
  assert.equal(b.kind === 'ephemeral' && b.reason, 'slot_corrupt')
  assert.deepEqual(
    f.events.slice(-2).map(e => e.kind),
    ['slot_evicted', 'ephemeral_fallback'],
  )
  assert.equal(sh(b.worktree, 'rev-parse', 'HEAD'), f.sha2)
  assert.equal(sh(b.worktree, 'status', '--porcelain', '--untracked-files=no'), '')
  b.release()
  assert.equal(existsSync(b.worktree), false)
  const c = acquireWarmGateWorktree(f.cfg(), f.sha2)
  assert.equal(c.kind, 'warm')
  assert.equal(f.events.at(-1)?.kind, 'warm_fill')
  c.release()
})

test('every slot busy falls back to an ephemeral worktree that release() removes', () => {
  const f = fixture('busy')
  const held = acquireWarmGateWorktree(f.cfg(1), f.sha1)
  const extra = acquireWarmGateWorktree(f.cfg(1), f.sha2)
  assert.equal(extra.kind === 'ephemeral' && extra.reason, 'all_slots_busy')
  assert.notEqual(extra.worktree, held.worktree)
  extra.release()
  assert.equal(existsSync(extra.worktree), false)
  assert.equal(sh(f.repo, 'worktree', 'list', '--porcelain').includes(extra.worktree), false)
  held.release()
})

test('the pool refuses RAM-backed tmpfs and non-SHA targets', () => {
  const f = fixture('refuse')
  assert.throws(
    () => acquireWarmGateWorktree({ ...f.cfg(), poolDir: '/tmp/kovo-pool' }, f.sha1),
    /tmpfs/,
  )
  assert.throws(() => acquireWarmGateWorktree(f.cfg(), 'HEAD'), /full commit SHA/)
})

test('warmGatePoolFor: one pool dir per repository under ~/.cache/kovo/gate-worktrees', () => {
  const [a, b] = ['repo-a', 'repo-b'].map(n => join(root, n))
  for (const d of [a, b]) mkdirSync(d)
  const home = join(root, 'home')
  const pa = warmGatePoolFor(a, () => {}, home)
  assert.equal(pa.repoRoot, a)
  assert.equal(pa.depSource, a)
  assert.ok(pa.poolDir.startsWith(`${defaultWarmGatePoolDir(home)}/`))
  assert.notEqual(pa.poolDir, warmGatePoolFor(b, () => {}, home).poolDir)
  assert.equal(warmGatePoolFor(a, () => {}, home).poolDir, pa.poolDir)
})

test('a slot lock naming a live PID from another boot is reclaimed (boot-safe owner); a live holder is busy', () => {
  const f = fixture('reused-pid')
  const lock = join(root, 'reused-pid', 'pool', 'slot-0.lock')
  mkdirSync(join(root, 'reused-pid', 'pool'), { recursive: true })
  const live = acquireWarmGateWorktree(f.cfg(), f.sha1)
  assert.equal(live.kind, 'warm')
  const held = readFileSync(lock, 'utf8')
  assert.equal(held.trim().split('\t').length, 4, 'a new lock stamps the boot identity')
  const busy = acquireWarmGateWorktree(f.cfg(), f.sha1)
  assert.equal(busy.kind === 'ephemeral' && busy.reason, 'all_slots_busy', 'a live holder is busy')
  busy.release()
  live.release()

  // A pre-power-cut lock: this (live) PID, recorded on another boot, is a recycled PID, never the holder.
  const stale = { host: hostname(), bootId: 'old-boot', pidStart: null }
  writeFileSync(lock, `${hostname()}\t${process.pid}\tn0nce\t${JSON.stringify(stale)}\n`)
  const next = acquireWarmGateWorktree(f.cfg(), f.sha2)
  assert.equal(next.kind, 'warm')
  assert.ok(f.events.some(e => e.kind === 'stale_lock_reclaimed'))
  next.release()
})
