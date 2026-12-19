/**
 * The scoped review child starter (post-merge-review-spawn.mts, QA 6f19eae57):
 *   - every attempt gets its own `kovo-pmr-<reviewId>-<attempt>` unit, so a rerun / replay of the same range never
 *     collides with a unit systemd still holds (systemd-run would refuse it and exit 1);
 *   - an awaited scoped child carries a start witness: node really running (the preload marker) is `started`, a
 *     systemd-run exit before node ran is `not_started` (reviewer transport, never the child's verdict).
 * Real child processes stand in for systemd-run: the spawn shim strips the scope prefix and runs the rest in place
 * (or exits 1 without running node, as a refused unit does).
 */
import assert from 'node:assert/strict'
import type { ChildProcess, SpawnOptions, spawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  type ScopeProbe,
  type ScopedSpawnDeps,
  spawnScopedReviewChild,
} from '../scripts/lib/post-merge-review-spawn.mts'
import { spawnDisposable } from './helpers/disposable.ts'

/** User systemd answers the memcap probe (`systemd-run --version`, `systemctl --user show <slice>`). */
const systemdUp: ScopeProbe = {
  env: { KOVO_POOL_OFF: '1' },
  run: cmd => ({
    status: 0,
    stdout: cmd === 'systemctl' ? 'MemoryMax=infinity\n' : 'systemd 257\n',
  }),
  platform: 'linux',
}

function logDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pmr-spawn-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function deps(t: TestContext, spawnChild: typeof spawn, detached: boolean): ScopedSpawnDeps {
  return {
    cwd: tmpdir(),
    env: { ...process.env },
    logPath: join(logDir(t), 'review.log'),
    detached,
    spawnChild,
    scopeProbe: systemdUp,
    say: () => {},
    onSpawnError: f => assert.fail(`unexpected spawn error: ${f.reason}`),
  }
}

const closed = (child: ChildProcess) =>
  new Promise<number | null>(r => child.once('close', code => r(code)))

test('two attempts for the same reviewId get distinct kovo-pmr units', t => {
  const spawned: string[][] = []
  const fake = ((_cmd: string, argv: string[]) => {
    spawned.push(argv)
    return Object.assign(new EventEmitter(), { unref: () => {} })
  }) as unknown as typeof spawn
  for (let i = 0; i < 2; i += 1) {
    const r = spawnScopedReviewChild('pmr-0123456789ab', ['x.mts'], deps(t, fake, true))
    assert.equal(r.kind, 'started')
  }
  const units = spawned.map(a => a.find(x => x.startsWith('--unit='))!)
  for (const u of units) assert.match(u, /^--unit=kovo-pmr-pmr-0123456789ab-[0-9a-z]+-[0-9a-f]{6}$/)
  assert.notEqual(units[0], units[1], 'a rerun of the same range never reuses a unit name')
})

test('an awaited scoped child that reached node is `started`; a refused unit (no node) is `not_started`', async t => {
  // In place of systemd-run: run the command after `--` (scope granted) or exit 1 before it (unit refused).
  const shim =
    (refuse: boolean) =>
    (cmd: string, argv: string[], { detached: _, ...opts }: SpawnOptions): ChildProcess => {
      assert.equal(cmd, 'systemd-run')
      const rest = argv.slice(argv.indexOf('--') + 1)
      return refuse
        ? spawnDisposable(t, process.execPath, ['-e', 'process.exit(1)'], opts).child
        : spawnDisposable(t, rest[0]!, rest.slice(1), opts).child
    }
  const granted = deps(t, shim(false) as unknown as typeof spawn, false)
  const ok = spawnScopedReviewChild('pmr-a', ['-e', 'process.exit(1)'], granted)
  assert.equal(ok.kind, 'started')
  if (ok.kind !== 'started') return
  assert.equal(await closed(ok.child), 1, 'the review child itself exited 1')
  assert.equal(ok.startWitness(), 'started')
  const refused = deps(t, shim(true) as unknown as typeof spawn, false)
  const no = spawnScopedReviewChild('pmr-a', ['-e', 'process.exit(0)'], refused)
  assert.equal(no.kind, 'started')
  if (no.kind !== 'started') return
  assert.equal(await closed(no.child), 1)
  assert.equal(no.startWitness(), 'not_started', 'systemd-run exit 1 before node ran')
  for (const d of [granted, refused])
    assert.deepEqual(
      readdirSync(join(d.logPath, '..')).filter(f => f.endsWith('.started')),
      [],
      'the witness consumes its marker',
    )
})

test('a detached scoped child is `unobserved` (nothing armed); an unscoped child is node itself', t => {
  const fake = ((_cmd: string, argv: string[]) => {
    assert.ok(!argv.includes('--import'), 'no start preload when nobody awaits the exit')
    return Object.assign(new EventEmitter(), { unref: () => {} })
  }) as unknown as typeof spawn
  const detached = spawnScopedReviewChild('pmr-b', ['x.mts'], deps(t, fake, true))
  assert.equal(detached.kind === 'started' && detached.startWitness(), 'unobserved')
  const unscoped = spawnScopedReviewChild('pmr-b', ['x.mts'], {
    ...deps(t, fake, false),
    scopeProbe: { ...systemdUp, env: { KOVO_WORKER_MEM_CAP: '0' } },
  })
  assert.equal(unscoped.kind === 'started' && unscoped.scope.kind, 'disabled')
  assert.equal(unscoped.kind === 'started' && unscoped.startWitness(), 'started')
})
