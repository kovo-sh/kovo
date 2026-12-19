import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import fs, {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { resolveKovoStateDir, suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import {
  acquireSubsystemLock,
  coalesceOrDeferTicket,
  deriveSubsystemKeys,
  drainCoalescedTickets,
  isLockablePath,
  subsystemLockPaths,
  transferSubsystemLock,
} from '../scripts/lib/subsystem-bot-lock.mts'

const ROOT = join(import.meta.dirname, '..')
const LOCK_MODULE = join(ROOT, 'scripts/lib/subsystem-bot-lock.mts')
const DRAINER = join(ROOT, 'scripts/coord-backlog-drainer.mts')

function lockDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'subsystem-bot-lock-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return { lockDir: join(dir, 'locks'), queuePath: join(dir, 'locks', 'coalesced.json'), dir }
}

/** A pid that has exited (reaped), so liveness probing reports it dead. */
function deadPid(): number {
  const child = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  return Number(child.stdout)
}

const pmr = (lockDirPath: string, files: string[], ticketId: string, pid = process.pid) =>
  acquireSubsystemLock({
    owner: `pmr-p0:${pid}`,
    botKind: 'pmr-p0-auto-dispatch',
    files,
    ticketId,
    pid,
    ttlMs: null,
    lockDir: lockDirPath,
  })

test('keys are file + stem-family subsystem keys, deterministic and glob-aware', () => {
  assert.deepEqual(
    deriveSubsystemKeys(['./src/server/verify/coding-prove/prove-auth-handshake.ts']),
    [
      'file:src/server/verify/coding-prove/prove-auth-handshake.ts',
      'subsystem:src/server/verify/coding-prove/prove-auth',
    ],
  )
  // Siblings of one module family share a subsystem key; order and duplicates never change the keys.
  const family = ['scripts/lib/coord-backlog-drainer-capacity.mts', 'scripts/lib/coord-backlog.mts']
  assert.deepEqual(
    deriveSubsystemKeys(family),
    deriveSubsystemKeys([...family].reverse().concat(family)),
  )
  assert.equal(deriveSubsystemKeys(family).filter(k => k.startsWith('subsystem:')).length, 1)
  assert.deepEqual(deriveSubsystemKeys(['src/server/kernel/**']), [
    'file:src/server/kernel/**',
    'subsystem:src/server/kernel/*',
  ])
  assert.throws(() => deriveSubsystemKeys(['../outside.ts']), /repo-relative/)
  assert.throws(() => deriveSubsystemKeys(['/abs/path.ts']), /repo-relative/)
})

test('default paths live under the kovo state root', () => {
  const root = resolveKovoStateDir({ HOME: '/home/x' })
  assert.deepEqual(subsystemLockPaths({ HOME: '/home/x' }), {
    lockDir: join(root, 'subsystem-locks'),
    queuePath: join(root, 'subsystem-locks', 'coalesced-tickets.json'),
  })
  assert.equal(subsystemLockPaths({ KOVO_SUBSYSTEM_LOCK_DIR: '/l' }).lockDir, '/l')
})

test('disjoint files acquire in parallel; a shared file conflicts until released', t => {
  const { lockDir: dir } = lockDir(t)
  const a = pmr(dir, ['src/a/alpha-one.ts'], 'T-a')
  const b = acquireSubsystemLock({
    owner: 'orphan-sweep',
    botKind: 'orphan-sweep',
    files: ['src/b/beta-two.ts'],
    ticketId: 'T-b',
    pid: process.pid,
    ttlMs: null,
    lockDir: dir,
  })
  assert.ok(a.ok && b.ok)
  const clash = acquireSubsystemLock({
    owner: 'orphan-sweep',
    botKind: 'orphan-sweep',
    files: ['src/b/beta-three.ts', 'src/a/alpha-one.ts'],
    ticketId: 'T-c',
    pid: process.pid,
    ttlMs: null,
    lockDir: dir,
  })
  assert.equal(clash.ok, false)
  if (clash.ok) return
  assert.equal(clash.holder.botKind, 'pmr-p0-auto-dispatch')
  assert.deepEqual(clash.holder.tickets, ['T-a'])
  assert.deepEqual(clash.conflictingKeys, ['file:src/a/alpha-one.ts', 'subsystem:src/a/alpha-one'])
  // All-or-none: the refused acquire left none of its free keys behind (src/b/beta-three's file key).
  a.release()
  b.release()
  assert.deepEqual(
    readdirSync(dir).filter(name => name.startsWith('k-')),
    [],
  )
})

test('the same owner+pid re-enters a held key; the key frees only after its last ticket', t => {
  const { lockDir: dir } = lockDir(t)
  const first = pmr(dir, ['src/a/alpha-mod-one.ts'], 'T-1')
  const second = pmr(dir, ['src/a/alpha-mod-two.ts'], 'T-2') // same subsystem key, same owner
  assert.ok(first.ok && second.ok)
  first.release()
  const other = {
    owner: 'sweep',
    botKind: 'orphan-sweep',
    ticketId: 'S',
    pid: process.pid,
    ttlMs: null,
  }
  const blocked = acquireSubsystemLock({
    ...other,
    files: ['src/a/alpha-mod-three.ts'],
    lockDir: dir,
  })
  assert.equal(blocked.ok, false)
  second.release()
  const free = acquireSubsystemLock({ ...other, files: ['src/a/alpha-mod-three.ts'], lockDir: dir })
  assert.ok(free.ok)
})

test('a dead holder PID and an expired TTL are reclaimed instead of wedging the subsystem', t => {
  const { lockDir: dir } = lockDir(t)
  const dead = deadPid()
  assert.ok(pmr(dir, ['src/a/alpha-one.ts'], 'T-dead', dead).ok)
  const reclaimed = pmr(dir, ['src/a/alpha-one.ts'], 'T-live')
  assert.ok(reclaimed.ok)
  reclaimed.release()

  const expiring = acquireSubsystemLock({
    owner: 'ttl-bot',
    botKind: 'orphan-sweep',
    files: ['src/c/gamma.ts'],
    ticketId: 'T-ttl',
    pid: process.pid,
    ttlMs: 1,
    lockDir: dir,
  })
  assert.ok(expiring.ok)
  const until = Date.now() + 5
  while (Date.now() <= until);
  assert.ok(pmr(dir, ['src/c/gamma.ts'], 'T-after-ttl').ok)
  const zeroTtl = {
    owner: 'o',
    botKind: 'b',
    files: ['x.ts'],
    ticketId: 't',
    pid: 1,
    ttlMs: 0,
    lockDir: dir,
  }
  assert.throws(() => acquireSubsystemLock(zeroTtl), /ttlMs must be/)
})

test('two bots on one held file coalesce into one pending ticket; drain pops deduplicated IDs', t => {
  const { lockDir: dir, queuePath } = lockDir(t)
  const structural = acquireSubsystemLock({
    owner: 'agents/structural-stream',
    botKind: 'structural-stream',
    files: ['src/server/verify/coding-prove/prove-auth-handshake.ts'],
    ticketId: 'stream-1',
    pid: process.pid,
    ttlMs: null,
    lockDir: dir,
  })
  assert.ok(structural.ok)
  const files = ['src/server/verify/coding-prove/prove-auth-handshake.ts']
  const ask = (botKind: string, issueIds: string[], ticketId: string) =>
    coalesceOrDeferTicket({
      owner: botKind,
      pid: process.pid,
      botKind,
      files,
      issueIds,
      ticketId,
      lockDir: dir,
      queuePath,
    })
  const p0 = ask('pmr-p0-auto-dispatch', ['pmr-1', 'pmr-2'], 'P0-a')
  const sweep = ask('orphan-sweep', ['pmr-2', 'orphan-9'], 'SW-a')
  assert.equal(p0.action, 'coalesced')
  assert.equal(sweep.action, 'coalesced')
  if (sweep.action !== 'coalesced') return
  assert.equal(sweep.holder.owner, 'agents/structural-stream')
  assert.deepEqual(sweep.pendingIssueIds, ['pmr-1', 'pmr-2', 'orphan-9'])
  // A durable ticket with no issue IDs is deferred, never queued.
  assert.equal(ask('coord-backlog-drainer', [], 'row-1').action, 'deferred')
  // The holder itself is never told to coalesce behind its own lock.
  const own = coalesceOrDeferTicket({
    owner: 'agents/structural-stream',
    pid: process.pid,
    botKind: 'structural-stream',
    files,
    issueIds: ['x'],
    ticketId: 'stream-1',
    lockDir: dir,
    queuePath,
  })
  assert.equal(own.action, 'free')

  structural.release()
  assert.equal(ask('pmr-p0-auto-dispatch', ['pmr-3'], 'P0-b').action, 'free')
  const drained = drainCoalescedTickets({ files, lockDir: dir, queuePath })
  assert.deepEqual(drained, {
    issueIds: ['pmr-1', 'pmr-2', 'orphan-9'],
    ticketIds: ['P0-a', 'SW-a'],
  })
  assert.deepEqual(drainCoalescedTickets({ files, lockDir: dir, queuePath }), {
    issueIds: [],
    ticketIds: [],
  })
})

test('concurrent processes racing one key: exactly one wins', async t => {
  const { lockDir: dir } = lockDir(t)
  const script =
    `const { acquireSubsystemLock } = await import(${JSON.stringify(LOCK_MODULE)});` +
    `const r = acquireSubsystemLock({ owner: 'racer:' + process.pid, botKind: 'racer', files: ['src/r/race.ts'],` +
    ` ticketId: 'race-' + process.pid, pid: process.pid, ttlMs: null, lockDir: ${JSON.stringify(dir)} });` +
    `process.stdout.write(r.ok ? 'won' : 'lost'); if (r.ok) await new Promise(r => setTimeout(r, 400));`
  const racers = Array.from({ length: 6 }, () => {
    const { child } = spawnDisposable(t, process.execPath, ['--input-type=module', '-e', script], {
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    let out = ''
    assert.ok(child.stdout)
    child.stdout.setEncoding('utf8').on('data', chunk => (out += chunk))
    return once(child, 'close').then(() => out)
  })
  const results = await Promise.all(racers)
  assert.equal(results.filter(r => r === 'won').length, 1, JSON.stringify(results))
})

test('the real drainer CLI defers a row whose subsystem another bot holds, then dispatches and releases', async t => {
  const { dir, lockDir: locks } = lockDir(t)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  // The first ssh call (fleet probe) is healthy; the dispatch's own ssh then fails fast so the wave child closes.
  const probe = `echo "0.1 0.1 16 ${64 * 1024 * 1024} ${56 * 1024 * 1024} 1 1"`
  writeFileSync(
    join(bin, 'ssh'),
    `#!/bin/sh\nif mkdir "${join(dir, 'probed')}" 2>/dev/null; then ${probe}; exit 0; fi\nexit 255\n`,
    { mode: 0o700 },
  )
  const env = {
    ...suiteStateEnv(dir),
    PATH: `${bin}:${process.env.PATH}`,
    HOME: dir,
    TMPDIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
    KOVO_SUBSYSTEM_LOCK_DIR: locks,
  }
  const id = `subsystem-row-${process.pid}`
  const at = '2026-12-01T00:00:00.000Z'
  const row: BacklogItem = {
    id,
    source: 'defensive-qa',
    track: 'qa',
    priority: 'p1',
    urgency: 'pull',
    summary: 'Check the fixture contracts.',
    files: [`notes/${id}.md`],
    status: 'open',
    createdAt: at,
    updatedAt: at,
  }
  writeFileAtomic(join(dir, 'coord-backlog.jsonl'), `${JSON.stringify(row)}\n`)
  const held = pmr(locks, [`notes/${id}-sibling.md`], 'P0-holder')
  assert.ok(held.ok)
  const drain = () =>
    spawnSync(process.execPath, [DRAINER, '--once', '--json'], { env, encoding: 'utf8' })

  const deferred = drain()
  assert.equal(deferred.status, 0, deferred.stderr)
  const event = JSON.parse(deferred.stdout.trim().split('\n')[0]!)
  assert.equal(event.status, 'blocked')
  assert.equal(event.reason, 'no-eligible-items')
  assert.equal(event.skippedBriefLint[0].id, id)
  assert.match(event.skippedBriefLint[0].reason, /^subsystem_lock: held by pmr-p0-auto-dispatch/)

  held.release()
  rmSync(join(dir, 'probed'), { recursive: true, force: true })
  // The daemon dispatches the now-free row and holds its keys while the dispatch child runs (its ssh keeps failing).
  const { child: daemon } = spawnDisposable(
    t,
    process.execPath,
    [DRAINER, '--daemon', '--interval', '60', '--json'],
    { env, stdio: ['ignore', 'pipe', 'pipe'] },
  )
  const exited = once(daemon, 'close')
  let stdout = ''
  let stderr = ''
  const { stdout: out, stderr: err } = daemon
  assert.ok(out && err)
  err.setEncoding('utf8').on('data', chunk => (stderr += chunk))
  const dispatched = await new Promise<Record<string, unknown>>((resolve, reject) => {
    out.setEncoding('utf8').on('data', chunk => {
      stdout += chunk
      const lines = stdout
        .split('\n')
        .filter(Boolean)
        .map(line => JSON.parse(line))
      const hit = lines.find(line => line.status === 'dispatched')
      if (hit) resolve(hit)
    })
    void exited.then(() => reject(new Error(`daemon exited before dispatch: ${stdout}${stderr}`)))
  })
  assert.deepEqual(dispatched.subsystemKeys, [
    `file:notes/${id}.md`,
    'subsystem:notes/subsystem-row',
  ])
  const sibling = pmr(locks, [`notes/${id}-sibling.md`], 'P0-late')
  assert.equal(sibling.ok, false)
  if (!sibling.ok) assert.equal(sibling.holder.pid, daemon.pid)
  // Stopping the daemon closes its dispatch child, and the drainer hands every subsystem key back.
  daemon.kill('SIGTERM')
  await exited
  assert.deepEqual(
    readdirSync(locks).filter(name => name.startsWith('k-')),
    [],
  )
})

test('transfer hands a held lock to the spawned worker pid: it holds while alive, goes stale once it exits', t => {
  const { lockDir: dir, queuePath } = lockDir(t)
  const files = ['scripts/lib/post-merge-p0-dispatch.mts']
  const owner = 'post-merge-p0:fix-p0-pmr-000000000001'
  const lock = acquireSubsystemLock({
    owner,
    botKind: 'post-merge-p0',
    files,
    ticketId: 't',
    pid: process.pid,
    ttlMs: null,
    lockDir: dir,
  })
  assert.ok(lock.ok)
  const gone = deadPid()
  assert.equal(
    transferSubsystemLock({ lockDir: dir, keys: lock.keys, owner, from: process.pid, to: gone }),
    true,
  )
  // A second transfer from the old pid finds nothing it holds; a foreign owner never moves it either.
  assert.equal(
    transferSubsystemLock({ lockDir: dir, keys: lock.keys, owner, from: process.pid, to: 1 }),
    false,
  )
  assert.equal(
    transferSubsystemLock({ lockDir: dir, keys: lock.keys, owner: 'other', from: gone, to: 1 }),
    false,
  )
  const probe = {
    owner: 'drainer',
    pid: process.pid,
    botKind: 'drainer',
    files,
    issueIds: [],
    ticketId: 'row',
  }
  assert.deepEqual(
    coalesceOrDeferTicket({ ...probe, lockDir: dir, queuePath }),
    { action: 'free' },
    'dead worker: stale',
  )
  const again = acquireSubsystemLock({
    owner,
    botKind: 'post-merge-p0',
    files,
    ticketId: 't2',
    pid: process.pid,
    ttlMs: null,
    lockDir: dir,
  })
  assert.ok(again.ok)
  assert.equal(
    transferSubsystemLock({
      lockDir: dir,
      keys: again.keys,
      owner,
      from: process.pid,
      to: process.ppid,
    }),
    true,
  )
  const held = coalesceOrDeferTicket({ ...probe, lockDir: dir, queuePath })
  assert.equal(held.action, 'deferred', 'live worker pid: still held')
  assert.equal(held.action === 'deferred' && held.holder.pid, process.ppid)
})

/**
 * Fire `interleave` once, right before the transfer's first staged-holder `fs[method]` call (a `.tmp-` file inside a
 * `k-` key dir): the deterministic stand-in for a concurrent reclaim + re-acquire racing the transfer.
 */
function interleaveTransfer(
  t: TestContext,
  method: 'writeFileSync' | 'renameSync',
  interleave: () => void,
) {
  const real = fs[method] as (...args: unknown[]) => unknown
  let armed = true
  t.mock.method(fs, method, (...args: unknown[]) => {
    const staged = String(args[0])
    if (armed && /\/k-[0-9a-f]+\/\.tmp-/.test(staged) && !staged.includes('/t-')) {
      armed = false
      interleave()
    }
    return real(...args)
  })
  syncBuiltinESMExports()
  t.after(() => {
    t.mock.restoreAll()
    syncBuiltinESMExports()
  })
  return () => armed
}

const holderOf = (dir: string) =>
  readdirSync(dir)
    .filter(name => name.startsWith('k-'))
    .map(name => {
      const entries = readdirSync(join(dir, name))
      assert.deepEqual(
        entries.filter(e => e.startsWith('.tmp-')),
        [],
        'no staged file left behind',
      )
      const { owner, pid } = JSON.parse(readFileSync(join(dir, name, 'holder.json'), 'utf8'))
      return `${owner}@${pid}`
    })

for (const method of ['writeFileSync', 'renameSync'] as const) {
  test(`transfer fails closed when the key is reclaimed + re-acquired before its ${method}`, t => {
    const { lockDir: dir } = lockDir(t)
    const files = ['scripts/lib/post-merge-p0-dispatch.mts']
    const take = (owner: string, ticketId: string) =>
      acquireSubsystemLock({
        owner,
        botKind: 'b',
        files,
        ticketId,
        pid: process.pid,
        ttlMs: null,
        lockDir: dir,
      })
    const lock = take('a', 't1')
    assert.ok(lock.ok)
    const gone = deadPid()
    // Normal transfer: atomically rewrites every key's holder pid.
    assert.equal(
      transferSubsystemLock({
        lockDir: dir,
        keys: lock.keys,
        owner: 'a',
        from: process.pid,
        to: gone,
      }),
      true,
    )
    assert.deepEqual(holderOf(dir), [`a@${gone}`, `a@${gone}`])
    // Taking it back from the dead pid races a foreign bot that reclaims the stale key and acquires it first.
    const pending = interleaveTransfer(t, method, () => assert.ok(take('b', 't2').ok))
    assert.equal(
      transferSubsystemLock({
        lockDir: dir,
        keys: lock.keys,
        owner: 'a',
        from: gone,
        to: process.pid,
      }),
      false,
    )
    assert.equal(pending(), false, 'the interleave fired')
    assert.deepEqual(
      holderOf(dir),
      [`b@${process.pid}`, `b@${process.pid}`],
      'new owner never overwritten',
    )
  })
}

test('lockable paths: repo-relative strings only', () => {
  assert.equal(isLockablePath('docs/**'), true)
  for (const bad of ['../outside', '/abs/path', '', '.', 7, null])
    assert.equal(isLockablePath(bad), false, String(bad))
})
