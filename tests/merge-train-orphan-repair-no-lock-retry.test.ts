/**
 * scripts/lib/merge-train-orphan-sweep.mts + merge-train-orphan-budget.mts — orphan repairs never wait on another
 * bot's subsystem lock, and a spent CONFLICT_DEFERRED ticket re-arms only when main changes a conflicting file:
 *   - a post-merge P0 (or drainer) lock on the repair's files does not defer the repair, and the sweep takes no keys;
 *   - the deadlock shape (a P0 fix-forward holding the file a conflicted branch's repair needs, with a second P0 queued
 *     behind it, plus a sibling orphan on the same file) spawns every repair in one sweep;
 *   - a spent conflict ticket re-arms after main changes a conflicting file (ORPHAN_REPAIR_REARMED, a new attempt
 *     recorded against the new main);
 *   - it does not re-arm when main changed other files: a repaired head that conflicts again is surfaced
 *     ORPHAN_REPAIR_EXHAUSTED once per (sha, conflict set), then re-arms once main touches its conflict;
 *   - GATE_FAILED keeps its bounded repair-and-escalate decision (no conflict record, never re-armed).
 * Hermetic: temp git repo + state + lock dirs; the real queue and sweep with injected process table / claim / spawn.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { OrphanSweepDeps, QueueEntry } from '../scripts/lib/merge-train-orphan-sweep.mts'
import {
  acquireSubsystemLock,
  coalesceOrDeferTicket,
  subsystemLockPaths,
} from '../scripts/lib/subsystem-bot-lock.mts'
import { REAPED_PID } from './helpers/reaped-pid.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(ROOT, 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)
// Dynamic (after the queue's own top-level-await imports settle), like the other orphan-sweep suites.
const { sweepOrphanRepairs } = (await import(
  pathToFileURL(join(LIB, 'merge-train-orphan-sweep.mts')).href
)) as { sweepOrphanRepairs(deps: OrphanSweepDeps): { branch: string; sha: string }[] }

const MINUTE = 60_000
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'rearm-test',
  GIT_AUTHOR_EMAIL: 'rearm@test.local',
  GIT_COMMITTER_NAME: 'rearm-test',
  GIT_COMMITTER_EMAIL: 'rearm@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const CONFLICT = 'src/wire-codec.ts'
const OTHER = 'docs/guide.md'

function tmp(t: TestContext, prefix: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Temp queue + lock dir + a sweep runner whose clock advances two intervals per call. */
function harness(t: TestContext, repo?: string) {
  const state = tmp(t, 'kovo-orphan-nolock-')
  const lockDir = tmp(t, 'kovo-orphan-nolock-locks-')
  const file = join(state, 'merge-train-queue.json')
  const env = {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_SUBSYSTEM_LOCK_DIR: lockDir,
  }
  const launched: string[][] = []
  const says: string[] = []
  let clock = Date.now()
  const run = () => {
    clock += 2 * MINUTE
    return sweepOrphanRepairs({
      file,
      env,
      repo: repo ?? state,
      intervalMs: MINUTE,
      now: () => clock,
      say: (l: string) => says.push(l),
      processTable: () => [],
      acquireClaim: () => ({ release() {} }),
      kernelDiff: () => [],
      spawnDispatch: job => (launched.push([...job.args]), REAPED_PID),
    })
  }
  const fail = (branch: string, sha: string, status: string, lease: string[], logPath?: string) => {
    q.enqueueBranch({ branch, sha, lease }, { file })
    q.markFailed(branch, sha, {
      file,
      status,
      reason: `${status} fixture`,
      mainSha: 'd'.repeat(40),
    })
    if (logPath)
      q.withQueue(file, ({ entries }: { entries: QueueEntry[] }) => {
        entries.find(e => e.branch === branch)!.logPath = logPath
      })
  }
  const entry = (branch: string): QueueEntry =>
    q.readQueue(file).entries.find((e: QueueEntry) => e.branch === branch)
  const ledger = (): { reason: string; branch: string; sha?: string }[] => {
    const f = join(state, 'dispatch-rejections.jsonl')
    if (!existsSync(f)) return []
    return readFileSync(f, 'utf8')
      .trim()
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l))
  }
  const holdAs = (owner: string, botKind: string, files: string[]) => {
    const lock = acquireSubsystemLock({
      owner,
      botKind,
      files,
      ticketId: owner,
      pid: process.pid, // a live holder
      ttlMs: null,
      lockDir,
    })
    assert.ok(lock.ok, `${owner} took its lock`)
    t.after(() => lock.release())
    return lock
  }
  return { state, lockDir, file, env, run, fail, entry, ledger, launched, says, holdAs }
}

/** A repo whose `agents/cf` head conflicts with main on CONFLICT (both sides rewrote it after the fork). */
function conflictRepo(t: TestContext) {
  const repo = tmp(t, 'kovo-orphan-nolock-repo-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (ref: string, path: string, body: string) => {
    if (git('symbolic-ref', '--short', 'HEAD') !== ref) git('checkout', '-q', ref)
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), body)
    git('add', '-A')
    git('commit', '-q', '-m', `${ref}: ${path}`)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit('main', CONFLICT, 'base\n')
  commit('main', OTHER, 'base\n')
  git('branch', 'agents/cf')
  const head = commit('agents/cf', CONFLICT, 'branch side\n')
  const main = commit('main', CONFLICT, 'main side 1\n')
  return { repo, head, main, commit }
}

const lines = (says: string[], tag: string) => says.filter(l => l.includes(`: ${tag} `))

describe('orphan repairs never wait on another bot lock', () => {
  test('a held P0 lock (and a drainer lock) on the repair files does not defer the repair', t => {
    const h = harness(t)
    const branch = 'agents/docs-repair'
    h.fail(branch, 'c'.repeat(40), 'CONFLICT_DEFERRED', [CONFLICT, OTHER])
    const p0 = h.holdAs('post-merge-p0:fix-p0-pmr-0000000000a1', 'post-merge-p0', [CONFLICT])
    h.holdAs('coord-backlog-drainer', 'coord-backlog-drainer', [OTHER])
    assert.deepEqual(
      h.run().map(j => j.branch),
      [branch],
    )
    assert.equal(h.launched.length, 1)
    assert.deepEqual(lines(h.says, 'ORPHAN_REPAIR_DEFERRED'), [])
    assert.ok(!h.ledger().some(r => r.reason === 'ORPHAN_REPAIR_DEFERRED'))
    // The sweep took no keys: the P0 still holds its file, and once it releases anyone takes it freely.
    const probe = { owner: 'probe', botKind: 'probe', ticketId: 'probe', pid: process.pid }
    const busy = acquireSubsystemLock({
      ...probe,
      files: [CONFLICT],
      ttlMs: null,
      lockDir: h.lockDir,
    })
    assert.equal(busy.ok, false)
    if (!busy.ok) assert.equal(busy.holder.botKind, 'post-merge-p0')
    p0.release()
    const free = acquireSubsystemLock({
      ...probe,
      files: [CONFLICT],
      ttlMs: null,
      lockDir: h.lockDir,
    })
    assert.ok(free.ok, 'no orphan-repair holder left behind')
    free.release()
  })

  test('the P0-waits-on-branch / branch-waits-on-P0 deadlock shape spawns every repair', t => {
    const h = harness(t)
    const file = 'scripts/pool-scheduler.mjs'
    const stuck = 'agents/tt-s4-dispatch-inprocess'
    const sibling = 'agents/tt-s5-dispatch-sibling'
    h.fail(stuck, 'a'.repeat(40), 'CONFLICT_DEFERRED', [file])
    h.fail(sibling, 'b'.repeat(40), 'CONFLICT_DEFERRED', [file])
    // The P0 fix-forward holds the file, and a second P0 on it is coalesced behind that holder.
    const owner = 'post-merge-p0:fix-p0-pmr-b71fc8f8872b'
    h.holdAs(owner, 'post-merge-p0', [file])
    const { queuePath } = subsystemLockPaths(h.env)
    const waiting = coalesceOrDeferTicket({
      owner: 'post-merge-p0:fix-p0-pmr-0000000000c3',
      pid: process.pid,
      botKind: 'post-merge-p0',
      files: [file],
      issueIds: ['pmr-0000000000c3'],
      ticketId: 'pmr-0000000000c3',
      lockDir: h.lockDir,
      queuePath,
    })
    assert.equal(waiting.action, 'coalesced')
    assert.deepEqual(
      h
        .run()
        .map(j => j.branch)
        .sort(),
      [stuck, sibling],
    )
    assert.deepEqual(lines(h.says, 'ORPHAN_REPAIR_DEFERRED'), [])
    for (const b of [stuck, sibling])
      assert.ok(h.entry(b).orphanRepairSha, `${b} spent its attempt`)
  })
})

describe('a spent CONFLICT_DEFERRED ticket re-arms only when main changes a conflicting file', () => {
  test('main rewriting the conflicting file re-arms it: one new attempt against the new main', t => {
    const g = conflictRepo(t)
    const h = harness(t, g.repo)
    h.fail('agents/cf', g.head, 'CONFLICT_DEFERRED', [CONFLICT])
    assert.equal(h.run().length, 1, 'first attempt')
    assert.deepEqual(h.entry('agents/cf').orphanRepairConflict, {
      mainSha: g.main,
      files: [CONFLICT],
    })
    assert.equal(h.run().length, 0, 'spent at the same (sha, conflict set)')

    const main2 = g.commit('main', CONFLICT, 'main side 2\n')
    assert.equal(h.run().length, 1, 'main touched the conflict: re-armed')
    assert.deepEqual(lines(h.says, 'ORPHAN_REPAIR_REARMED'), [
      `merge-train: ORPHAN_REPAIR_REARMED branch=agents/cf sha=${g.head.slice(0, 12)} main_changed=${CONFLICT}`,
    ])
    const e = h.entry('agents/cf')
    assert.deepEqual(e.orphanRepairConflict, { mainSha: main2, files: [CONFLICT] })
    assert.equal(e.orphanRepairSha, g.head)
    assert.equal(h.run().length, 0, 'the new attempt is spent until main moves the conflict again')
    assert.equal(h.launched.length, 2)
    assert.deepEqual(lines(h.says, 'ORPHAN_REPAIR_EXHAUSTED'), [])
  })

  test('main changing other files never re-arms it; a re-conflicted head is surfaced once per (sha, set)', t => {
    const g = conflictRepo(t)
    const h = harness(t, g.repo)
    h.fail('agents/cf', g.head, 'CONFLICT_DEFERRED', [CONFLICT])
    assert.equal(h.run().length, 1)
    g.commit('main', OTHER, 'main edits docs\n')
    assert.equal(h.run().length, 0, 'main changed only another file')
    assert.deepEqual(lines(h.says, 'ORPHAN_REPAIR_REARMED'), [])

    // The repair's head (still conflicting on CONFLICT) fails again; main has not touched the conflict since.
    const head2 = g.commit('agents/cf', 'src/extra.ts', 'repair side\n')
    h.fail('agents/cf', head2, 'CONFLICT_DEFERRED', [CONFLICT])
    assert.equal(h.run().length, 0)
    g.commit('main', OTHER, 'main edits docs again\n')
    assert.equal(h.run().length, 0)
    const exhausted = h.ledger().filter(r => r.reason === 'ORPHAN_REPAIR_EXHAUSTED')
    assert.deepEqual(
      exhausted.map(r => [r.branch, r.sha]),
      [['agents/cf', head2]],
      'once per (sha, conflict set), not per sweep',
    )
    assert.deepEqual(h.entry('agents/cf').orphanRepairExhaustedFiles, [CONFLICT])
    assert.equal(h.launched.length, 1)

    g.commit('main', CONFLICT, 'main side 2\n')
    assert.equal(h.run().length, 1, 'main touched the conflict: the exhausted head re-arms')
    assert.equal(lines(h.says, 'ORPHAN_REPAIR_REARMED').length, 1)
    assert.equal(h.entry('agents/cf').orphanRepairExhaustedSha, undefined)
  })
})

describe('GATE_FAILED keeps its bounded repair-and-escalate decision', () => {
  test('one bounded round, no conflict record, no re-arm on a main change; a new sha escalates', t => {
    const g = conflictRepo(t)
    const h = harness(t, g.repo)
    const logPath = join(h.state, 'gate.log')
    writeFileSync(logPath, 'FAIL tests/budget-fixture.test.ts\n')
    h.fail('agents/cf', g.head, 'GATE_FAILED', [CONFLICT], logPath)
    assert.equal(h.run().length, 1)
    assert.deepEqual(h.launched[0]!.slice(2, 5), ['--auto-merge', '--auto-repair', '0'])
    assert.equal(h.entry('agents/cf').orphanRepairConflict, undefined)

    g.commit('main', CONFLICT, 'main side 2\n')
    assert.equal(h.run().length, 0, 'a main change never re-arms a gate failure')
    assert.deepEqual(lines(h.says, 'ORPHAN_REPAIR_REARMED'), [])

    const head2 = g.commit('agents/cf', 'src/extra.ts', 'repair side\n')
    h.fail('agents/cf', head2, 'GATE_FAILED', [CONFLICT], logPath)
    assert.equal(h.run().length, 0)
    const e = h.entry('agents/cf')
    assert.deepEqual(
      [e.orphanRepairEscalation?.sha, e.orphanRepairEscalation?.reason],
      [head2, 'round_budget_exhausted'],
    )
    assert.equal(h.launched.length, 1)
    assert.ok(!h.ledger().some(r => r.reason === 'ORPHAN_REPAIR_EXHAUSTED'))
  })
})
