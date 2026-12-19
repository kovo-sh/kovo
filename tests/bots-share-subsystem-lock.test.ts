/**
 * Post-merge P0 auto-dispatch shares the ONE cross-bot subsystem lock with the coord-backlog drainer
 * (scripts/lib/subsystem-bot-lock.mts; post-merge-p0-subsystem-lock.mts). Merge-train orphan repairs take no lock and
 * never wait on one (merge-train-orphan-lock.mts; tests/merge-train-orphan-repair-no-lock-retry.test.ts):
 *   - a drainer-held key coalesces a P0 (no spawn, `p0_coalesced` holder = the lock holder, ids queued);
 *   - after the drainer releases, ONE P0 spawn drains and cites every queued id;
 *   - two concurrent P0 passes on one file produce one spawn;
 *   - real process: `check-post-merge-review --dispatch-open` coalesces behind a live drainer lock.
 * Hermetic: temp git repo, temp state + lock dirs; injected spawn / holder sources, or a repo-local stub dispatcher.
 */
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type HoldRead } from '../scripts/lib/post-merge-p0-coalesce.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { acquireSubsystemLock, subsystemLockPaths } from '../scripts/lib/subsystem-bot-lock.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK = join(ROOT, 'scripts', 'check-post-merge-review.mts')
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'lock-test',
  GIT_AUTHOR_EMAIL: 'lock@test.local',
  GIT_COMMITTER_NAME: 'lock-test',
  GIT_COMMITTER_EMAIL: 'lock@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const HERMETIC = Object.fromEntries(
  Object.entries(process.env).filter(
    ([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$|^KOVO_SUBSYSTEM_LOCK_DIR$/.test(k),
  ),
)
// One subsystem family (`subsystem:src/wire-codec`), two files: the drained P0 rides the other file's worker.
const [FILE_A, FILE_B] = ['src/wire-codec.ts', 'src/wire-codec-frames.ts']
const [A, B] = ['pmr-0000000000a1', 'pmr-0000000000b2']
const DRAINER = 'coord-backlog-drainer'
const FREE: HoldRead = { kind: 'read', holds: new Map() }
const FREE_SOURCES = { registry: async () => FREE, queue: async () => FREE }

function finding(id: string, file: string): ledger.FindingRecord {
  return {
    kind: 'finding',
    id,
    reviewId: `rv-${id}`,
    severity: 'P0',
    ruleId: 'R6',
    file,
    line: 1,
    edge: `${id}Caller -> ${id}Callee`,
    proof: 'p',
    branch: null,
    blame: '',
    landed: [],
    base: 'a'.repeat(40),
    head: 'b'.repeat(40),
    status: 'open',
    ts: new Date().toISOString(),
  }
}

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Temp repo + state dir + private lock dir holding `rows` in the post-merge ledger. */
function setup(t: TestContext, rows: ledger.FindingRecord[]) {
  const repo = tmp(t, 'kovo-bot-lock-repo-')
  const stateDir = tmp(t, 'kovo-bot-lock-state-')
  const lockDir = tmp(t, 'kovo-bot-lock-locks-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  ledger.appendLedger(ledger.ledgerPath(stateDir), rows)
  const env = { ...HERMETIC, KOVO_SUBSYSTEM_LOCK_DIR: lockDir, [p0.AUTODISPATCH_ENV]: '1' }
  return { repo, stateDir, lockDir, env }
}

/** Fake dispatcher spawns; each pid is a real idle process (the lock checks real PID liveness), killed after the test. */
function liveSpawn(t: TestContext) {
  const calls: string[][] = []
  const fn = ((_cmd: string, argv: string[], opts: { stdio: [unknown, number, number] }) => {
    calls.push(argv)
    writeSync(opts.stdio[2], `${p0.START_MARKER}jobs=1\n`)
    const idler = spawnDisposable(t, process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
      stdio: 'ignore',
    })
    return Object.assign(new EventEmitter(), { pid: idler.child.pid, unref() {} })
  }) as unknown as typeof spawn
  return { fn, calls }
}

const records = (stateDir: string) => ledger.readLedger(ledger.ledgerPath(stateDir)).records
const holdAs = (owner: string, files: string[], lockDir: string, ticketId = owner) =>
  acquireSubsystemLock({
    owner,
    botKind: owner,
    files,
    ticketId,
    pid: process.pid,
    ttlMs: null,
    lockDir,
  })

describe('P0 auto-dispatch on the shared subsystem lock', () => {
  test('a drainer-held key coalesces a P0; after release ONE spawn cites every drained id', async t => {
    const env = setup(t, [finding(A, FILE_A), finding(B, FILE_B)])
    const sp = liveSpawn(t)
    const deps = {
      env: env.env,
      spawn: sp.fn,
      isAlive: () => true,
      pollMs: 5,
      say: () => {},
      holders: FREE_SOURCES,
    }
    const run = (findings: ledger.FindingRecord[] = []) =>
      p0.dispatchOpenP0s({ repo: env.repo, stateDir: env.stateDir, findings }, deps)
    const drainer = holdAs(DRAINER, [FILE_B], env.lockDir)
    assert.ok(drainer.ok)
    ledger.appendLedger(ledger.ledgerPath(env.stateDir), [
      {
        kind: 'p0_coalesced',
        id: A,
        holder: 'x',
        holderKind: 'merge_queue',
        file: FILE_A,
        reason: null,
        ts: '',
      },
      {
        kind: 'p0_coalesced',
        id: B,
        holder: 'x',
        holderKind: 'merge_queue',
        file: FILE_B,
        reason: null,
        ts: '',
      },
    ]) // both waiting: every pass re-evaluates them
    const first = await run()
    assert.deepEqual(
      first.map(o => [o.id, o.status, o.status === 'coalesced' ? [o.holder, o.holderKind] : null]),
      [
        [A, 'coalesced', [DRAINER, 'subsystem_lock']],
        [B, 'coalesced', [DRAINER, 'subsystem_lock']],
      ],
    )
    assert.equal(sp.calls.length, 0, 'no worker beside the drainer stream')
    const queued = JSON.parse(readFileSync(subsystemLockPaths(env.env).queuePath, 'utf8'))
    assert.deepEqual(queued.pending['subsystem:src/wire-codec'].issueIds, [A, B])

    drainer.release()
    const second = await run()
    assert.deepEqual(
      second.map(o => [o.id, o.status, o.stream]),
      [
        [A, 'dispatched', p0.p0Stream(A)],
        [B, 'grouped', p0.p0Stream(A)],
      ],
    )
    assert.equal(sp.calls.length, 1, 'one worker for every drained id')
    const brief = readFileSync(join(env.stateDir, 'post-merge-p0', `${A}.prompt.md`), 'utf8')
    for (const id of [A, B]) assert.ok(brief.includes(`\`${p0.FIXES_TRAILER}: ${id}\``), id)
    const dag = JSON.parse(
      readFileSync(join(env.stateDir, 'post-merge-p0', `${A}.dag.json`), 'utf8'),
    )
    assert.ok(JSON.stringify(dag).includes(FILE_B), 'the drained P0 file is in the worker lease')
    assert.deepEqual(
      JSON.parse(readFileSync(subsystemLockPaths(env.env).queuePath, 'utf8')).pending,
      {},
    )
    const grouped = records(env.stateDir).filter(r => r.kind === 'p0_grouped')
    assert.deepEqual(
      grouped.map(r => r.id),
      [B],
    )
    // The lock now belongs to the live supervisor pid: a third pass spawns nothing new.
    const third = await run(records(env.stateDir).filter(r => r.kind === 'finding'))
    assert.equal(sp.calls.length, 1)
    assert.deepEqual(
      third.map(o => o.status),
      ['owned', 'coalesced'],
    )
  })

  test('two concurrent P0 passes on one file produce one spawn', async t => {
    const env = setup(t, [finding(A, FILE_A), { ...finding(B, FILE_A), line: 9 }])
    const sp = liveSpawn(t)
    const deps = {
      env: env.env,
      spawn: sp.fn,
      isAlive: () => true,
      pollMs: 5,
      say: () => {},
      holders: FREE_SOURCES,
    }
    const [rowA, rowB] = records(env.stateDir) as ledger.FindingRecord[]
    const pass = (f: ledger.FindingRecord) =>
      p0.dispatchOpenP0s({ repo: env.repo, stateDir: env.stateDir, findings: [f] }, deps)
    const outs = (await Promise.all([pass(rowA!), pass(rowB!)])).flat()
    assert.equal(sp.calls.length, 1)
    assert.deepEqual(outs.map(o => o.status).sort(), ['coalesced', 'dispatched'])
    const held = outs.find(o => o.status === 'coalesced')
    assert.equal(held?.status === 'coalesced' && held.holderKind, 'subsystem_lock')
  })
})

describe('real process: check-post-merge-review --dispatch-open', () => {
  test('a live drainer lock on the P0 file: coalesced behind it, nothing spawned', t => {
    const env = setup(t, [finding(A, FILE_A)])
    const argvLog = join(env.stateDir, 'dispatch-argv.jsonl')
    writeFileSync(
      join(env.repo, 'scripts', 'kovo-dispatch.mjs'),
      `import { appendFileSync } from 'node:fs'\n` +
        `appendFileSync(process.env.FAKE_ARGV_LOG, JSON.stringify(process.argv.slice(2)) + '\\n')\n` +
        `process.stderr.write(${JSON.stringify(p0.START_MARKER)} + 'jobs=1\\n')\n`,
    )
    appendFileSync(argvLog, '')
    const drainer = holdAs(DRAINER, [FILE_A], env.lockDir) // this test process: a live holder pid
    assert.ok(drainer.ok)
    t.after(() => drainer.release())
    const r = spawnSync(
      process.execPath,
      [CHECK, '--dispatch-open', '--json', '--state-dir', env.stateDir, '--root', env.repo],
      {
        cwd: env.repo,
        encoding: 'utf8',
        env: { ...env.env, KOVO_STATE_DIR: env.stateDir, FAKE_ARGV_LOG: argvLog },
        timeout: 10_000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    const outcomes = JSON.parse(r.stdout).outcomes as Array<{
      status: string
      holder?: string
      holderKind?: string
    }>
    assert.deepEqual(
      outcomes.map(o => [o.status, o.holder, o.holderKind]),
      [['coalesced', DRAINER, 'subsystem_lock']],
    )
    assert.equal(readFileSync(argvLog, 'utf8'), '', 'no dispatcher spawned')
    assert.ok(existsSync(subsystemLockPaths(env.env).queuePath))
  })
})
