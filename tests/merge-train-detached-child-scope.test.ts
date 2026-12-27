/**
 * The merge train's long-lived children outlive a daemon restart: the orphan-repair dispatch, the docs fast lane and the
 * pool sync each spawn in their own transient systemd scope, or announce that they could not. A repair dispatch that
 * still died before it wrote a byte (branch head unmoved) is ledgered, refunded and retried within RETRY_BUDGET.
 * Real sweep, git repo and queue file; only the child spawn, the scope probe and the process table are injected (one
 * test runs a real child behind a PATH `systemd-run` shim that execs in place, as `--scope` does).
 */
import assert from 'node:assert/strict'
import { type spawn, execFileSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { test, type TestContext } from 'node:test'
import { launchDocsLane } from '../scripts/lib/merge-batch-docs-lane.mts'
import { spawnRemoteSync } from '../scripts/lib/merge-batch-publish.mts'
import { RETRY_BUDGET } from '../scripts/lib/merge-infra-verdict.mts'
import { spawnDetachedDispatch } from '../scripts/lib/merge-train-orphan-dispatch.mts'
import { sweepOrphanRepairs } from '../scripts/lib/merge-train-orphan-sweep.mts'
import type { ScopeProbe } from '../scripts/lib/post-merge-review-spawn.mts'

const q = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}

/** A host whose user systemd answers the probe (`scoped`), or has none (`unscoped`). */
const probe = (host: 'scoped' | 'unscoped'): ScopeProbe => ({
  env: { KOVO_WORKER_MEM_CAP: '1' },
  run: () => ({ status: host === 'scoped' ? 0 : 1, stdout: '', stderr: '' }),
  platform: 'linux',
})

function fakeSpawn(pid = 4242) {
  const calls: { cmd: string; args: string[]; opts: { detached?: boolean; stdio?: unknown } }[] = []
  const children: EventEmitter[] = []
  const spawnChild = ((cmd: string, args: string[], opts: { detached?: boolean }) => {
    calls.push({ cmd, args, opts })
    const child = Object.assign(new EventEmitter(), { unref: () => {}, pid })
    children.push(child)
    return child
  }) as unknown as typeof spawn
  return { calls, children, spawnChild }
}

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-child-scope-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Run `fn` with this process's stderr lines captured (launchDocsLane reports there). */
function withStderr(t: TestContext, fn: () => void): string {
  const lines: string[] = []
  const m = t.mock.method(process.stderr, 'write', (s: unknown) => (lines.push(String(s)), true))
  try {
    fn()
  } finally {
    m.mock.restore()
  }
  return lines.join('')
}

/** Each child: launch it on `host`, returning what it said. `script` / `unit` name what must be spawned. */
const CHILDREN = [
  {
    name: 'orphan dispatch',
    unit: /^--unit=kovo-orphan-repair-app-x-/,
    script: 'kovo-dispatch.mjs',
    unscoped: /merge-train: ORPHAN_REPAIR_UNSCOPED id=app-x kind=unavailable reason=/,
    launch(_t: TestContext, dir: string, seams: Parameters<typeof spawnDetachedDispatch>[1]) {
      const says: string[] = []
      const logFile = join(dir, 'app-x.log')
      writeFileSync(logFile, 'earlier\n')
      const say = (l: string) => void says.push(l)
      const launch = {
        stream: 'app-x',
        repo: dir,
        args: ['--dag', 'm.json'],
        env: {},
        logFile,
        say,
      }
      assert.deepEqual(spawnDetachedDispatch(launch, seams), { pid: 4242, logOffset: 8 })
      return says.join('\n')
    },
  },
  {
    name: 'docs lane',
    unit: /^--unit=kovo-docs-lane-agents_docs-x-/,
    script: 'merge-queue-daemon.mjs',
    unscoped: /DOCS_LANE_UNSCOPED id=agents\/docs-x kind=unavailable reason=/,
    launch(t: TestContext, dir: string, seams: Parameters<typeof launchDocsLane>[1]) {
      const input = { repo: dir, branch: 'agents/docs-x', push: true, logDir: dir, env: {} }
      return withStderr(t, () =>
        assert.deepEqual(launchDocsLane(input, seams), {
          pid: 4242,
          log: join(dir, 'docs-lane-agents_docs-x.log'),
        }),
      )
    },
  },
  {
    name: 'remote sync',
    unit: /^--unit=kovo-remote-sync-main-/,
    script: 'sync-remote-main.mjs',
    unscoped: /REMOTE_SYNC_UNSCOPED id=main kind=unavailable reason=/,
    launch(_t: TestContext, dir: string, seams: Parameters<typeof spawnRemoteSync>[2]) {
      const says: string[] = []
      mkdirSync(join(dir, 'scripts'))
      writeFileSync(join(dir, 'scripts/sync-remote-main.mjs'), '')
      spawnRemoteSync(dir, m => says.push(m), seams)
      return says.join('\n')
    },
  },
] as const

for (const c of CHILDREN) {
  test(`${c.name}: spawns in its own scope when the host has one`, t => {
    const s = fakeSpawn()
    const said = c.launch(t, tempDir(t), { spawnChild: s.spawnChild, scopeProbe: probe('scoped') })
    assert.equal(s.calls.length, 1)
    const { cmd, args, opts } = s.calls[0]
    assert.equal(cmd, 'systemd-run')
    assert.ok(args.includes('--scope') && args.some(a => c.unit.test(a)), args.join(' '))
    const command = args.slice(args.indexOf('--') + 1)
    assert.equal(command[0], process.execPath)
    assert.ok(command[1].endsWith(c.script), command.join(' '))
    assert.equal(opts.detached, true)
    assert.doesNotMatch(said, /UNSCOPED/)
  })

  test(`${c.name}: without a user systemd it runs unscoped and says so; an async spawn error is said too`, t => {
    const s = fakeSpawn()
    const seams = { spawnChild: s.spawnChild, scopeProbe: probe('unscoped') }
    assert.match(c.launch(t, tempDir(t), seams), c.unscoped)
    assert.equal(s.calls[0].cmd, process.execPath)
    assert.ok(s.calls[0].args[0].endsWith(c.script))
    assert.equal(s.children[0].listenerCount('error'), 1)
  })
}

test('the recorded pid of a scoped dispatch is the live dispatch itself, writing past logOffset', async t => {
  const dir = tempDir(t)
  mkdirSync(join(dir, 'scripts'))
  mkdirSync(join(dir, 'bin'))
  writeFileSync(join(dir, 'scripts/kovo-dispatch.mjs'), 'console.log(`pid=${process.pid}`)\n')
  const shim = join(dir, 'bin/systemd-run')
  writeFileSync(shim, '#!/bin/sh\nwhile [ "$1" != "--" ]; do shift; done\nshift\nexec "$@"\n')
  chmodSync(shim, 0o755)
  const logFile = join(dir, 'app-x.log')
  writeFileSync(logFile, 'earlier\n')
  const says: string[] = []
  const env = { ...process.env, PATH: `${join(dir, 'bin')}:${process.env.PATH}` }
  const launch = {
    stream: 'app-x',
    repo: dir,
    args: [],
    env,
    logFile,
    say: (l: string) => void says.push(l),
  }
  const got = spawnDetachedDispatch(launch, { scopeProbe: probe('scoped') })
  assert.ok(got, says.join('\n'))
  const out = () => readFileSync(logFile, 'utf8').slice(got.logOffset)
  while (!out().endsWith('\n')) await delay(10, undefined, { signal: t.signal })
  assert.equal(out(), `pid=${got.pid}\n`)
})

const STREAM = 'app-silent'
const BRANCH = `agents/${STREAM}`

/** A failed ticket on a real branch; each launch goes through the real spawner over a fake child that is already gone. */
function sweepFixture(t: TestContext) {
  const root = tempDir(t)
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Scope fixture',
    GIT_AUTHOR_EMAIL: 'scope@example.test',
    GIT_COMMITTER_NAME: 'Scope fixture',
    GIT_COMMITTER_EMAIL: 'scope@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  const commit = (path: string) => {
    writeFileSync(join(repo, path), `${path}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', path)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(join(repo, 'src'), { recursive: true })
  git('init', '-q', '-b', 'main')
  const base = commit('src/keep.ts')
  git('checkout', '-q', '-b', BRANCH)
  const sha = commit('src/new.ts')
  git('checkout', '-q', 'main')
  const lease = { kind: 'owner', globs: ['src/**'], allowLedgers: false }
  q.enqueueBranch({ branch: BRANCH, sha, stream: STREAM, lease }, { file, env })
  const failed = { file, status: 'STATIC_COLLISION', reason: 'collision', mainSha: base }
  q.markFailed(BRANCH, sha, failed)

  const s = fakeSpawn()
  const says: string[] = []
  const sweep = () =>
    sweepOrphanRepairs({
      repo,
      intervalMs: 0,
      env,
      file,
      say: l => says.push(l),
      processTable: () => [],
      acquireClaim: () => ({ release: () => {}, handOff: spawnIt => spawnIt() }),
      kernelDiff: () => [],
      spawnDispatch: launch =>
        spawnDetachedDispatch(launch, { spawnChild: s.spawnChild, scopeProbe: probe('scoped') }),
    }).length
  const ledgerFile = join(state, 'dispatch-rejections.jsonl')
  const ledger = () =>
    (existsSync(ledgerFile) ? readFileSync(ledgerFile, 'utf8') : '')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as { reason: string; message: string })
  const ticket = () =>
    q.readQueue(file).entries.find((e: { branch: string }) => e.branch === BRANCH)
  const log = join(state, 'orphan-repairs', `${STREAM}.log`)
  const moveHead = () => {
    git('checkout', '-q', BRANCH)
    const head = commit('src/fixed.ts')
    git('checkout', '-q', 'main')
    return head
  }
  return { sweep, says, ledger, ticket, log, moveHead, sha }
}

test('a dispatch that died before output is ledgered, refunded and relaunched by the next sweep', t => {
  const f = sweepFixture(t)
  assert.equal(f.sweep(), 1, f.says.join('\n'))
  assert.equal(f.sweep(), 0, 'the reconciling sweep only refunds')
  const rows = f.ledger()
  assert.deepEqual(
    rows.map(r => [r.reason, r.message]),
    [['ORPHAN_REPAIR_FAILED', 'dispatch_died_before_output']],
  )
  assert.ok(
    f.says.includes(
      `merge-train: ORPHAN_REPAIR_FAILED branch=${BRANCH} reason=dispatch_died_before_output`,
    ),
  )
  assert.equal(f.ticket().orphanRepairSha, undefined)
  assert.equal(f.ticket().orphanRepairRounds, undefined)
  assert.equal(f.ticket().orphanRepairInfraFaults, 1)
  assert.equal(f.sweep(), 1, 'relaunched')
})

test('RETRY_BUDGET deaths before output surface the ticket exhausted once, never relaunched', t => {
  const f = sweepFixture(t)
  let launched = 0
  for (let i = 0; i < 2 * RETRY_BUDGET + 4; i++) launched += f.sweep()
  assert.equal(launched, RETRY_BUDGET)
  const reasons = f.ledger().map(r => r.reason)
  assert.equal(reasons.filter(r => r === 'ORPHAN_REPAIR_FAILED').length, RETRY_BUDGET)
  assert.equal(reasons.filter(r => r === 'ORPHAN_REPAIR_EXHAUSTED').length, 1)
  assert.equal(f.says.filter(l => l.includes('ORPHAN_REPAIR_EXHAUSTED')).length, 1)
})

test('a scope starter refused with stderr output is ledgered with its error, refunded and relaunched', t => {
  const f = sweepFixture(t)
  const refusal = 'Failed to start transient scope unit: Connection timed out'
  assert.equal(f.sweep(), 1)
  appendFileSync(f.log, `${refusal}\n`)
  assert.equal(f.sweep(), 0, 'the reconciling sweep only refunds')
  assert.deepEqual(
    f.ledger().map(r => [r.reason, r.message]),
    [['ORPHAN_REPAIR_FAILED', `dispatch_never_started ${refusal}`]],
  )
  assert.equal(f.ticket().orphanRepairSha, undefined)
  assert.equal(f.ticket().orphanRepairInfraFaults, 1)
  assert.equal(f.sweep(), 1, 'relaunched')
})

test('control: a dispatch that wrote output without moving the head stays settled and spent', t => {
  const f = sweepFixture(t)
  assert.equal(f.sweep(), 1)
  appendFileSync(f.log, '[kovo-dispatch] DAG_START nodes=1\n')
  assert.equal(f.sweep(), 0)
  assert.equal(f.sweep(), 0)
  assert.deepEqual(f.ledger(), [])
  assert.equal(f.ticket().orphanRepairSha, f.sha)
  assert.equal(f.ticket().orphanRepairDispatch, undefined)
})

test('control: a silent dispatch whose branch head moved hands that head off, charging nothing', t => {
  const f = sweepFixture(t)
  assert.equal(f.sweep(), 1)
  const head = f.moveHead()
  assert.equal(f.sweep(), 0)
  assert.deepEqual(f.ledger(), [])
  assert.equal(f.ticket().sha, head)
  assert.equal(f.ticket().state, 'queued')
})
