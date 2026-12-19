/**
 * QA bug hunt 6ade5bfd5 (p2): the dispatch queue's `stale_tip` reap (kovo-dispatch-lease-queue.mts) admitted an
 * after-branch at once when the stream's last claim holder was dead, even while a re-dispatch of that same stream sat
 * parked in `awaitDispatchQueue` (before `claimStreamJobs`: no stream claim, no DAG node). A queued re-dispatch
 * (queue-parked-redispatch.mts) now counts as live work: the park holds; once that dispatcher is gone its entry is
 * pruned and the dead-holder reap proceeds. Real git repo + temp KOVO_STATE_DIR; the parked re-dispatch is a real
 * child process running the real `awaitDispatchQueue` against a branch that never lands.
 */
import { describe, it, after, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { type ChildProcess, execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { waitForQueuePreconditions } from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { repairClaimPath } from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { dagRunsDir } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import { registerParkedRedispatch } from '../scripts/lib/queue-parked-redispatch.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const LEASE_QUEUE = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '../scripts/lib/kovo-dispatch-lease-queue.mts',
)
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const deadPid = () => spawnSync(process.execPath, ['-e', '0']).pid!
const count = (lines: string[], re: RegExp) => lines.filter(l => re.test(l)).length

/** main + `agents/up` merged into main; the stream's last recorded claim holder is dead. */
function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-queued-redispatch-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  git('switch', '-q', '-c', 'agents/up')
  writeFileSync(join(repo, 'up.txt'), 'up\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'work up')
  git('switch', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/up (merge batch)', 'agents/up')
  const state = join(root, 'state')
  const env: Record<string, string> = {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    HOME: root,
  }
  const lock = repairClaimPath('up', env)
  mkdirSync(dirname(lock), { recursive: true })
  writeFileSync(`${lock}.holder`, `pid=${deadPid()}\n`)
  return { repo, env, runs: dagRunsDir(env) }
}
type Fx = ReturnType<typeof fixture>

/** A wait registered AFTER the landing: `up` is `stale_tip` for it. */
const opts = (fx: Fx, lines: string[], over: Record<string, unknown> = {}) => ({
  registeredAt: new Date(Date.now() + 3_600_000).toISOString(),
  afterBranches: ['up'],
  waitLeases: false,
  requestedFiles: [] as string[],
  stateDir: fx.runs,
  repoDir: fx.repo,
  pollMs: 20,
  maxWaitSec: 1,
  log: (l: string) => lines.push(l),
  exclusive: false,
  claim: { kind: 'none' } as const,
  landingRecords: async () => [],
  env: fx.env,
  ...over,
})

/** A real dispatcher process parked in `awaitDispatchQueue` for stream `up` (its own after-branch never lands). */
async function parkedRedispatch(t: TestContext, fx: Fx): Promise<ChildProcess> {
  const script = [
    `const { awaitDispatchQueue } = await import(${JSON.stringify(LEASE_QUEUE)})`,
    `const ctx = { repoDir: ${JSON.stringify(fx.repo)}, stateDir: ${JSON.stringify(fx.runs)}, say: l => console.error(l) }`,
    `const o = { jobs: [{ stream: 'agents/up' }], afterBranches: ['never-lands'], queuePollMs: 20, queueMaxWaitSec: 60 }`,
    'process.exitCode = await awaitDispatchQueue(o, ctx)',
  ].join('\n')
  const { child } = spawnDisposable(t, process.execPath, ['--input-type=module', '-e', script], {
    env: { ...process.env, ...fx.env },
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  let stderr = ''
  child.stderr!.on('data', (c: Buffer) => (stderr += c))
  const entry = join(fx.runs, '.queue-parked', `${child.pid}.json`)
  const until = Date.now() + 4_000
  while (!(existsSync(entry) && /QUEUE_WAIT /.test(stderr))) {
    if (child.exitCode !== null || Date.now() > until)
      assert.fail(`the re-dispatch never parked (exit=${child.exitCode}): ${stderr}`)
    await new Promise(r => setTimeout(r, 20))
  }
  return child
}

describe('stale_tip reap vs a queued re-dispatch of the same stream', () => {
  it('a live parked re-dispatch keeps the park; once it is gone the dead-holder reap admits the branch', async t => {
    const fx = fixture()
    const child = await parkedRedispatch(t, fx)
    const lines: string[] = []
    const held = await waitForQueuePreconditions(opts(fx, lines))
    assert.equal(held.ok, false, lines.join('\n'))
    assert.match(
      lines.join('\n'),
      new RegExp(
        `QUEUE_WAIT_TIMEOUT .*branch:up\\(stale_tip:queued-redispatch:pid=${child.pid}\\)`,
      ),
    )
    assert.equal(count(lines, /QUEUE_LOCK_REAPED/), 0, 'never reaped past a queued re-dispatch')

    const exited = new Promise(r => child.once('exit', r))
    child.kill('SIGKILL')
    await exited
    const after: string[] = []
    const r = await waitForQueuePreconditions(opts(fx, after))
    assert.equal(r.ok, true, after.join('\n'))
    assert.equal(
      count(after, /QUEUE_LOCK_REAPED reason=stale_tip branch=up .*basis=dead-holder/),
      1,
    )
    assert.deepEqual(readdirSync(join(fx.runs, '.queue-parked')), [], 'the dead entry is pruned')
  })

  it("the waiter's own parked entry never holds its own after-branch", async () => {
    const fx = fixture()
    const own = registerParkedRedispatch(fx.runs, {
      pid: process.pid,
      streams: ['up'],
      waitsOn: ['up'],
      parkedAt: Date.now(),
    })
    try {
      const lines: string[] = []
      const r = await waitForQueuePreconditions(opts(fx, lines))
      assert.equal(r.ok, true, lines.join('\n'))
      assert.equal(count(lines, /QUEUE_LOCK_REAPED .*basis=dead-holder/), 1)
    } finally {
      own.release()
    }
  })

  it('a parked re-dispatch of another stream does not hold the reap', async () => {
    const fx = fixture()
    const other = registerParkedRedispatch(fx.runs, {
      pid: process.ppid,
      streams: ['agents/down'],
      waitsOn: [],
      parkedAt: Date.now(),
    })
    try {
      const lines: string[] = []
      const r = await waitForQueuePreconditions(opts(fx, lines))
      assert.equal(r.ok, true, lines.join('\n'))
    } finally {
      other.release()
    }
  })
})
