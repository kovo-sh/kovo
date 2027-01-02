/**
 * Per-node subsystem lock release: a finished DAG node's files are free for the next bot (a post-merge P0 fix) while
 * its wave siblings still run and stay locked. The daemon case runs the real drainer over the real DAG runner
 * (`openDagRun` + `runDag`: real meta.json and wakes); only the coding workers behind the nodes are stand-ins.
 */
// @watches-folder: the drainer wakes on changes in the run folder; without them a case times out
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { finishedStreams, readLiveDag } from '../scripts/lib/coord-backlog-drainer-live-dag.mts'
import { lockWaveItems } from '../scripts/lib/coord-backlog-drainer-subsystem-lock.mts'
import { writeFileAtomic, type BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { acquireSubsystemLock } from '../scripts/lib/subsystem-bot-lock.mts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { compileCacheEnv } from './helpers/drainer-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const STAMP = '2026-12-15T00:00:00.000Z'
const timeout = 25_000 // Hang guard, never a speed budget.
const item = (id: string, files = [`notes/${id}.md`]): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files,
  status: 'open',
  createdAt: STAMP,
  updatedAt: STAMP,
})
/** `t.after` hooks run in registration order; a LIFO scope reaps the drainer before the directory it writes to goes. */
function testScope(t: TestContext): RunScope {
  const scope = new RunScope()
  t.after(() => scope.dispose())
  return scope
}
function tempDir(t: TestContext, scope = testScope(t)) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-drainer-node-lock-'))
  scope.defer(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
/** The post-merge P0 bot asking for `file`. */
const p0Fix = (lockDir: string, file: string) =>
  acquireSubsystemLock({
    owner: 'pmr-p0',
    botKind: 'pmr-p0',
    files: [file],
    ticketId: 'pmr-fix',
    pid: process.pid,
    ttlMs: null,
    lockDir,
  })
function wave(lockDir: string, items: BacklogItem[]) {
  const queuePath = join(lockDir, 'q.json')
  const lock = lockWaveItems(items, { lockDir, queuePath, owner: 'drainer', pid: process.pid })
  assert.ok(lock.ok)
  return lock
}

test('releaseItem frees one item, is idempotent, and never drops a re-acquired lock', t => {
  const lockDir = tempDir(t)
  const lock = wave(lockDir, [item('item-a'), item('item-b')])
  assert.equal(p0Fix(lockDir, 'notes/item-a.md').ok, false)
  assert.equal(lock.releaseItem('item-a'), 2)
  assert.ok(p0Fix(lockDir, 'notes/item-a.md').ok)
  assert.equal(p0Fix(lockDir, 'notes/item-b.md').ok, false)

  // The P0 fix now holds file A: neither a repeat nor the wave-close release may take it away.
  assert.equal(lock.releaseItem('item-a'), 0)
  assert.equal(lock.releaseItem('unknown'), 0)
  lock.release()
  lock.release()
  const other = wave(lockDir, [item('item-b')])
  other.release()
  const refused = lockWaveItems([item('item-a')], {
    lockDir,
    queuePath: join(lockDir, 'q.json'),
    owner: 'drainer',
    pid: process.pid,
  })
  assert.ok(!refused.ok && refused.holder.owner === 'pmr-p0')
})

test('a later wave of the same drainer keeps an item the earlier wave already released', t => {
  const lockDir = tempDir(t)
  const first = wave(lockDir, [item('item-a'), item('item-b')])
  first.releaseItem('item-a')
  wave(lockDir, [item('item-a')])
  first.release()
  assert.equal(p0Fix(lockDir, 'notes/item-a.md').ok, false)
  assert.ok(p0Fix(lockDir, 'notes/item-b.md').ok)
})

test('a key two items share stays locked until both are released', t => {
  const lockDir = tempDir(t)
  const lock = wave(lockDir, [
    item('one', ['notes/shared-fam-1.md']),
    item('two', ['notes/shared-fam-2.md']),
  ])
  assert.equal(lock.releaseItem('one'), 1) // its file key; the family key still belongs to `two`
  assert.equal(p0Fix(lockDir, 'notes/shared-fam-1.md').ok, false)
  assert.equal(lock.releaseItem('two'), 2)
  assert.ok(p0Fix(lockDir, 'notes/shared-fam-1.md').ok)
})

test('every terminal node status finishes its stream; active, pending and unknown ones do not', t => {
  const dir = tempDir(t)
  const write = (statuses: string[]) =>
    writeFileAtomic(
      join(dir, 'run-1', 'meta.json'),
      JSON.stringify({
        version: 1,
        runId: 'run-1',
        pid: process.pid,
        repo: ROOT,
        closed: false,
        appendDeadlineTs: null,
        nodes: statuses.map(status => ({
          id: status,
          stream: status,
          status,
          lease: null,
          dependsOn: [],
        })),
      }),
    )
  const terminal = [
    'ok',
    'failed',
    'handoff_override',
    'skipped-upstream-failed',
    'skipped-aborted',
  ]
  write([...terminal, 'active', 'pending'])
  assert.deepEqual([...(finishedStreams(dir).get(process.pid) ?? [])], terminal)
  // A handoff_override sibling must not fail the tick that reads the fleet.
  assert.deepEqual(
    readLiveDag(dir).busyJobs.map(job => job.stream),
    ['active', 'pending'],
  )
  write(['ok', 'mystery'])
  assert.deepEqual([...(finishedStreams(dir).get(process.pid) ?? [])], ['ok'])
})

/** Preloaded into the drainer's children: `kovo-dispatch.mjs --dag` runs the real DAG runner over file-gated workers. */
const dispatchStandIn = (dir: string) => `
import { existsSync, readFileSync, writeSync } from 'node:fs'
if (process.argv[1]?.endsWith('/kovo-dispatch.mjs')) {
  const { runDag, formatDagSummary } = await import(${JSON.stringify(pathToFileURL(join(ROOT, 'scripts/lib/kovo-dispatch-dag.mjs')).href)})
  const { openDagRun } = await import(${JSON.stringify(pathToFileURL(join(ROOT, 'scripts/lib/kovo-dispatch-dag-inbox.mts')).href)})
  const { jobs } = JSON.parse(readFileSync(process.argv[process.argv.indexOf('--dag') + 1], 'utf8'))
  const nodes = jobs.map(job => ({ id: 'node-' + job.stream, kind: 'job', job, lease: job.lease, dependsOn: [] }))
  const { env } = process
  const live = openDagRun({ env, repo: ${JSON.stringify(ROOT)}, baseRef: 'main', waveTitle: 'w', kernelFlags: { allowKernel: false, kernelReview: false }, appendWindowSec: 0, say() {} })
  const runNode = async ({ job }) => {
    while (!existsSync(${JSON.stringify(dir)} + '/done-' + job.stream)) await new Promise(r => setTimeout(r, 20))
    return { exit: 0 }
  }
  const results = await runDag(nodes, { runNode, live, env })
  live.close()
  // The real dispatcher's summary, where a job's id is its stream.
  const byStream = new Map(nodes.map(n => [n.job.stream, results.get(n.id)]))
  writeSync(1, formatDagSummary(nodes.map(n => ({ ...n, id: n.job.stream })), byStream, 0))
  process.exit(0)
}
`

describe('real drainer process', { concurrency: 2 }, () => {
  for (const mode of [['--daemon', '--interval', '600'], ['--once']])
    test(`${mode[0]}: a done node frees its files while its sibling runs`, { timeout }, async t => {
      const scope = testScope(t)
      const dir = tempDir(t, scope)
      const bin = join(dir, 'bin')
      mkdirSync(bin)
      const GB_KB = 1024 * 1024
      const probe = `0.1 0.1 64 ${256 * GB_KB} ${240 * GB_KB} 1 1`
      writeFileSync(join(bin, 'ssh'), `#!/bin/sh\necho "${probe}"\n`, { mode: 0o700 })
      const preload = join(dir, 'dispatch-stand-in.mjs')
      writeFileSync(preload, dispatchStandIn(dir))
      const lockDir = join(dir, 'subsystem-locks')
      writeFileSync(
        join(dir, 'coord-backlog.jsonl'),
        [item('item-a'), item('item-b')].map(row => `${JSON.stringify(row)}\n`).join(''),
      )
      const { child } = spawnDisposable(
        scope,
        process.execPath,
        [join(ROOT, 'scripts/coord-backlog-drainer.mts'), ...mode, '--json'],
        {
          env: {
            ...suiteStateEnv(dir),
            ...compileCacheEnv(),
            PATH: `${bin}:${process.env.PATH}`,
            HOME: dir,
            TMPDIR: dir,
            KOVO_TMPDIR: dir,
            KOVO_SUBSYSTEM_LOCK_DIR: lockDir,
            KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
            KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
            KOVO_WARM_FARM_AUTO_PAUSE: '0',
            KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
            NODE_OPTIONS: `--import=${pathToFileURL(preload).href}`,
          },
          stdio: ['ignore', 'pipe', 'pipe'],
        },
      )
      let out = ''
      let err = ''
      child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (out += chunk))
      child.stderr?.setEncoding('utf8').on('data', (chunk: string) => (err += chunk))
      const until = async (what: string, ready: () => boolean) => {
        while (!ready()) {
          assert.ok(!t.signal.aborted && child.exitCode === null, `${what}\n${out}\n${err}`)
          await sleep(20)
        }
      }
      await until('wave dispatched', () => out.includes('"status":"dispatched"'))
      assert.equal(p0Fix(lockDir, 'notes/item-a.md').ok, false, out)
      assert.equal(p0Fix(lockDir, 'notes/item-b.md').ok, false, out)
      writeFileSync(join(dir, 'done-item-a'), '')
      await until('item-a released', () => p0Fix(lockDir, 'notes/item-a.md').ok)
      assert.equal(p0Fix(lockDir, 'notes/item-b.md').ok, false)
      assert.ok(!existsSync(join(dir, 'done-item-b')))
      writeFileSync(join(dir, 'done-item-b'), '')
      await until('item-b released', () => p0Fix(lockDir, 'notes/item-b.md').ok)
      assert.match(readFileSync(join(dir, 'coord-backlog.jsonl'), 'utf8'), /"claimed"/)
    })
})
