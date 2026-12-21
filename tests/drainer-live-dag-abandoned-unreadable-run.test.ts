/**
 * QA bug-hunt d73a24064 item 1: the drainer's live-DAG read judges an unreadable DAG-run folder (no meta.json, or a
 * garbled one) by the writer it records, like `scanLiveDagRuns` / `pruneStaleDagRuns`: a dead writer is skipped as
 * abandoned (so `readDrainerFleet` keeps admitting), a live or unjudgeable writer keeps failing closed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { readLiveDag } from '../scripts/lib/coord-backlog-drainer-live-dag.mts'

const LINUX = existsSync('/proc/sys/kernel/random/boot_id')
const onLinux = { skip: LINUX ? false : 'needs /proc boot_id + pid start times' }

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-drainer-live-dag-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The `node --test` runner that spawned this file: alive throughout. */
const livePid = (): number => {
  assert.ok(process.ppid > 1)
  return process.ppid
}

let gone: number | undefined
const deadPid = (): number => {
  gone ??= Number(
    spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], {
      encoding: 'utf8',
    }).stdout.trim(),
  )
  return gone
}

const runId = (pid: number, nonce: string) => `20261221T120000-${pid}-${nonce}`

/** A readable, live run with one active job. */
function liveRun(runs: string): string {
  const pid = livePid()
  const id = runId(pid, 'aa')
  mkdirSync(join(runs, id))
  const node = {
    id: 'n1',
    status: 'active',
    stream: 'live-stream',
    lease: ['src/a.ts'],
    dependsOn: [],
  }
  const meta = { version: 1, runId: id, pid, owner: bootIdentity(pid), repo: '/r', closed: false }
  writeFileSync(
    join(runs, id, 'meta.json'),
    JSON.stringify({ ...meta, appendDeadlineTs: null, nodes: [node] }),
  )
  return id
}

test('an abandoned run folder with no meta.json is skipped, not thrown on', onLinux, t => {
  const runs = tmp(t)
  liveRun(runs)
  const dead = runId(deadPid(), 'bb')
  mkdirSync(join(runs, dead))
  assert.deepEqual(
    readLiveDag(runs).busyJobs.map(j => j.stream),
    ['live-stream'],
  )
  assert.ok(
    existsSync(join(runs, dead)),
    'the read path never removes a folder (the dispatcher prune does)',
  )
})

test(
  'an abandoned run folder with a garbled meta.json naming a dead owner is skipped',
  onLinux,
  t => {
    const runs = tmp(t)
    liveRun(runs)
    const pid = deadPid()
    const dead = runId(livePid(), 'cc') // run-id PID alive: the recorded owner decides
    mkdirSync(join(runs, dead))
    writeFileSync(
      join(runs, dead, 'meta.json'),
      JSON.stringify({ pid, owner: bootIdentity(livePid()) }),
    )
    assert.deepEqual(
      readLiveDag(runs).busyJobs.map(j => j.stream),
      ['live-stream'],
    )
  },
)

test('an unreadable run folder whose writer may be live fails closed', onLinux, t => {
  const runs = tmp(t)
  const noMeta = runId(livePid(), 'dd')
  mkdirSync(join(runs, noMeta))
  assert.throws(() => readLiveDag(runs), /no meta\.json \(owner=run-id\)/)
  rmSync(join(runs, noMeta), { recursive: true })

  const garbled = runId(deadPid(), 'ee')
  mkdirSync(join(runs, garbled))
  const pid = livePid()
  writeFileSync(join(runs, garbled, 'meta.json'), JSON.stringify({ pid, owner: bootIdentity(pid) }))
  assert.throws(() => readLiveDag(runs), /owner=meta\.json/)
})

test(
  'an unreadable folder not named like a run id cannot be judged and fails closed',
  onLinux,
  t => {
    const runs = tmp(t)
    mkdirSync(join(runs, 'not-a-run-id'))
    assert.throws(() => readLiveDag(runs), /owner=foreign-name/)
  },
)
