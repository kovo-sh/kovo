/**
 * The three record-PID readers outside the dag-run inbox judge liveness boot-safely: a `meta.json` or
 * `worker-registry.json` row whose PID is now a different (live) process reads dead; the matching identity reads live.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { liveDagLeases } from '../scripts/action-pack-to-dag.mts'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { dagRunsDir } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'

const pulseUrl = pathToFileURL(
  join(import.meta.dirname, '..', 'scripts', 'lib', 'pulse-cluster.mjs'),
).href
const { computeLeaseLiveness, computeUnderutilizedAlert } = await import(pulseUrl)

const onLinux = { skip: process.platform !== 'linux' && 'needs /proc start times' }
const live = bootIdentity(process.pid)
const recycled = { ...live, pidStart: '1' } // this PID, recorded for a process that started at another tick

test('liveDagLeases skips a dag run whose recorded PID was recycled', onLinux, t => {
  const state = mkdtempSync(join(tmpdir(), 'pid-read-side-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const env = { ...process.env, KOVO_STATE_DIR: state }
  const node = { id: 'a', stream: 's', status: 'active', lease: ['x.ts'], dependsOn: [] }
  for (const [runId, owner] of [
    ['run-live', live],
    ['run-recycled', recycled],
  ] as const) {
    const dir = join(dagRunsDir(env), runId)
    mkdirSync(dir, { recursive: true })
    const meta = {
      version: 1,
      runId,
      pid: process.pid,
      owner,
      repo: '/repo',
      ownerRoom: null,
      closed: false,
    }
    writeFileSync(
      join(dir, 'meta.json'),
      JSON.stringify({ ...meta, appendDeadlineTs: null, nodes: [node] }),
    )
  }
  const warns: string[] = []
  const leases = liveDagLeases({ env, mainRepo: '/repo', warn: s => warns.push(s) })
  assert.deepEqual(warns, [])
  assert.deepEqual(
    leases.map(l => l.runId),
    ['run-live'],
  )
})

test(
  'computeLeaseLiveness counts only worker rows still owned by the recorded process',
  onLinux,
  t => {
    const state = mkdtempSync(join(tmpdir(), 'pid-read-side-'))
    t.after(() => rmSync(state, { recursive: true, force: true }))
    const nowMs = Date.now()
    writeFileSync(
      join(state, 'autonomous-lease.json'),
      JSON.stringify({ untilIso: new Date(nowMs + 3.6e6).toISOString() }),
    )
    const row = (owner: unknown) => ({ status: 'running', pid: process.pid, owner })
    const workers = { live: row(live), recycled: row(recycled), legacy: row(undefined) }
    writeFileSync(join(state, 'worker-registry.json'), JSON.stringify({ workers }))
    const out = computeLeaseLiveness({ stateDir: state, nowMs })
    assert.equal(out.state, 'active')
    assert.equal(
      out.activeWorkers,
      2,
      'live + pre-boot-id row (PID probe) count; the recycled row does not',
    )
  },
)

test('CLUSTER_UNDERUTILIZED suggests the Proof-GT replay, not the retired --no-llm sweep', () => {
  const node = { online: true, interactive: false, hasDocker: false, effectiveHeadroom: 90 }
  const nodes = [
    { ...node, name: 'node-a' },
    { ...node, name: 'node-b' },
  ]
  const alert = computeUnderutilizedAlert(nodes, { headlessJobs: 0 })
  assert.ok(alert, 'two idle headless nodes with no jobs must raise the alert')
  assert.match(alert.line, /^ACTION CLUSTER_UNDERUTILIZED: /)
  assert.ok(alert.line.includes('node scripts/proof-gt-replay.mts --fail-on-fp'))
  assert.doesNotMatch(alert.line, /--no-llm|idle Docker nodes/)
})
