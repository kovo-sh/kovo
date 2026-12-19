import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { pathToFileURL } from 'node:url'

import type { FleetPaths } from '../scripts/fleet-snapshot.mts'
import { resolveFleetPaths } from '../scripts/fleet-snapshot.mts'
import { waitForQueuePreconditions } from '../scripts/lib/kovo-dispatch-lease-queue.mts'

/**
 * The radar's dispatch-log dir must be the dir kovo-dispatch.mjs's log sink writes to
 * (`createLogSink(resolveWorkerLogPath({ branch: 'kovo-dispatch', ... }))`): `$KOVO_DISPATCH_LOG_DIR`, else
 * `<state>/worker-logs`. A divergent dir reads as `radar: clear · waits 0` while jobs are parked.
 */
const REPO = join(import.meta.dirname, '..')
const SNAPSHOT = join(REPO, 'scripts', 'fleet-snapshot.mts')
interface DispatchWorkerModule {
  resolveWorkerLogPath(o: {
    worktree: string
    branch: string
    env: Record<string, string | undefined>
  }): string
}
const { resolveWorkerLogPath } = (await import(
  pathToFileURL(join(REPO, 'scripts', 'dispatch-worker.mjs')).href
)) as DispatchWorkerModule

const scratch = mkdtempSync(join(tmpdir(), 'fleet-snapshot-dlog-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

/** Where the real producer puts kovo-dispatch's transcript for `env` (kovo-dispatch.mjs openLog). */
const producerLogPath = (env: Record<string, string | undefined>) =>
  resolveWorkerLogPath({ worktree: REPO, branch: 'kovo-dispatch', env })

const kovoDispatchDir = (paths: FleetPaths) =>
  paths.dispatchLogs.find(d => d.files === 'kovo-dispatch')?.dir

test('dispatch-log dir matches resolveWorkerLogPath with and without $KOVO_DISPATCH_LOG_DIR', () => {
  const state = join(scratch, 'state-a')
  const custom = join(scratch, 'custom-logs')
  for (const env of [
    { KOVO_STATE_DIR: state },
    { KOVO_STATE_DIR: state, KOVO_DISPATCH_LOG_DIR: custom },
  ]) {
    const log = producerLogPath(env)
    assert.ok(basename(log).startsWith('kovo-dispatch-'), log)
    assert.equal(kovoDispatchDir(resolveFleetPaths({ env })), dirname(log), JSON.stringify(env))
  }
})

/** Real QUEUE_WAIT/QUEUE_WAIT_TIMEOUT lines: the lease queue parks on a live run's exclusive lease. */
async function producerQueueLines(file: string, waitedMs: number, id: string): Promise<string[]> {
  const runs = mkdtempSync(join(scratch, 'runs-'))
  const runDir = join(runs, 'r-live')
  mkdirSync(runDir)
  const node = { id: 'up', stream: 'up', status: 'active', lease: [file], exclusive: true }
  writeFileSync(
    join(runDir, 'meta.json'),
    JSON.stringify({
      version: 1,
      runId: 'r-live',
      pid: process.ppid,
      startTs: Date.now(),
      repo: scratch,
      ownerRoom: null,
      baseRef: 'HEAD',
      waveTitle: '',
      appendDeadlineTs: null,
      closed: false,
      closedTs: null,
      nodes: [{ ...node, mode: null, dependsOn: [], leaseWait: [] }],
    }),
  )
  const lines: string[] = []
  let calls = 0
  await waitForQueuePreconditions({
    registeredAt: '2000-01-01T00:00:00.000Z',
    afterBranches: [],
    waitLeases: true,
    requestedFiles: [file],
    stateDir: runs,
    repoDir: scratch,
    pollMs: 1,
    maxWaitSec: 0,
    log: l => lines.push(l),
    env: {},
    exclusive: false,
    claim: { kind: 'none' },
    landingRecords: async () => [],
    now: () => (calls++ === 0 ? 0 : waitedMs),
    nodeId: id,
  })
  return lines
}

test('fleet-snapshot CLI reads queue waits from $KOVO_DISPATCH_LOG_DIR without --state-dir', async () => {
  const state = join(scratch, 'state-b')
  mkdirSync(state)
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (!k.startsWith('KOVO_') && !k.startsWith('GIT_') && v !== undefined) env[k] = v
  env.GIT_CEILING_DIRECTORIES = realpathSync(tmpdir())
  env.KOVO_STATE_DIR = state
  env.KOVO_DISPATCH_LOG_DIR = join(scratch, 'dispatch-transcripts')
  const log = producerLogPath(env)
  mkdirSync(dirname(log), { recursive: true })
  const lines = [
    ...(await producerQueueLines('src/hub.ts', 8 * 60_000, 'a')),
    ...(await producerQueueLines('src/hub.ts', 8 * 60_000, 'b')),
  ]
  writeFileSync(log, `${lines.join('\n')}\n`)
  const r = spawnSync(process.execPath, [SNAPSHOT, '--json', '--repo', scratch], {
    encoding: 'utf8',
    env,
    timeout: 10_000,
  })
  assert.equal(r.status, 0, r.stderr)
  const snap = JSON.parse(r.stdout)
  assert.equal(snap.radar?.waits?.episodes, 2, r.stdout)
})
