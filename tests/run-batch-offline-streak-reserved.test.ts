/**
 * QA 518c92719 P2: a job whose every eligible node is reserved by a blocked job ahead of it (an empty view) must end
 * its POOL_NODES_OFFLINE streak, exactly like any other partial view (pool-offline-deadline "Complete view only").
 *
 * Pool: `n1` offline, `n2` up but disk-low. Job `pinned` (nodes: n1) and job `roamer` (any node); the admission order
 * is driven by the test:
 *   1. `pinned` first: it judges n1 offline on a complete view, its streak opens;
 *   2. `roamer` first, past the deadline: roamer reserves n1 + n2, pinned's view is empty (no verdict on n1);
 *   3. `pinned` first again: a fresh complete all-offline view re-opens the streak; it must not fire at once on the
 *      stale `offlineSince` from step 1.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  POOL_NODES_OFFLINE,
  POOL_NODES_OFFLINE_DEADLINE_ENV,
} from '../scripts/lib/pool-offline-deadline.mts'

type Job = { name: string; exit: number | null }
type Board = { order<J extends { name: string }>(jobs: J[]): J[] } & Record<string, unknown>
// run-batch ships no typings.
const { createAdmissionBoard } = (await import('../scripts/lib/run-batch-admission.mjs' as string)) as {
  createAdmissionBoard(deps: object): Board
}
const { parseArgs, runBatch } = (await import('../scripts/run-batch.mjs' as string)) as {
  parseArgs(argv: string[], o: object): object
  runBatch(opts: object, deps: object): Promise<{ exitCode: number; jobs: Job[] }>
}

const GB = 1024 * 1024
const DEADLINE_MS = 600
const up = (name: string) => ({
  ...{ name, host: name, local: false, interactive: false, online: true, load1: 0, load5: 0 },
  ...{ nproc: 32, memTotalKb: 128 * GB, memAvailKb: 110 * GB, hasClaude: true, hasDocker: true },
  ...{ hasKvm: false, heavyProcs: { total: 0 }, diskAvailGb: 1, activeContainers: 0 },
  activeEphemeralContainers: 0,
})

test('run-batch: an all-reserved empty view ends the offline streak (no stale POOL_NODES_OFFLINE)', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rb-reserved-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(
    join(dir, 'pool-leases.json'),
    JSON.stringify({ version: 2, leases: [], lastPlacedAt: {} }),
  )
  const env: Record<string, string | undefined> = {
    ...process.env,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_POOL_OFF: '',
    CI: '',
    [POOL_NODES_OFFLINE_DEADLINE_ENV]: String(DEADLINE_MS),
  }
  const jobsFile = join(dir, 'jobs.json')
  writeFileSync(
    jobsFile,
    JSON.stringify([
      { name: 'roamer', kind: 'bench-scan', cmd: 'false', remoteCmd: 'true' },
      { name: 'pinned', kind: 'bench-scan', cmd: 'false', remoteCmd: 'true', nodes: ['n1'] },
    ]),
  )
  const opts = parseArgs(
    ['--pool', 'remote', '--jobs-file', jobsFile, '--log-dir', join(dir, 'logs')],
    { env },
  )
  let err = ''
  const stderr = { write: (c: string) => ((err += c), true) }
  const real = createAdmissionBoard({ env, stderr, dir: null })
  const signals = new EventEmitter()
  // Phase 1 (first round): pinned first. Phase 2 (until the deadline has passed): roamer first. Phase 3: pinned first.
  let phase2At: number | null = null
  let phase3 = false
  const order = <J extends { name: string }>(jobs: J[]): J[] => {
    const now = Date.now()
    if (phase2At === null) phase2At = now
    else if (!phase3 && now - phase2At > DEADLINE_MS * 2) {
      phase3 = true
      setTimeout(() => signals.emit('SIGTERM'), DEADLINE_MS / 3)
    }
    const pinnedFirst = phase2At === now || phase3
    const rank = (j: J) => ((j.name === 'pinned') === pinnedFirst ? 0 : 1)
    return [...real.order(jobs)].sort((a, b) => rank(a) - rank(b))
  }
  const res = await runBatch(opts, {
    env,
    stderr,
    stdout: { write: () => true },
    signalTarget: signals,
    poolPollMs: 50,
    poolNodes: [
      { name: 'n1', host: 'n1' },
      { name: 'n2', host: 'n2' },
    ],
    probePool: async () => ({ nodes: [{ name: 'n1', host: 'n1', online: false }, up('n2')] }),
    localDisabled: async () => true,
    admissionBoard: { ...real, order },
  })
  assert.ok(phase3, `the test reached its third phase:\n${err}`)
  const pinned = res.jobs.find(j => j.name === 'pinned')
  assert.doesNotMatch(err, new RegExp(`${POOL_NODES_OFFLINE} .*job=pinned`), err)
  assert.notEqual(pinned?.exit, 69, err)
  assert.equal(res.exitCode, 143)
})
