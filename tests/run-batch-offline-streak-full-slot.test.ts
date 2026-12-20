/**
 * QA 9f06c670e item 2: a placement pass that judges no job (every slot full, the in-loop max-parallel break) must end
 * that job's POOL_NODES_OFFLINE streak, exactly like the reserved-view pass (run-batch-offline-partial-view.test.ts).
 *
 * Pool: `n1` offline, `n2` up. Job `pinned` (nodes: n1) is ordered first, job `blocker` (nodes: n2) runs a command
 * that outlives the deadline. `--max-parallel 1`:
 *   1. pinned judges n1 offline (its streak opens), blocker takes the one slot;
 *   2. every pass while blocker runs returns on the full slot: pinned is never judged, its streak must end;
 *   3. blocker exits; pinned's next all-offline view reopens the streak instead of firing on the stale
 *      `offlineSince`, then n1 comes back and pinned runs (exit 0).
 * Clean twin: no `--max-parallel`, so pinned is judged offline on every pass while blocker runs and still fails with
 * POOL_NODES_OFFLINE (exit 69).
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { existsSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { POOL_NODES_OFFLINE, POOL_NODES_OFFLINE_DEADLINE_ENV } from '../scripts/lib/pool-offline-deadline.mts'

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
const DEADLINE_MS = 400
const BLOCKER_SEC = 1.2 // > 2x the deadline: the full-slot stretch alone would trip a stale streak
const up = (name: string) => ({
  ...{ name, host: name, local: false, interactive: false, online: true, load1: 0, load5: 0 },
  ...{ nproc: 32, memTotalKb: 128 * GB, memAvailKb: 110 * GB, hasClaude: true, hasDocker: true },
  ...{ hasKvm: false, heavyProcs: { total: 0 }, diskAvailGb: 500, activeContainers: 0 },
  activeEphemeralContainers: 0,
})

async function runPinnedBehindBlocker(t: TestContext, extraArgs: string[]) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rb-fullslot-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'pool-leases.json'), JSON.stringify({ version: 2, leases: [], lastPlacedAt: {} }))
  const env: Record<string, string | undefined> = {
    ...process.env,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_POOL_OFF: '',
    CI: '',
    [POOL_NODES_OFFLINE_DEADLINE_ENV]: String(DEADLINE_MS),
  }
  const done = join(dir, 'blocker-done')
  const jobsFile = join(dir, 'jobs.json')
  writeFileSync(
    jobsFile,
    JSON.stringify([
      { name: 'pinned', kind: 'bench-scan', cmd: 'false', remoteCmd: 'true', nodes: ['n1'] },
      {
        ...{ name: 'blocker', kind: 'bench-scan', cmd: 'false', nodes: ['n2'] },
        remoteCmd: `sleep ${BLOCKER_SEC} && touch '${done}'`,
      },
    ]),
  )
  const args = ['--pool', 'remote', '--jobs-file', jobsFile, '--log-dir', join(dir, 'logs'), ...extraArgs]
  const opts = parseArgs(args, { env })
  let err = ''
  const stderr = { write: (c: string) => ((err += c), true) }
  const real = createAdmissionBoard({ env, stderr, dir: null })
  const rank = (j: { name: string }) => (j.name === 'pinned' ? 0 : 1)
  const order = <J extends { name: string }>(jobs: J[]): J[] => [...real.order(jobs)].sort((a, b) => rank(a) - rank(b))
  // n1 stays offline until blocker is done, answers ONE more offline probe after that, then comes back up.
  let offlineAfterDone = 0
  const probePool = async () => {
    if (existsSync(done) && offlineAfterDone++ > 0) return { nodes: [up('n1'), up('n2')] }
    return { nodes: [{ name: 'n1', host: 'n1', online: false }, up('n2')] }
  }
  const res = await runBatch(opts, {
    env,
    stderr,
    stdout: { write: () => true },
    signalTarget: new EventEmitter(),
    poolPollMs: 50,
    poolNodes: [
      { name: 'n1', host: 'n1' },
      { name: 'n2', host: 'n2' },
    ],
    probePool,
    localDisabled: async () => true,
    admissionBoard: { ...real, order },
  })
  return { res, err, pinned: res.jobs.find(j => j.name === 'pinned') }
}

test('run-batch: full-slot passes end the offline streak (a later offline result never fires on it)', async t => {
  const { res, err, pinned } = await runPinnedBehindBlocker(t, ['--max-parallel', '1'])
  assert.doesNotMatch(err, new RegExp(`${POOL_NODES_OFFLINE} .*job=pinned`), err)
  assert.equal(pinned?.exit, 0, err)
  assert.equal(res.exitCode, 0, err)
})

test('run-batch twin: continuous all-offline views past the deadline still fail with POOL_NODES_OFFLINE', async t => {
  const { err, pinned } = await runPinnedBehindBlocker(t, [])
  assert.match(err, new RegExp(`${POOL_NODES_OFFLINE} .*job=pinned`), err)
  assert.equal(pinned?.exit, 69, err)
})
