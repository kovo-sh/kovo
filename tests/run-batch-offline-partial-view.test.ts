/**
 * pmr-999046d39a30: the POOL_NODES_OFFLINE deadline must never fire on a PARTIAL view of a job's eligible nodes.
 *
 * run-batch hands admission only the eligible nodes no earlier blocked job reserved (and admission drops nodes
 * contested on the priority board), so a decision can list only the offline leftovers while another eligible node is
 * up and merely busy. Such a wait is ambiguous: the offline streak stays closed and the job keeps waiting.
 *
 *  - unit: nodesOfflineRefusal never opens a streak while an eligible node is missing from the decision.
 *  - real process: pool [node-off (ssh exit 255), node-busy (containers saturated)]; job `pinned` (nodes: node-busy)
 *    blocks first and reserves node-busy, job `roamer` (any node) then sees only node-off. Past the deadline the batch
 *    is still waiting (no POOL_NODES_OFFLINE); once node-busy clears both jobs run and the batch exits 0.
 *  - in process (QA 518c92719): a job whose every eligible node is reserved ahead of it (an EMPTY view) ends its
 *    streak too, so a later complete all-offline view restarts it instead of firing on a stale `offlineSince`.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  POOL_NODES_OFFLINE,
  POOL_NODES_OFFLINE_DEADLINE_ENV,
  nodesOfflineRefusal,
} from '../scripts/lib/pool-offline-deadline.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

test('nodesOfflineRefusal: a decision that never judged an eligible node keeps the streak closed', () => {
  const job: { name: string; kind: string; offlineSince?: number } = {
    name: 'b',
    kind: 'bench-scan',
  }
  const partial = {
    offline: ['w0'],
    rejected: [{ node: 'w0', reason: 'offline' }],
    eligible: ['w0', 'w1'],
  }
  assert.equal(nodesOfflineRefusal(job, partial, 0, 1_000), null)
  assert.equal(nodesOfflineRefusal(job, partial, 60_000, 1_000), null)
  assert.equal(job.offlineSince, undefined, 'a partial view never opens the streak')
  // Twin: every eligible node judged offline -> the deadline fires as before.
  const complete = {
    ...partial,
    rejected: [...partial.rejected, { node: 'w1', reason: 'offline' }],
    offline: ['w0', 'w1'],
  }
  assert.equal(nodesOfflineRefusal(job, complete, 0, 1_000), null)
  assert.equal(nodesOfflineRefusal(job, complete, 1_000, 1_000)?.reason, POOL_NODES_OFFLINE)
})

const GB_KB = 1024 * 1024
/** `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm heavy diskKb containers rssKb standing`. */
const probe = (containers: number) =>
  `1 1 16 ${64 * GB_KB} ${48 * GB_KB} 1 1 0 0 ${500 * GB_KB} ${containers} 0 0`

test('run-batch: a job whose other eligible node is reserved by a blocked job never hits POOL_NODES_OFFLINE', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rb-partial-')))
  roots.push(dir)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  writeFileSync(
    ssh,
    [
      '#!/bin/sh',
      'case "$*" in *node-off*) exit 255 ;; esac',
      `if [ -f "${dir}/recovered" ]; then echo "${probe(0)}"; else echo "${probe(30)}"; fi`,
      '',
    ].join('\n'),
  )
  chmodSync(ssh, 0o755)
  writeFileSync(
    join(dir, 'pool-leases.json'),
    JSON.stringify({ version: 2, leases: [], lastPlacedAt: {} }),
  )
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  Object.assign(env, {
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify([
      { name: 'node-off', host: 'node-off' },
      { name: 'node-busy', host: 'node-busy' },
    ]),
    KOVO_POOL_OFF: '',
    CI: '',
    [POOL_NODES_OFFLINE_DEADLINE_ENV]: '1000',
  })
  const jobs = join(dir, 'jobs.json')
  writeFileSync(
    jobs,
    JSON.stringify([
      { name: 'pinned', kind: 'bench-scan', cmd: 'false', remoteCmd: 'true', nodes: ['node-busy'] },
      { name: 'roamer', kind: 'bench-scan', cmd: 'false', remoteCmd: 'true' },
    ]),
  )
  const args = [
    RUN_BATCH,
    '--pool',
    'auto',
    '--pool-poll-sec',
    '1',
    '--jobs-file',
    jobs,
    '--log-dir',
    join(dir, 'logs'),
  ]
  const { child } = spawnDisposable(t, process.execPath, args, {
    cwd: dir,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const killer = setTimeout(() => child.kill('SIGKILL'), 40_000)
  let out = ''
  const watchers: Array<{ re: RegExp; resolve: () => void }> = []
  const onData = (c: Buffer) => {
    out += c
    for (const w of [...watchers]) if (w.re.test(out)) w.resolve()
  }
  child.stderr?.on('data', onData)
  child.stdout?.on('data', onData)
  let code: number | null = null
  const done = new Promise<void>(r =>
    child.on('close', c => {
      clearTimeout(killer)
      code = c
      for (const w of watchers) w.resolve()
      r()
    }),
  )
  const waitFor = (re: RegExp) =>
    re.test(out) ? Promise.resolve() : new Promise<void>(r => watchers.push({ re, resolve: r }))
  // Two re-probe rounds (2s at a 1s poll) outlast the 1s deadline the partial view would otherwise have tripped.
  await waitFor(/POOL_REPROBE job=\S+ probes=2 /)
  assert.equal(code, null, `still waiting past the deadline:\n${out}`)
  assert.doesNotMatch(out, new RegExp(POOL_NODES_OFFLINE))
  writeFileSync(join(dir, 'recovered'), '')
  await done
  assert.equal(code, 0, out)
  assert.doesNotMatch(out, new RegExp(POOL_NODES_OFFLINE))
})

/**
 * QA 518c92719 P2 (in process, admission order driven by the test): a job whose every eligible node is reserved by a blocked job ahead of it (an empty view) must end
 * its POOL_NODES_OFFLINE streak, exactly like any other partial view (pool-offline-deadline "Complete view only").
 *
 * Pool: `n1` offline, `n2` up but disk-low. Job `pinned` (nodes: n1) and job `roamer` (any node); the admission order
 * is driven by the test:
 *   1. `pinned` first: it judges n1 offline on a complete view, its streak opens;
 *   2. `roamer` first, past the deadline: roamer reserves n1 + n2, pinned's view is empty (no verdict on n1);
 *   3. `pinned` first again: a fresh complete all-offline view re-opens the streak; it must not fire at once on the
 *      stale `offlineSince` from step 1.
 */
type Job = { name: string; exit: number | null }
type Board = { order<J extends { name: string }>(jobs: J[]): J[] } & Record<string, unknown>
// run-batch ships no typings.
const { createAdmissionBoard } = (await import(
  '../scripts/lib/run-batch-admission.mjs' as string
)) as {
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

/**
 * QA 9f06c670e item 2: a placement pass that judges no job (every slot full, the in-loop max-parallel break) must end
 * that job's POOL_NODES_OFFLINE streak, exactly like the reserved-view pass above.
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
const FULL_SLOT_DEADLINE_MS = 400
const BLOCKER_SEC = 1.2 // > 2x FULL_SLOT_DEADLINE_MS: the full-slot stretch alone would trip a stale streak
const healthy = (name: string) => ({ ...up(name), diskAvailGb: 500 })

async function runPinnedBehindBlocker(t: TestContext, extraArgs: string[]) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rb-fullslot-')))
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
    [POOL_NODES_OFFLINE_DEADLINE_ENV]: String(FULL_SLOT_DEADLINE_MS),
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
  const args = [
    '--pool',
    'remote',
    '--jobs-file',
    jobsFile,
    '--log-dir',
    join(dir, 'logs'),
    ...extraArgs,
  ]
  const opts = parseArgs(args, { env })
  let err = ''
  const stderr = { write: (c: string) => ((err += c), true) }
  const real = createAdmissionBoard({ env, stderr, dir: null })
  const rank = (j: { name: string }) => (j.name === 'pinned' ? 0 : 1)
  const order = <J extends { name: string }>(jobs: J[]): J[] =>
    [...real.order(jobs)].sort((a, b) => rank(a) - rank(b))
  // n1 stays offline until blocker is done, answers ONE more offline probe after that, then comes back up.
  let offlineAfterDone = 0
  const probePool = async () => {
    if (existsSync(done) && offlineAfterDone++ > 0) return { nodes: [healthy('n1'), healthy('n2')] }
    return { nodes: [{ name: 'n1', host: 'n1', online: false }, healthy('n2')] }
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
