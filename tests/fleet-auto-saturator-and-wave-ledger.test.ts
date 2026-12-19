/**
 * Fleet auto-saturator (META-AND-BL-COACHING: a): the drainer's 3-lane feeder (approved wave-ledger jobs, approved
 * backlog tracks, local `sol-fast` offload of mechanical debt) with merge-failure-class rows ranked last, wave-ledger
 * dependency promotion and launch claims, the env-registered saturator targets, and the real drainer CLI pausing on
 * red-lock / train depth above the target while launching an approved wave registered through the real ledger CLI.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { saturatorTargets } from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import { planWave, publishAndClaim } from '../scripts/lib/coord-backlog-drainer.mts'
import { generatedBrief, readBacklog, writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { queuePath } from '../scripts/lib/merge-train-queue.mjs'
import {
  approveWave,
  emptyLedger,
  launchableJobs,
  loadLedger,
  markLaunched,
  parseLedger,
  registerWave,
  saveLedger,
  type StreamLookup,
  type WaveLaunchJob,
} from '../scripts/wave-ledger.mts'
import { drainInProcess } from './helpers/fleet-check-deps.ts'

const ROOT = join(import.meta.dirname, '..')
const LEDGER_CLI = join(ROOT, 'scripts/wave-ledger.mts')
const T0 = '2026-12-14T00:00:00.000Z'
const NOW = Date.parse('2026-12-14T00:00:00.000Z')
const SHA = 'c'.repeat(40)
const GB_KB = 1024 * 1024

const item = (id: string, options: Partial<BacklogItem> = {}): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'c60',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: T0,
  updatedAt: T0,
  ...options,
})
const mergeFailure = (id: string, files: string[]) =>
  item(id, {
    source: 'merge-train',
    track: 'infra',
    priority: 'p0',
    ref: `merge-train-failure-class:${id}`,
    files,
  })
const probed = (name: string, fields: Record<string, unknown> = {}) => ({
  name,
  host: name,
  online: true,
  local: false,
  interactive: false,
  hasClaude: true,
  hasDocker: true,
  load1: 0.5,
  load5: 0.5,
  nproc: 16,
  memTotalKb: 64 * GB_KB,
  memAvailKb: 56 * GB_KB,
  ...fields,
})
const local = probed('local', { local: true, interactive: true, hasCodex: true, nproc: 8 })
const remote = probed('kovo-worker-1')
const saturated = probed('kovo-worker-1', { load1: 16, load5: 16, memAvailKb: 4 * GB_KB })
const idleFleet = {
  red: false,
  trainStall: { stalled: false, reasons: [] },
  liveWip: 0,
  busyJobs: [],
  starting: [],
  unleased: [],
  pool: { leases: [], lastPlacedAt: {}, gateDemand: null },
  p0Streams: [],
  sprintLock: { kind: 'inactive' as const },
  subsystemLocks: {
    lockDir: '/nonexistent/subsystem-locks',
    queuePath: '/nonexistent/q.json',
    owner: 'coord-backlog-drainer',
    pid: process.pid,
  },
}

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A lint-clean brief on disk for a wave stream (the backlog's own generated brief shape). */
function writeBrief(dir: string, stream: string, files: string[]): string {
  const path = join(dir, `${stream}.md`)
  writeFileSync(path, generatedBrief(item(stream, { files })))
  return path
}
const job = (brief: string, lease: string[], fields: Partial<WaveLaunchJob> = {}) =>
  ({ brief, lease, model: 'opus', allowKernel: false, ...fields }) as WaveLaunchJob

const plannedWave = async (...args: Parameters<typeof planWave>) => {
  const decision = await planWave(...args)
  assert.equal(decision.status, 'planned', JSON.stringify(decision))
  return decision.wave
}
const routes = (wave: Awaited<ReturnType<typeof plannedWave>>) =>
  wave.manifest.jobs.map((row, index) => [
    row.stream,
    wave.lanes[index],
    row.model,
    wave.placements[index]!.node,
  ])

test('3-lane feeder: wave job, backlog, local sol-fast offload, then merge-failure rows last', async t => {
  const dir = tempDir(t, 'fleet-sat-lanes-')
  const ready = [
    {
      wave: 'w-a',
      stream: 'wave-stream',
      approvedAt: T0,
      job: job(writeBrief(dir, 'wave-stream', ['notes/wave.md']), ['notes/wave.md']),
    },
  ]
  const rows = [
    mergeFailure('noisy-failure', ['notes/noise.md']),
    item('slow-test-src', { track: 'slow-test', priority: 'p0', files: ['src/server/x.ts'] }),
    item('c60-real', { priority: 'p2' }),
  ]
  const config = {
    maxWip: Infinity,
    repoDir: ROOT,
    stateDir: join(dir, 'state'),
    probe: async () => [remote, local],
    now: NOW,
    waveFeed: { ledgerPath: join(dir, 'wave-ledger.json'), ready },
  }
  const wave = await plannedWave(rows, idleFleet, config)
  assert.deepEqual(routes(wave), [
    ['wave-stream', 'wave', 'opus', 'kovo-worker-1'],
    ['c60-real', 'backlog', 'opus', 'kovo-worker-1'],
    // Lane 3 offloads even a src/ debt item to idle local Codex while remotes stay on Opus streams.
    ['slow-test-src', 'offload', 'sol-fast', 'local'],
    ['noisy-failure', 'deferred', 'sol-fast', 'local'],
  ])
  assert.deepEqual(wave.launches, { ledgerPath: config.waveFeed.ledgerPath, claims: ready })

  // Saturated remotes: only the local offload lane still admits; a kernel-leased debt item never goes local.
  const kernelDebt = item('adt-kernel', { track: 'adt-debt', files: ['src/server/kernel/y.ts'] })
  const offload = await plannedWave([...rows, kernelDebt], idleFleet, {
    ...config,
    probe: async () => [saturated, local],
  })
  assert.deepEqual(routes(offload), [
    ['slow-test-src', 'offload', 'sol-fast', 'local'],
    ['noisy-failure', 'deferred', 'sol-fast', 'local'],
  ])
  assert.equal(offload.launches, null)
})

test('merge-failure-class rows never displace real work: overlapping rows drop, disjoint rows rank last', async t => {
  const dir = tempDir(t, 'fleet-sat-mfc-')
  const config = {
    maxWip: Infinity,
    repoDir: ROOT,
    stateDir: dir,
    probe: async () => [remote, local],
    now: NOW,
  }
  const shared = ['scripts/shared-tool.mts']
  const real = item('infra-real', { track: 'infra', priority: 'p3', files: shared })
  const overlapping = await plannedWave(
    [mergeFailure('mfc-overlap', shared), real],
    idleFleet,
    config,
  )
  assert.deepEqual(
    overlapping.items.map(row => row.id),
    ['infra-real'],
  )
  // Only after real work is placed does the next free slot take a disjoint failure row (here: the ceiling of 1).
  const ceiling = await plannedWave(
    [mergeFailure('mfc-disjoint', ['notes/other.md']), real],
    idleFleet,
    { ...config, maxWip: 1 },
  )
  assert.deepEqual(
    ceiling.items.map(row => row.id),
    ['infra-real'],
  )
})

test('kernel stream target: disjoint kernel items beyond KOVO_DRAINER_KERNEL_CONCURRENCY wait', async t => {
  const dir = tempDir(t, 'fleet-sat-kernel-')
  const rows = [
    item('kernel-a', { files: ['src/server/kernel/a.ts'] }),
    item('kernel-b', { files: ['src/server/kernel/b.ts'] }),
    item('plain', { files: ['notes/plain.md'] }),
  ]
  const base = { maxWip: Infinity, repoDir: ROOT, stateDir: dir, probe: async () => [remote] }
  const one = await plannedWave(rows, idleFleet, { ...base, now: NOW, kernelStreams: 1 })
  assert.deepEqual(
    one.items.map(row => row.id),
    ['kernel-a', 'plain'],
  )
  // A live kernel-leased job already holds the one kernel stream.
  const busy = {
    ...idleFleet,
    busyJobs: [{ pid: 1, stream: 'x', lease: ['src/server/kernel/z.ts'] }],
  }
  const none = await plannedWave(rows, busy, { ...base, now: NOW, kernelStreams: 1 })
  assert.deepEqual(
    none.items.map(row => row.id),
    ['plain'],
  )
})

test('wave-ledger promotion: deps gate launch, unapproved waves never launch, claims are exclusive', t => {
  const dir = tempDir(t, 'fleet-sat-ledger-')
  const landed: Record<string, string> = {}
  const lookup: StreamLookup = stream =>
    landed[stream]
      ? { stream, landed: true, sha: landed[stream], via: 'merge' }
      : { stream, landed: false }
  let ledger = emptyLedger()
  ledger = registerWave(ledger, { wave: 'base', room: 'r', streams: ['b1'] }, T0)
  ledger = registerWave(ledger, { wave: 'next', room: 'r', streams: ['n1', 'n2'] }, T0)
  ledger = registerWave(ledger, { wave: 'council', room: 'r', streams: ['c1'] }, T0)
  const jobs = { n1: job('n1.md', ['notes/n1.md']), n2: job('n2.md', ['notes/n2.md']) }
  ledger = approveWave(ledger, 'next', { deps: ['base'], jobs }, 'operator', T0)
  // Approving a plan that does not cover exactly the wave's streams is refused.
  assert.throws(
    () => approveWave(ledger, 'next', { deps: [], jobs: { n1: jobs.n1 } }, 'operator', T0),
    /WAVE_LEDGER_BAD_PLAN/,
  )

  assert.deepEqual(launchableJobs(ledger, lookup), {
    ready: [],
    held: [{ wave: 'next', reason: 'deps-pending', deps: ['base'] }],
  })
  landed.b1 = SHA
  landed.n2 = SHA // Already landed elsewhere: never relaunched.
  const { ready, held } = launchableJobs(ledger, lookup)
  assert.deepEqual(held, [])
  assert.deepEqual(
    ready.map(r => [r.wave, r.stream]),
    [['next', 'n1']],
  )

  const path = join(dir, 'wave-ledger.json')
  saveLedger(path, markLaunched(ledger, ready, T0))
  const reloaded = loadLedger(path)
  assert.deepEqual(reloaded.waves.next.launch?.launched, { n1: T0 })
  assert.deepEqual(launchableJobs(reloaded, lookup).ready, [])
  assert.throws(() => markLaunched(reloaded, ready, T0), /WAVE_LEDGER_LAUNCH_STALE/)
  // A re-approved plan voids claims read from the old one.
  const reapproved = approveWave(reloaded, 'next', { deps: ['base'], jobs }, 'operator', T0 + 'x')
  assert.throws(
    () => markLaunched(reapproved, [{ ...ready[0]!, stream: 'n2' }], T0),
    /WAVE_LEDGER_LAUNCH_STALE/,
  )

  // Legacy ledgers (no `launch`) parse as bookkeeping-only waves; a malformed plan fails closed.
  const legacy = structuredClone(emptyLedger()) as { version: 1; waves: Record<string, object> }
  const { launch: _launch, ...entry } = ledger.waves.council
  legacy.waves.council = entry
  assert.equal(parseLedger(JSON.stringify(legacy), 'legacy').waves.council.launch, null)
  const bad = structuredClone(ledger)
  bad.waves.next.launch!.jobs.n1 = { ...jobs.n1, model: 'sol-fast', allowKernel: true } as never
  assert.throws(() => parseLedger(JSON.stringify(bad), 'bad'), /WAVE_LEDGER_MALFORMED/)
})

test('saturator targets: no default WIP ceiling, kernel 6 by default; overrides validate', () => {
  assert.deepEqual(saturatorTargets({}), { maxWip: Infinity, kernelStreams: 6 })
  const env = { KOVO_DRAINER_MAX_WIP: '20', KOVO_DRAINER_KERNEL_CONCURRENCY: '0' }
  assert.deepEqual(saturatorTargets(env), { maxWip: 20, kernelStreams: 0 })
  assert.throws(() => saturatorTargets({ KOVO_DRAINER_MAX_WIP: '0' }), /integer >= 1/)
  assert.throws(() => saturatorTargets({ KOVO_DRAINER_KERNEL_CONCURRENCY: '-1' }), /integer >= 0/)
  // C89 h2: the retired static cages fail loudly instead of silently uncapping a stale operator override.
  for (const name of [
    'KOVO_DRAINER_TARGET_ACTIVE_FLOOR',
    'KOVO_DRAINER_TARGET_ACTIVE_CEILING',
    'KOVO_DRAINER_TRAIN_DEPTH',
  ])
    assert.throws(() => saturatorTargets({ [name]: '4' }), new RegExp(`${name} retired`))
})

// ---------------------------------------------------------------------------------------------------------------
// Drainer passes in-process (runDrainerCli) + the real wave-ledger CLI (fixed healthy probes; no ssh, no Docker)
// ---------------------------------------------------------------------------------------------------------------

function cliFixture(t: TestContext) {
  const dir = tempDir(t, 'fleet-sat-cli-')
  const probe = `0.1 0.1 16 ${64 * GB_KB} ${56 * GB_KB} 1 1`
  const env = {
    ...suiteStateEnv(dir),
    PATH: process.env.PATH,
    HOME: dir,
    TMPDIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'fleet-sat-fixture' }]),
    KOVO_POOL_PROBE_FIXTURE: JSON.stringify({ local: probe, 'kovo-worker-1': probe }),
    // Fixture wave streams never exist on this repo's HEAD, so they resolve as unlanded.
    KOVO_WAVE_LEDGER_MAIN_REF: 'HEAD',
  }
  const backlog = join(dir, 'coord-backlog.jsonl')
  writeFileAtomic(backlog, `${JSON.stringify(item('c60-cli'))}\n`)
  const run = (script: string, args: string[], extra: Record<string, string> = {}) =>
    spawnSync(process.execPath, [script, ...args], { env: { ...env, ...extra }, encoding: 'utf8' })
  const drain = async (extra: Record<string, string> = {}, ...args: string[]) => {
    const r = await drainInProcess({ ...env, ...extra }, ['--once', '--json', ...args])
    assert.equal(r.status, 0, r.stderr)
    return r.stdout
      .trim()
      .split('\n')
      .map(line => JSON.parse(line))
  }
  const queue = (depth: number) =>
    writeFileAtomic(
      queuePath(env),
      JSON.stringify({
        schema: 'kovo.merge-train-queue/v1',
        entries: Array.from({ length: depth }, (_, n) => ({
          sha: `${'e'.repeat(39)}${n}`,
          branch: `agents/t${n}`,
          state: 'queued',
          enqueuedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        })),
      }),
    )
  return { dir, env, backlog, run, drain, queue }
}

test('real CLI: an approved wave (real ledger CLI) launches first under the operator ceiling', async t => {
  const fx = cliFixture(t)
  const stream = 'fleet-sat-fixture-wave-stream'
  const brief = writeBrief(fx.dir, stream, ['notes/fleet-sat-wave.md'])
  const register = fx.run(LEDGER_CLI, [
    'register',
    '--wave',
    'w-cli',
    '--room',
    'r',
    '--streams',
    stream,
  ])
  assert.equal(register.status, 0, register.stderr)
  // Registered but unapproved: never launched; the backlog item plans instead.
  const [unapproved] = await fx.drain({}, '--dry-run')
  assert.deepEqual(unapproved.ids, ['c60-cli'])

  const plan = join(fx.dir, 'plan.json')
  const lease = ['notes/fleet-sat-wave.md']
  writeFileSync(plan, JSON.stringify({ deps: [], jobs: { [stream]: job(brief, lease) } }))
  const approve = fx.run(LEDGER_CLI, ['approve', '--wave', 'w-cli', '--plan', plan, '--by', 'op'])
  assert.equal(approve.status, 0, approve.stderr)
  assert.match(approve.stdout, /^WAVE_APPROVED w-cli by=op deps=- jobs=1$/m)

  const [planned, ...rest] = await fx.drain({ KOVO_DRAINER_MAX_WIP: '1' }, '--dry-run')
  assert.deepEqual(rest, [])
  assert.equal(planned.status, 'planned')
  assert.deepEqual(planned.ids, [stream])
  assert.deepEqual(planned.lanes, { [stream]: 'wave' })
  assert.deepEqual(planned.waveLaunches, [`w-cli/${stream}`])
  assert.deepEqual(planned.saturation, {
    liveWip: 1,
    nonCodingLeases: 0,
    maxWip: 1,
    codingWipUninflatedTicks: 0,
  })
  // Dry run: nothing claimed in either store.
  assert.deepEqual(loadLedger(join(fx.dir, 'wave-ledger.json')).waves['w-cli'].launch?.launched, {})
  assert.equal(readBacklog(fx.backlog)[0]!.status, 'open')
})

test('real CLI: red-lock pauses every lane; merge-train depth alone never does (C89 h2)', async t => {
  const fx = cliFixture(t)
  writeFileAtomic(join(fx.dir, 'main-red.lock'), 'reason=hermetic test\n')
  assert.deepEqual(await fx.drain({}, '--dry-run'), [{ status: 'blocked', reason: 'red-lock' }])
  rmSync(join(fx.dir, 'main-red.lock'))

  fx.queue(8)
  const events = await fx.drain({}, '--dry-run')
  assert.deepEqual(
    events.map(event => event.status),
    ['planned'],
  )
  assert.deepEqual(events[0].ids, ['c60-cli'])
})

test('a stale wave claim refuses the whole publish; a fresh one records the launch', async t => {
  const dir = tempDir(t, 'fleet-sat-claim-')
  const ledgerPath = join(dir, 'wave-ledger.json')
  const stream = 'claim-stream'
  const lease = ['notes/claim.md']
  let ledger = registerWave(emptyLedger(), { wave: 'w', room: 'r', streams: [stream] }, T0)
  const jobs = { [stream]: job(writeBrief(dir, stream, lease), lease) }
  ledger = approveWave(ledger, 'w', { deps: [], jobs }, 'op', T0)
  saveLedger(ledgerPath, ledger)
  const ready = launchableJobs(ledger, s => ({ stream: s, landed: false })).ready
  const backlog = join(dir, 'coord-backlog.jsonl')
  writeFileAtomic(backlog, `${JSON.stringify(item('claim-backlog'))}\n`)
  const config = {
    maxWip: Infinity,
    repoDir: ROOT,
    stateDir: join(dir, 'state'),
    probe: async () => [remote],
    now: NOW,
    waveFeed: { ledgerPath, ready },
  }
  const wave = await plannedWave(readBacklog(backlog), idleFleet, config)
  saveLedger(ledgerPath, approveWave(ledger, 'w', { deps: [], jobs }, 'op', `${T0}-v2`))
  assert.equal(publishAndClaim(backlog, wave), false)
  assert.equal(readBacklog(backlog)[0]!.status, 'open')

  saveLedger(ledgerPath, ledger)
  assert.equal(publishAndClaim(backlog, wave), true)
  assert.deepEqual(Object.keys(loadLedger(ledgerPath).waves.w.launch!.launched), [stream])
  assert.equal(readBacklog(backlog)[0]!.status, 'claimed')
})

test('a publish that throws after recording the wave launch hands the launch back (no leaked claim)', async t => {
  const dir = tempDir(t, 'fleet-sat-claim-leak-')
  const ledgerPath = join(dir, 'wave-ledger.json')
  const stream = 'leak-stream'
  const lease = ['notes/leak.md']
  let ledger = registerWave(emptyLedger(), { wave: 'w', room: 'r', streams: [stream] }, T0)
  const jobs = { [stream]: job(writeBrief(dir, stream, lease), lease) }
  ledger = approveWave(ledger, 'w', { deps: [], jobs }, 'op', T0)
  saveLedger(ledgerPath, ledger)
  const ready = launchableJobs(ledger, s => ({ stream: s, landed: false })).ready
  const backlog = join(dir, 'coord-backlog.jsonl')
  writeFileAtomic(backlog, `${JSON.stringify(item('leak-backlog'))}\n`)
  const config = {
    maxWip: Infinity,
    repoDir: ROOT,
    stateDir: join(dir, 'state'),
    probe: async () => [remote],
    now: NOW,
    waveFeed: { ledgerPath, ready },
  }
  const wave = await plannedWave(readBacklog(backlog), idleFleet, config)
  // The manifest write fails after markLaunched committed: a non-empty directory squats the manifest path.
  mkdirSync(join(wave.manifestPath, 'squat'), { recursive: true })
  assert.throws(() => publishAndClaim(backlog, wave))
  assert.deepEqual(loadLedger(ledgerPath).waves.w.launch!.launched, {})
  assert.equal(readBacklog(backlog)[0]!.status, 'open')
  // Once the path is free the same wave publishes: the released launch is claimable again.
  rmSync(wave.manifestPath, { recursive: true })
  assert.equal(publishAndClaim(backlog, wave), true)
  assert.deepEqual(Object.keys(loadLedger(ledgerPath).waves.w.launch!.launched), [stream])
})
