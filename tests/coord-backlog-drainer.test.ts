import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { planWave } from '../scripts/lib/coord-backlog-drainer.mts'
import { readBacklog, writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { drainInProcess } from './helpers/fleet-check-deps.ts'

const ROOT = join(import.meta.dirname, '..')
const now = '2026-12-01T00:00:00.000Z'
const item = (id: string, options: Partial<BacklogItem> = {}): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: now,
  updatedAt: now,
  ...options,
})
const GB_KB = 1024 * 1024
/** A probed pool-scheduler node row (probePool shape) with healthy defaults. */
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
const healthyLocal = probed('local', {
  local: true,
  interactive: true,
  hasCodex: true,
  nproc: 8,
  memTotalKb: 32 * GB_KB,
  memAvailKb: 24 * GB_KB,
})
const healthyRemote = probed('kovo-worker-1')
const probeOf =
  (...nodes: ReturnType<typeof probed>[]) =>
  async () =>
    nodes
const NOW = Date.parse('2026-12-13T00:00:00.000Z')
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
const config = {
  maxWip: Infinity,
  repoDir: ROOT,
  stateDir: join(tmpdir(), 'unused-drainer-plan'),
  probe: probeOf(healthyRemote, healthyLocal),
  now: NOW,
}
const REMOTE = { pool: 'remote', jobKind: 'coding-worker', requiredCap: null } as const
const writeBacklog = (file: string, items: BacklogItem[]) =>
  writeFileAtomic(file, items.map(row => `${JSON.stringify(row)}\n`).join(''))
const planned = async (...args: Parameters<typeof planWave>) => {
  const decision = await planWave(...args)
  assert.equal(decision.status, 'planned', JSON.stringify(decision))
  return decision.wave
}
const routes = (wave: Awaited<ReturnType<typeof planned>>) =>
  wave.manifest.jobs.map((job, index) => ({
    stream: job.stream,
    model: job.model,
    node: wave.placements[index]?.node,
  }))

// A healthy pool-scheduler remote probe line (load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker).
const HEALTHY_LINE = `0.1 0.1 16 ${64 * GB_KB} ${56 * GB_KB} 1 1`
const HEALTHY_PROBE = `echo "${HEALTHY_LINE}"`

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'coord-backlog-drainer-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\n${HEALTHY_PROBE}\n`, { mode: 0o700 })
  const env = {
    ...suiteStateEnv(dir),
    PATH: `${bin}:${process.env.PATH}`,
    HOME: dir,
    TMPDIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_DISPATCH_VERBOSE: '1',
    KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
  }
  // In-process drains read fixed pool probes.
  const probes = (lines: Record<string, string>) => ({
    ...env,
    KOVO_POOL_PROBE_FIXTURE: JSON.stringify({ local: HEALTHY_LINE, ...lines }),
  })
  return { dir, probes, backlog: join(dir, 'coord-backlog.jsonl') }
}

test('admission blocks on red main, a stalled train, or the operator --max-wip ceiling', async () => {
  const stalled = { stalled: true, reasons: ['dead_claims' as const] }
  const states: [Partial<typeof idleFleet> | { trainStall: typeof stalled }, object][] = [
    [{ red: true }, { reason: 'red-lock' }],
    [{ trainStall: stalled }, { reason: 'train-stalled', stall: ['dead_claims'] }],
    [{ liveWip: 4 }, { reason: 'max-wip' }],
  ]
  for (const [state, blocked] of states) {
    assert.deepEqual(
      await planWave([item('one')], { ...idleFleet, ...state }, { ...config, maxWip: 4 }),
      { status: 'blocked', ...blocked },
    )
  }
  // No operator ceiling: live WIP alone never blocks.
  const wave = await planned([item('one')], { ...idleFleet, liveWip: 40 }, config)
  assert.deepEqual(routes(wave), [{ stream: 'one', model: 'opus', node: 'kovo-worker-1' }])
})

test('dry-run prints the exact manifest and leaves the backlog unclaimed', async t => {
  const { dir, probes, backlog } = fixture(t)
  writeBacklog(backlog, [item('one')])
  const env = probes({ 'kovo-worker-1': HEALTHY_LINE })
  const result = await drainInProcess(env, ['--once', '--dry-run', '--json'])
  assert.equal(result.status, 0, result.stderr)
  const plan = JSON.parse(result.stdout)
  assert.equal(plan.status, 'planned')
  assert.deepEqual(plan.ids, ['one'])
  assert.deepEqual(plan.command.slice(2), [
    '--dag',
    plan.manifestPath,
    '--pool',
    'remote',
    '--auto-merge',
  ])
  assert.equal(plan.manifest.jobs[0].stream, 'one')
  // The drainer probed the pool through the scheduler and placed the job on the healthy worker.
  assert.deepEqual(plan.placements, [{ stream: 'one', node: 'kovo-worker-1', ...REMOTE }])
  assert.equal(existsSync(join(dir, 'coord-backlog-drainer')), false)
  assert.equal(readBacklog(backlog)[0].status, 'open')
})
