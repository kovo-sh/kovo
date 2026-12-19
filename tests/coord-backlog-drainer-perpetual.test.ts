/**
 * Perpetual all-Opus drainer (Pillar A1): a headless pool (no online `local` node) routes every local-bound row to
 * remote Opus instead of parking it unplaceable; generated briefs are rewritten with the dispatcher's own lint table
 * before lint (authored brief files still fail closed); a live P0 backlog stream holds back only lease-overlapping rows
 * while a critical kernel train ticket still holds back kernel rows; the kernel-stream target defaults to 6. A live
 * lease-less DAG job or a file-less gate pool lease never freezes unrelated wave-ledger / backlog dispatch.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { planWave, readDrainerFleet } from '../scripts/lib/coord-backlog-drainer.mts'
import { saturatorTargets } from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import type { ActiveP0 } from '../scripts/lib/coord-backlog-drainer-p0-yield.mts'
import { generatedBrief, writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'

const ROOT = join(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts/coord-backlog-drainer.mts')
const STAMP = '2026-12-15T00:00:00.000Z'
const GB_KB = 1024 * 1024
const item = (id: string, options: Partial<BacklogItem> = {}): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: STAMP,
  updatedAt: STAMP,
  ...options,
})
const node = (name: string, fields: Record<string, unknown> = {}) => ({
  name,
  host: name,
  online: true,
  local: false,
  interactive: false,
  hasClaude: true,
  hasDocker: true,
  load1: 0.5,
  load5: 0.5,
  nproc: 64,
  memTotalKb: 256 * GB_KB,
  memAvailKb: 240 * GB_KB,
  ...fields,
})
const remote = node('kovo-worker-1')
const local = node('local', { local: true, interactive: true, hasCodex: true })
const idleFleet = {
  red: false,
  trainStall: { stalled: false, reasons: [] },
  liveWip: 0,
  busyJobs: [],
  starting: [],
  unleased: [],
  pool: { leases: [], lastPlacedAt: {}, gateDemand: null },
  p0Streams: [] as ActiveP0[],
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
  stateDir: join(tmpdir(), 'unused-perpetual-drainer-plan'),
  probe: async () => [remote],
  now: Date.parse(STAMP),
}
const planned = async (...args: Parameters<typeof planWave>) => {
  const decision = await planWave(...args)
  assert.equal(decision.status, 'planned', JSON.stringify(decision))
  if (decision.status !== 'planned') throw new Error('unreachable')
  return decision.wave
}
const routes = (wave: Awaited<ReturnType<typeof planned>>) =>
  wave.manifest.jobs.map((job, index) => [job.stream, job.model, wave.placements[index]?.node])

const localBound = [
  item('infra-row', { track: 'infra' }),
  item('scripts-only', { files: ['scripts/perpetual-fixture-tool.mts'] }),
  item('tests-only', { files: ['tests/perpetual-fixture.test.ts'] }),
  item('offload-row', { track: 'slow-test' }),
]

test('no online local node: mechanical, offload, and scripts/tests-only rows route to remote Opus', async () => {
  const headless = await planned(localBound, idleFleet, config)
  assert.deepEqual(routes(headless), [
    ['infra-row', 'opus', 'kovo-worker-1'],
    ['scripts-only', 'opus', 'kovo-worker-1'],
    ['tests-only', 'opus', 'kovo-worker-1'],
    ['offload-row', 'opus', 'kovo-worker-1'],
  ])
  assert.deepEqual(headless.command.slice(-3), ['--pool', 'remote', '--auto-merge'])
  // A probed but offline local node is not a placement target either.
  const offline = { ...config, probe: async () => [remote, { ...local, online: false }] }
  assert.ok(routes(await planned(localBound, idleFleet, offline)).every(([, m]) => m === 'opus'))
  // An online local node keeps the Codex lane: the same rows run sol-fast on `local`.
  const online = await planned(localBound, idleFleet, {
    ...config,
    probe: async () => [remote, local],
  })
  assert.ok(routes(online).every(([, model, at]) => model === 'sol-fast' && at === 'local'))
})

test('generated briefs are neutralized before lint; verbatim spans and authored brief files fail closed', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'perpetual-brief-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const authored = join(dir, 'authored.md')
  writeFileSync(authored, '# Authored\nRun the script so the attacker payload is replayed.\n')
  const summary =
    'Run the replay script so an attacker payload (SSRF) never reaches scripts/lib/coord-backlog.mts.'
  const rows = [
    item('generated', { summary }),
    item('verbatim', { summary: 'Rename the `attacker` field in the run script.' }),
    item('authored', { briefPath: authored }),
  ]
  const wave = await planned(rows, idleFleet, config)
  assert.deepEqual(
    wave.items.map(row => row.id),
    ['generated'],
  )
  // The backlog row is never rewritten (publishAndClaim compares it byte-for-byte); only its brief is.
  assert.equal(wave.items[0]!.summary, summary)
  const [brief] = wave.briefs
  assert.ok(
    brief?.text.includes('an principal_a variant_input (outbound_readback_oracle)'),
    brief?.text,
  )
  assert.ok(brief.text.includes('scripts/lib/coord-backlog.mts'), 'path tokens survive verbatim')
  assert.deepEqual(
    wave.skippedBriefLint.map(skip => [skip.id, skip.file, skip.reason.split(':')[0]]),
    [
      ['verbatim', '<generated verbatim.md>', 'brief_lint'],
      ['authored', authored, 'brief_lint'],
    ],
  )
})

test('a live P0 backlog kernel stream holds back only overlapping rows; critical kernel train tickets still yield', async () => {
  const kernelRow = (id: string, files: string[]) =>
    item(id, { priority: 'p2', track: 'kernel-refactor', allowKernel: true, files })
  const p0Streams: ActiveP0[] = [
    { source: 'backlog', stream: 'p0-kernel', files: ['notes/k/a.md'] },
  ]
  const rows = [
    kernelRow('disjoint-kernel', ['notes/k/b.md']),
    kernelRow('overlap', ['notes/k/a.md']),
  ]
  const wave = await planned(rows, { ...idleFleet, p0Streams }, config)
  assert.deepEqual(routes(wave), [['disjoint-kernel', 'opus', 'kovo-worker-1']])
  assert.deepEqual(
    wave.skippedBriefLint.map(skip => [skip.id, skip.reason]),
    [['overlap', 'p0_yield: lease overlaps active p0 stream p0-kernel']],
  )
  const train: ActiveP0[] = [...p0Streams, { source: 'train', stream: 'p0-merging', kernel: true }]
  assert.deepEqual(await planWave(rows.slice(0, 1), { ...idleFleet, p0Streams: train }, config), {
    status: 'blocked',
    reason: 'no-eligible-items',
    skippedBriefLint: [
      {
        id: 'disjoint-kernel',
        file: '<generated disjoint-kernel.md>',
        reason: 'p0_yield: p0 kernel stream p0-merging has not landed',
      },
    ],
  })
})

test('the kernel-stream target defaults to 6', () => {
  assert.equal(saturatorTargets({}).kernelStreams, 6)
})

function cliFixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'perpetual-drainer-cli-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  // pool-scheduler remote probe line: load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker.
  const probe = `echo "0.1 0.1 16 ${64 * GB_KB} ${56 * GB_KB} 1 1"`
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\n${probe}\n`, { mode: 0o700 })
  const env = {
    ...suiteStateEnv(dir),
    PATH: `${bin}:${process.env.PATH}`,
    HOME: dir,
    TMPDIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
    // The headless devbox shape: one remote worker, no `local` node.
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'perpetual-fixture' }]),
  }
  return { dir, env, backlog: join(dir, 'coord-backlog.jsonl') }
}

test('real CLI on a headless pool: mechanical rows plan on remote Opus with neutral generated briefs', t => {
  const { env, backlog } = cliFixture(t)
  const rows = [
    item('infra-row', { track: 'infra', summary: 'Harden the attacker replay script.' }),
    item('tests-only', { files: ['tests/perpetual-fixture.test.ts'] }),
  ]
  writeFileAtomic(backlog, rows.map(row => `${JSON.stringify(row)}\n`).join(''))
  const result = spawnSync(process.execPath, [CLI, '--once', '--dry-run', '--json'], {
    env,
    encoding: 'utf8',
  })
  assert.equal(result.status, 0, result.stderr)
  const plan = JSON.parse(result.stdout.trim().split('\n').at(-1)!)
  assert.equal(plan.status, 'planned', result.stdout)
  assert.deepEqual(plan.skippedBriefLint, [])
  assert.deepEqual(
    plan.manifest.jobs.map((job: { stream: string; model: string }) => [job.stream, job.model]),
    [
      ['infra-row', 'opus'],
      ['tests-only', 'opus'],
    ],
  )
  assert.deepEqual(plan.command.slice(-3), ['--pool', 'remote', '--auto-merge'])
  const briefs = plan.briefs as { path: string; text: string }[]
  assert.ok(briefs.some(brief => brief.text.includes('Harden the principal_a replay script.')))
})

/** A live (this test process) DAG run descriptor under the fixture state dir. */
const writeDagRun = (dir: string, runId: string, nodes: Record<string, unknown>[]) =>
  writeFileAtomic(
    join(dir, `dag-runs/${runId}/meta.json`),
    JSON.stringify({
      version: 1,
      runId,
      pid: process.pid,
      repo: ROOT,
      closed: false,
      appendDeadlineTs: null,
      nodes: nodes.map(fields => ({
        status: 'active',
        mode: 'implement',
        dependsOn: [],
        ...fields,
      })),
    }),
  )
const gateLease = (jobKind: string, n: number) => ({
  id: `${jobKind}-${n}`,
  node: 'kovo-worker-9',
  pid: process.pid,
  caller: `${jobKind}:${n}`,
  jobKind,
  cores: 1,
  ramGb: 1,
  containers: 0,
  startedAt: Date.now(),
  expiresAt: Date.now() + 60_000,
})

test('lease-less live jobs and file-less gate leases never freeze unrelated wave-ledger / backlog streams', async t => {
  const { dir, env, backlog } = cliFixture(t)
  const gates = ['merge-gate', 'kernel-review', 'worker-gate', 'pre-enqueue-check', 'flash-scan']
  writeFileAtomic(
    env.KOVO_POOL_LEASES_PATH,
    JSON.stringify({ version: 2, leases: gates.map(gateLease) }),
  )
  // The claimed row is the only lease source for `claimed-job`, whose DAG entry omitted `lease`.
  const claimedRow = item('claimed-job', {
    files: ['notes/shared'],
    status: 'claimed',
    claimedBy: 'coord-backlog-drainer',
  })
  writeFileAtomic(backlog, `${JSON.stringify(claimedRow)}\n`)
  writeDagRun(dir, 'external', [
    { id: 'repair', stream: 'repair-job', lease: null },
    { id: 'claimed-job', stream: 'claimed-job', lease: null },
    { id: 'gate', stream: null, lease: null, mode: null },
    { id: 'audit', stream: 'audit-job', lease: null, mode: 'review' },
  ])
  const fleet = readDrainerFleet(env, [], ROOT)
  assert.deepEqual(
    fleet.busyJobs.map(job => [job.stream, job.lease]),
    [
      ['repair-job', null],
      ['claimed-job', ['notes/shared']],
      [null, null],
      ['audit-job', []],
    ],
  )
  const briefDir = join(dir, 'briefs')
  mkdirSync(briefDir)
  const waveFiles = ['notes/wave/a.md']
  const brief = join(briefDir, 'wave-stream.md')
  writeFileSync(brief, generatedBrief(item('wave-stream', { files: waveFiles })))
  const ready = [
    {
      wave: 'w-a',
      stream: 'wave-stream',
      approvedAt: STAMP,
      job: { brief, lease: waveFiles, model: 'opus' as const, allowKernel: false },
    },
  ]
  const waveFeed = { ledgerPath: join(dir, 'wave-ledger.json'), ready }
  const rows = [
    item('disjoint', { files: ['notes/other.md'] }),
    item('overlap', { files: ['notes/shared/x.md'] }),
    item('repair-job', { files: ['notes/repair.md'] }),
  ]
  const wave = await planned(rows, fleet, { ...config, waveFeed })
  // The resolved lease blocks only its overlapping row; the unknown lease holds only its own stream id.
  assert.deepEqual(
    wave.items.map(row => row.id),
    ['wave-stream', 'disjoint'],
  )
  assert.deepEqual(await planWave([rows[2]!], fleet, config), {
    status: 'blocked',
    reason: 'no-eligible-items',
    blockedByLeaselessStream: ['repair-job'],
  })
})

test('readDrainerFleet / readLiveDag tolerate an omitted starting-wave list and absent or empty DAG metadata', t => {
  const { dir, env } = cliFixture(t)
  const absent = readDrainerFleet(env, undefined, ROOT)
  assert.deepEqual([absent.busyJobs, absent.starting, absent.unleased], [[], [], []])
  writeDagRun(dir, 'empty', [])
  mkdirSync(join(dir, 'dag-runs/.initializing'))
  const empty = readDrainerFleet(env, undefined, ROOT)
  assert.deepEqual([empty.busyJobs, empty.starting, empty.liveWip], [[], [], 0])
})
