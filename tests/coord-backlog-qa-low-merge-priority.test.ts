/**
 * Fixes of tickets the QA room filed ask for the merge train's `low` lane, except a P0 and a wrong confirmation; rows
 * from anyone else state no lane. Checked in `compileDag`, in the wave file the drainer publishes, in the file the real
 * backlog CLI emits, and after the dispatcher's own parser read them.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import {
  checkWave,
  planWave,
  publishAndClaim,
  readDrainerFleet,
} from '../scripts/lib/coord-backlog-drainer.mts'
import type { ProbedNode } from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import {
  type BacklogItem,
  type DagJob,
  compileDag,
  readBacklog,
} from '../scripts/lib/coord-backlog.mts'
import { parseDispatchArgs } from '../scripts/lib/kovo-dispatch-args.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { compileCacheEnv, runNode } from './helpers/drainer-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const QA = 'qa-bug-hunt-hygiene-ops'
const GB_KB = 1024 * 1024
const STAMP = '2026-12-01T00:00:00.000Z'
const row = (id: string, over: Partial<BacklogItem> = {}): BacklogItem => ({
  ...{ id, source: QA, track: 'systemic', priority: 'p1', urgency: 'pull' },
  ...{ summary: 'Check the fixture contracts.', files: [`notes/${id}.md`], status: 'open' },
  ...{ createdAt: STAMP, updatedAt: STAMP },
  ...over,
})
const tempDir = (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'qa-merge-lane-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const lanes = (jobs: readonly Pick<DagJob, 'stream' | 'mergePriority'>[]) =>
  Object.fromEntries(jobs.map(job => [job.stream, job.mergePriority]))

/** Rows the drainer starts by itself (p0 / p1), and the lane each fix asks for. */
const ROWS = [
  row('qa-p1'),
  row('qa-missed', { defect: 'missed_finding' }),
  row('qa-room', { source: 'design-jam', originRooms: ['another-room', QA] }),
  row('qa-p0', { priority: 'p0' }),
  row('qa-wrong', { defect: 'wrong_confirmation' }),
  row('strategist-p1', { source: 'recall-strategist' }),
  row('merge-ops-p1', { source: 'merge-ops', originRooms: ['another-room'] }),
]
const LANES = {
  ...{ 'qa-p1': 'low', 'qa-missed': 'low', 'qa-room': 'low' },
  ...{ 'qa-p0': undefined, 'qa-wrong': undefined },
  ...{ 'strategist-p1': undefined, 'merge-ops-p1': undefined },
}

const compiled = (item: BacklogItem): DagJob => {
  const opts = { out: '/w/dag.json', briefDir: '/w', model: 'opus', title: 'one' }
  return compileDag([item], opts).manifest.jobs[0]!
}

test('compileDag: the low lane for a QA row that is neither a p0 nor a wrong confirmation', () => {
  for (const priority of ['p1', 'p2', 'p3'] as const) {
    for (const defect of [undefined, 'missed_finding'] as const)
      assert.equal(compiled(row('x', { priority, defect })).mergePriority, 'low')
    const unchanged = [
      row('x', { priority, defect: 'wrong_confirmation' }),
      row('x', { priority, source: 'recall-strategist' }),
      row('x', { priority, source: 'merge-ops', originRooms: ['another-room'] }),
    ]
    for (const item of unchanged) assert.ok(!('mergePriority' in compiled(item)))
  }
  for (const defect of [undefined, 'missed_finding', 'wrong_confirmation'] as const)
    assert.ok(!('mergePriority' in compiled(row('x', { priority: 'p0', defect }))))
})

test('the drainer wave file keeps the lane, and the dispatcher reads it', async t => {
  const dir = tempDir(t)
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const manifest = 'scripts/kernel-manifest.json'
  copyFileSync(join(ROOT, manifest), join(repo, manifest))
  const id = ['-c', 'user.name=t', '-c', 'user.email=t@example.test', '-c', 'commit.gpgsign=false']
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['add', '-A'],
    ['commit', '-qm', 'base'],
  ]) {
    const r = spawnSync('git', ['-C', repo, ...id, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  const env = { ...suiteStateEnv(dir), KOVO_POOL_LEASES_PATH: join(dir, 'leases.json') }
  const node = {
    ...{ name: 'w1', host: 'w1', local: false, interactive: false, online: true },
    ...{ hasClaude: true, hasDocker: true, load1: 0, load5: 0, nproc: 64, diskAvailGb: 500 },
    ...{ memTotalKb: 256 * GB_KB, memAvailKb: 240 * GB_KB, heavyProcs: { total: 0 } },
  } as unknown as ProbedNode
  const store = join(dir, 'coord-backlog.jsonl')
  writeFileSync(store, ROWS.map(r => `${JSON.stringify(r)}\n`).join(''))
  const decision = await planWave(readBacklog(store), readDrainerFleet(env, [], repo), {
    ...{ maxWip: ROWS.length, stateDir: dir, repoDir: repo, probe: async () => [node] },
  })
  assert.ok(decision.status === 'planned', JSON.stringify(decision))
  const { wave } = decision
  checkWave(wave, env, repo)
  assert.equal(publishAndClaim(store, wave), true)
  const published = JSON.parse(readFileSync(wave.manifestPath, 'utf8')) as { jobs: DagJob[] }
  assert.deepEqual(lanes(published.jobs), LANES)
  const { jobs } = parseDispatchArgs(wave.command.slice(2), { env, cwd: repo })
  assert.deepEqual(lanes(jobs as DagJob[]), LANES)
})

test('the backlog CLI emits the lane for the rows it picks', async t => {
  const dir = tempDir(t)
  const env = { ...suiteStateEnv(dir), ...compileCacheEnv(), PATH: process.env.PATH, HOME: dir }
  const rows = [...ROWS, row('qa-p3', { priority: 'p3' })]
  writeFileSync(join(dir, 'coord-backlog.jsonl'), rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  const out = join(dir, 'dag.json')
  const cli = join(ROOT, 'scripts/coord-backlog.mts')
  const r = await runNode(t, [cli, 'next', '--limit', String(rows.length), '--emit-dag', out], env)
  assert.equal(r.code, 0, r.stdout + r.stderr)
  const { jobs } = JSON.parse(readFileSync(out, 'utf8')) as { jobs: DagJob[] }
  assert.deepEqual(lanes(jobs), { ...LANES, 'qa-p3': 'low' })
})
