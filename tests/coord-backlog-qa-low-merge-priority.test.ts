/**
 * Fixes of the p2 and p3 tickets the QA room filed ask for the merge train's `low` lane, except a wrong confirmation; a QA
 * p0 or p1 and rows from anyone else state no lane. Checked in `mergeLaneFields`, in `compileDag`, in the wave file the
 * drainer publishes, in the file the real backlog CLI emits, and after the dispatcher's own parser read them.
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
import { mergeLaneFields } from '../scripts/lib/coord-backlog-merge-lane.mts'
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

/** Rows the drainer starts by itself (p0 / p1): none of their fixes asks for a lane. */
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
  ...{ 'qa-p1': undefined, 'qa-missed': undefined, 'qa-room': undefined },
  ...{ 'qa-p0': undefined, 'qa-wrong': undefined },
  ...{ 'strategist-p1': undefined, 'merge-ops-p1': undefined },
}

const compiled = (item: BacklogItem): DagJob => {
  const opts = { out: '/w/dag.json', briefDir: '/w', model: 'opus', title: 'one' }
  return compileDag([item], opts).manifest.jobs[0]!
}

test('the low lane is only for a QA p2 or p3 that is not a wrong confirmation', () => {
  const defects = [undefined, 'missed_finding', 'wrong_confirmation'] as const
  const filers = [
    { qa: true, from: { source: QA } },
    { qa: true, from: { source: 'design-jam', originRooms: ['another-room', QA] } },
    { qa: false, from: { source: 'recall-strategist' } },
    { qa: false, from: { source: 'merge-ops', originRooms: ['another-room'] } },
  ]
  for (const { qa, from } of filers)
    for (const priority of ['p0', 'p1', 'p2', 'p3'] as const)
      for (const defect of defects) {
        const item = row('x', { ...from, priority, defect })
        const low = qa && ['p2', 'p3'].includes(priority) && defect !== 'wrong_confirmation'
        const what = `${from.source} ${priority} ${defect}`
        assert.deepEqual(mergeLaneFields(item), low ? { mergePriority: 'low' } : {}, what)
        const job = compiled(item)
        assert.equal(job.mergePriority, low ? 'low' : undefined, what)
        assert.equal('mergePriority' in job, low, what)
      }
})

test('the drainer wave file states no lane for the p0 and p1 rows it starts', async t => {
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

test('the backlog CLI emits the lane for the rows it picks, and the dispatcher reads it', async t => {
  const dir = tempDir(t)
  const env = { ...suiteStateEnv(dir), ...compileCacheEnv(), PATH: process.env.PATH, HOME: dir }
  const rows = [
    ...ROWS,
    row('qa-p2', { priority: 'p2' }),
    row('qa-p2-room', { priority: 'p2', source: 'design-jam', originRooms: [QA] }),
    row('qa-p2-wrong', { priority: 'p2', defect: 'wrong_confirmation' }),
    row('qa-p3', { priority: 'p3' }),
  ]
  const expected = {
    ...LANES,
    ...{ 'qa-p2': 'low', 'qa-p2-room': 'low', 'qa-p2-wrong': undefined, 'qa-p3': 'low' },
  }
  writeFileSync(join(dir, 'coord-backlog.jsonl'), rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  const out = join(dir, 'dag.json')
  const cli = join(ROOT, 'scripts/coord-backlog.mts')
  const r = await runNode(t, [cli, 'next', '--limit', String(rows.length), '--emit-dag', out], env)
  assert.equal(r.code, 0, r.stdout + r.stderr)
  const { jobs } = JSON.parse(readFileSync(out, 'utf8')) as { jobs: DagJob[] }
  assert.deepEqual(lanes(jobs), expected)
  const read = parseDispatchArgs(['--dag', out], { env, cwd: ROOT })
  assert.deepEqual(lanes(read.jobs as DagJob[]), expected)
})
