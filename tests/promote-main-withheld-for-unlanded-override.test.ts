/**
 * Run-level `--promote-main`: a job that settles `handoff_override` exits 0 but never lands on the integration branch,
 * so the branch must not be promoted to main without it. The real dispatcher over real git (DAG and single job); only
 * the LLM worker and the `merge-stream.sh` child are scripted.
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { GATE_OVERRIDE_REL, GATE_OVERRIDE_SCHEMA } from '../scripts/lib/gate-override.mts'
import { promoteTargetToMain } from '../scripts/lib/kovo-dispatch-target-landing.mts'
import { fixture, gitPort, run, writes } from './helpers/dag-early-start-fixture.ts'

const TARGET = 'agents/integration'
const PROMOTE = ['--target-branch', TARGET, '--promote-main']
type Work = ReturnType<typeof writes>

const lands = (name: string): Work => writes({ [`docs/${name}.md`]: `${name}\n` }, name)
/** The worker commits, then leaves a valid override receipt (gitignored in a real checkout, so untracked). */
const overrides =
  (name: string): Work =>
  (wt, f) => {
    void lands(name)(wt, f)
    const path = join(wt, GATE_OVERRIDE_REL)
    mkdirSync(dirname(path), { recursive: true })
    const receipt = {
      schema: GATE_OVERRIDE_SCHEMA,
      rule_id: 'brief',
      reason: 'wrong_premise',
      evidence: 'fixture proof',
      created_at: '2026-01-01T00:00:00Z',
    }
    writeFileSync(path, JSON.stringify(receipt))
  }

async function promoteRun(launch: 'dag' | 'single', work: Record<string, Work>) {
  const f = fixture()
  f.put(f.repo, { '.gitignore': '/.kovo/\n' }, 'ignore .kovo')
  const merges: string[][] = []
  const mergeSpawnSync = (_cmd: string, args: string[]) => {
    merges.push(args)
    return { status: 0, stdout: `merge-stream: MERGED ${TARGET}\n`, stderr: '' }
  }
  const jobs = Object.keys(work).map(stream => ({ stream }))
  const r = await run(f, { jobs, work, launch, argv: PROMOTE, mergeSpawnSync })
  const onTarget = f.git(f.repo, 'ls-tree', '-r', '--name-only', TARGET, '--', 'docs').split('\n')
  return { ...r, merges, onTarget }
}

test('--dag: one handoff_override job withholds the promotion of the landed rest', async () => {
  const r = await promoteRun('dag', { green: lands('green'), held: overrides('held') })
  assert.match(r.log, /HANDOFF_OVERRIDE job=held/)
  assert.match(r.log, /DAG_TARGET_REQUEUE_WITHHELD unlanded=held/)
  assert.ok(r.onTarget.includes('docs/green.md'), r.log)
  assert.ok(!r.onTarget.includes('docs/held.md'), r.log)
  assert.match(
    r.log,
    /PROMOTE_MAIN_SKIPPED target=agents\/integration reason=unlanded-jobs unlanded=held$/m,
  )
  assert.deepEqual(r.merges, [], 'merge-stream.sh never runs')
  assert.equal(r.code, 1, r.log)
})

test('single job: a handoff_override row withholds the promotion', async () => {
  const r = await promoteRun('single', { held: overrides('held') })
  assert.match(r.log, /HANDOFF_OVERRIDE job=held/)
  assert.match(r.log, /PROMOTE_MAIN_SKIPPED .*reason=unlanded-jobs unlanded=held$/m)
  assert.deepEqual(r.merges, [], 'merge-stream.sh never runs')
  assert.equal(r.code, 1, r.log)
})

for (const launch of ['dag', 'single'] as const) {
  test(`${launch} clean twin: a fully landed run is promoted once`, async () => {
    const r = await promoteRun(launch, { green: lands('green') })
    assert.ok(r.onTarget.includes('docs/green.md'), r.log)
    assert.doesNotMatch(r.log, /PROMOTE_MAIN_SKIPPED/)
    assert.match(r.log, /PROMOTE_MAIN_DONE target=agents\/integration exit=0/)
    assert.equal(r.merges.length, 1)
    assert.ok(r.merges[0]!.includes(TARGET))
    assert.equal(r.code, 0, r.log)
  })
}

test('promoteTargetToMain: a red run keeps its own reason and exit code, unlanded or not', async () => {
  const f = fixture()
  const lines: string[] = []
  const mergeSpawnSync = () => assert.fail('merge-stream.sh must not run')
  const io = {
    repoRoot: f.repo,
    env: f.env,
    deps: { git: gitPort(f), mergeSpawnSync },
    say: (l: string) => void lines.push(l),
  }
  const opts = { promoteMain: true, targetBranch: TARGET }
  for (const unlanded of [[], ['held']])
    assert.equal(await promoteTargetToMain(opts, 42, { ...io, unlanded }), 42)
  assert.equal(lines.length, 2)
  for (const l of lines) assert.match(l, /PROMOTE_MAIN_SKIPPED .*reason=not-all-jobs-green exit=42/)
  assert.equal(await promoteTargetToMain(opts, 0, { ...io, unlanded: ['a', 'b'] }), 1)
  assert.match(lines.at(-1)!, /reason=unlanded-jobs unlanded=a,b$/)
})
