/**
 * --dag: the infra-fault retry of a `--target-branch` node lands through its resumed job-done chain (which fast-merges
 * onto the target), never through `remerge`, which lands on main. A held node takes the same chain and lands nowhere; a
 * main node keeps the `remerge` landing.
 * A node-owned `promoteMain` target is promoted after a green resume, and the resumed chain's failure is the node's.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { PREFLIGHT_INFRA_FAULT } from '../scripts/lib/dag-runner.mts'
import { DELIVERABLE_CHECK_INFRA_FAULT_DETAIL } from '../scripts/lib/host-deliverable-gate.mts'
import { commit, noCommitsFixture, sh } from './helpers/no-commits-fixture.ts'

type Rec = Record<string, any>
const load = async (rel: string) => (await import(new URL(rel, import.meta.url).href)) as Rec
const dag = await load('../scripts/lib/kovo-dispatch-dag.mjs')
const cli = await load('../scripts/kovo-dispatch.mjs')

const f = noCommitsFixture()
after(() => f.dispose())
sh(f.repo, 'checkout', '-q', '-b', 'agents/up')
commit(f.repo, 'src/up.ts', 'export const up = 1\n', 'own commit')
sh(f.repo, 'checkout', '-q', 'main')

const GREEN = { exit: 0, detail: null }
interface Chain {
  /** The `up` row's failure detail. */
  readonly fault?: string
  /** What the resumed job-done chain settles. */
  readonly resumed?: { exit: number; detail: string | null }
  /** The node owns its target with promoteMain; the value is the exit of a promotion that really runs. */
  readonly promoteExit?: number
  /** `--hold`: the plan's job has no merge command. */
  readonly held?: boolean
}

async function runDagChain(name: string, targetBranch: Rec | null, armed: boolean, c: Chain = {}) {
  const calls: string[] = []
  const log: string[] = []
  const own =
    c.promoteExit === undefined ? {} : { targetBranch: targetBranch!.ref, promoteMain: true }
  const nodes = dag.parseDagManifest(
    [
      { stream: 'up', promptFile: 'up.md', ...own },
      { stream: 'down', promptFile: 'down.md', dependsOn: ['up'] },
    ],
    { baseDir: f.root, normalizeJob: cli.normalizeJob },
  )
  const resumeJobDone = async () => (calls.push('resume'), c.resumed ?? GREEN)
  const cliOpts = { autoMerge: !c.held, targetBranch: null, promoteMain: false }
  const autoMerge = c.held || targetBranch ? null : { cmd: 'merge' }
  const exit = await dag.runDagDispatch(
    { dag: nodes, jobs: nodes.map((x: Rec) => x.job), ...cliOpts },
    {
      planFor: (o: Rec) => ({
        repoRoot: f.repo,
        baseSha: f.base,
        targetBranch,
        jobs: [{ branch: `agents/${o.jobs[0].stream}`, autoMerge }],
      }),
      executePlan: async (_p: Rec, o: Rec) => {
        const { stream } = o.jobs[0]
        const row = { stream, branch: `agents/${stream}`, mode: 'implement' }
        if (stream === 'down') {
          calls.push('down')
          return { exitCode: 0, rows: [{ ...row, exit: 0, detail: null }] }
        }
        const fault = { ...row, exit: 1, detail: c.fault ?? PREFLIGHT_INFRA_FAULT }
        return { exitCode: 1, rows: [armed ? { ...fault, resumeJobDone } : fault] }
      },
      remerge: async () => (calls.push('remerge-main'), { exit: 0, line: 'MERGED' }),
      nodeTarget: {
        ensure: async () => ({ ok: true }),
        // promoteTargetToMain's contract: a red code is relayed unchanged, nothing is promoted
        promote: async (o: Rec, code: number) => {
          if (code !== 0) return code
          calls.push(`promote:${o.targetBranch}`)
          return c.promoteExit
        },
      },
      leaseTouchedFiles: () => [],
      poolOk: () => true,
      env: { HOME: f.root, KOVO_STATE_DIR: join(f.root, `state-${name}`) },
      stdout: { write: (l: string) => log.push(l) },
      stderr: { write: () => true },
      signalTarget: {},
    },
  )
  return { calls, exit, summary: log.join('') }
}
const runChain = async (name: string, target: Rec | null, armed: boolean, held = false) =>
  (await runDagChain(name, target, armed, { held })).calls

test('a target node resumes job-done; unarmed it fails closed; a main node re-merges', async () => {
  assert.deepEqual(await runChain('target', target, true), ['resume', 'down'])
  assert.deepEqual(await runChain('unarmed', target, false), [])
  assert.deepEqual(await runChain('main', null, true), ['remerge-main', 'down'])
})

test('a held node resumes job-done and never re-merges; unarmed it fails closed', async () => {
  assert.deepEqual(await runChain('held', null, true, true), ['resume', 'down'])
  assert.deepEqual(await runChain('held-unarmed', null, false, true), [])
})

const target = { ref: 'agents/c-int', intMerge: true }
for (const fault of [PREFLIGHT_INFRA_FAULT, DELIVERABLE_CHECK_INFRA_FAULT_DETAIL]) {
  test(`${fault}: a promoteMain node is green only after its resumed landing reached main`, async () => {
    const ok = await runDagChain(`promote-${fault}`, target, true, { fault, promoteExit: 0 })
    assert.deepEqual(ok.calls, ['resume', 'promote:agents/c-int', 'down'])
    assert.equal(ok.exit, 0)
    const red = await runDagChain(`promote-red-${fault}`, target, true, { fault, promoteExit: 1 })
    assert.deepEqual(red.calls, ['resume', 'promote:agents/c-int'])
    assert.equal(red.exit, 1)
    assert.match(red.summary, /promote-main-unsettled/)
  })

  test(`${fault}: a resumed chain that fails is the node's verdict and is never promoted`, async () => {
    const resumed = { exit: 1, detail: 'preflight-gate-failed' }
    const r = await runDagChain(`verdict-${fault}`, target, true, {
      fault,
      resumed,
      promoteExit: 0,
    })
    assert.deepEqual(r.calls, ['resume'])
    assert.equal(r.exit, 1)
    assert.match(r.summary, /preflight-gate-failed/)
    assert.doesNotMatch(r.summary.split('DAG_DONE').at(-1)!, new RegExp(fault))
  })
}

test('a second preflight fault keeps the no-verdict result', async () => {
  const resumed = { exit: 75, detail: PREFLIGHT_INFRA_FAULT }
  const r = await runDagChain('second-fault', target, true, { resumed })
  assert.deepEqual(r.calls, ['resume'])
  assert.equal(r.exit, 75)
  assert.match(r.summary, /preflight-infra-fault/)
})
