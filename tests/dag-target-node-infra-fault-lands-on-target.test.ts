/**
 * --dag: the infra-fault retry of a `--target-branch` node lands through its resumed job-done chain (which fast-merges
 * onto the target), never through `remerge`, which lands on main. A main node keeps the `remerge` landing.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { PREFLIGHT_INFRA_FAULT } from '../scripts/lib/dag-runner.mts'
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

async function runChain(name: string, targetBranch: Rec | null, armed: boolean) {
  const calls: string[] = []
  const nodes = dag.parseDagManifest(
    [
      { stream: 'up', promptFile: 'up.md' },
      { stream: 'down', promptFile: 'down.md', dependsOn: ['up'] },
    ],
    { baseDir: f.root, normalizeJob: cli.normalizeJob },
  )
  const resumeJobDone = async () => (calls.push('resume'), { exit: 0, detail: null })
  await dag.runDagDispatch(
    { dag: nodes, jobs: nodes.map((x: Rec) => x.job), autoMerge: true },
    {
      planFor: (o: Rec) => ({
        repoRoot: f.repo,
        baseSha: f.base,
        targetBranch,
        jobs: [{ branch: `agents/${o.jobs[0].stream}` }],
      }),
      executePlan: async (_p: Rec, o: Rec) => {
        const { stream } = o.jobs[0]
        const row = { stream, branch: `agents/${stream}`, mode: 'implement' }
        if (stream === 'down') {
          calls.push('down')
          return { exitCode: 0, rows: [{ ...row, exit: 0, detail: null }] }
        }
        const fault = { ...row, exit: 1, detail: PREFLIGHT_INFRA_FAULT }
        return { exitCode: 1, rows: [armed ? { ...fault, resumeJobDone } : fault] }
      },
      remerge: async () => (calls.push('remerge-main'), { exit: 0, line: 'MERGED' }),
      leaseTouchedFiles: () => [],
      poolOk: () => true,
      env: { HOME: f.root, KOVO_STATE_DIR: join(f.root, `state-${name}`) },
      stdout: { write: () => true },
      stderr: { write: () => true },
      signalTarget: {},
    },
  )
  return calls
}

test('a target node resumes job-done; unarmed it fails closed; a main node re-merges', async () => {
  const target = { ref: 'agents/c-int', intMerge: true }
  assert.deepEqual(await runChain('target', target, true), ['resume', 'down'])
  assert.deepEqual(await runChain('unarmed', target, false), [])
  assert.deepEqual(await runChain('main', null, true), ['remerge-main', 'down'])
})
