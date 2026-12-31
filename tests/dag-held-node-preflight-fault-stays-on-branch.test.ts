/**
 * --dag: a held node (`--hold`, `"hold": true`) never lands, also when its preflight review ends
 * with no verdict (a pool fault). The infra-fault retry re-lands a node's branch through the merge train; a node whose
 * operator opted out of landing must stay on `agents/<stream>`.
 * The real dispatcher `main`, job-done and pre-merge chain run over a scratch repo. Scripted: the worker's commit, the
 * preflight gate's and reviewer's answers, and the merge train (the real re-merge admission, then a plain `git merge`).
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
// @ts-expect-error untyped script module
import { main as dispatchMain, runJobDone as jobDone } from '../scripts/kovo-dispatch.mjs'
import * as preflight from '../scripts/lib/kovo-dispatch-preflight-review.mjs'
import { remergeFacts, type DeclaredNodeTicket } from '../scripts/lib/merge-train-remerge-facts.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { commit, seedBaseRepo, sh } from './helpers/no-commits-fixture.ts'

type Rec = Record<string, any>
const main = dispatchMain as (argv: readonly string[], host: Rec) => Promise<number>
const runJobDone = jobDone as (argv: readonly string[], deps: Rec) => Promise<number>
const { runPreMergeChain } = preflight as unknown as {
  runPreMergeChain: (job: Rec, deps: Rec) => Rec
}
const STREAM = 'held-note'
const BRANCH = `agents/${STREAM}`

const FAULT = { ok: false, infra: 'pick: pool_saturated' }
const RED = { ok: false, tail: 'not ok 1 - a real failure' }

async function run(t: TestContext, o: { argv?: string[]; node?: Rec; gate: Rec }) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-held-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  seedBaseRepo(repo)
  const base = commit(repo, 'scripts/kovo-dispatch.mjs', '// stub\n', 'stub')
  const promptFile = join(root, 'brief.md')
  writeFileSync(promptFile, 'Write the note.\n')
  const manifest = join(root, 'jobs.json')
  const job = { stream: STREAM, promptFile, model: 'opus', mode: 'implement', ...o.node }
  writeFileSync(manifest, JSON.stringify({ jobs: [job] }))
  const env = hermeticHostEnv(join(root, 'host'), { KOVO_WORKTREES_DIR: join(root, 'wt') })
  // Not due: no detached housekeeping child.
  writeFileSync(join(env.KOVO_STATE_DIR, 'housekeeping.last-run'), `${new Date().toISOString()}\n`)

  let log = ''
  const sink = { write: (s: string) => ((log += s), true) }
  const landings: string[] = []
  const land = (via: string) => {
    landings.push(via)
    sh(repo, 'merge', '-q', '--no-ff', '-m', `Merge ${BRANCH}`, BRANCH)
    return { exit: 0, status: 'MERGED', line: `merge-train: MERGED ${BRANCH}` }
  }
  let ctxJob: Rec = {}
  await main(
    ['--dag', manifest, '--preflight-review', '--pool', 'local', '--append-window-sec', '0'].concat(
      o.argv ?? [],
    ),
    {
      env,
      cwd: repo,
      stdout: sink,
      stderr: sink,
      signalTarget: new EventEmitter(),
      poolNodes: [{ name: 'local', local: true }],
      runBatch: async (batch: Rec) => {
        const ctx = /--ctx '?([^' ]+)/.exec(String(batch.onJobDone))![1]!
        const wt = join(root, 'wt', STREAM)
        sh(repo, 'worktree', 'add', '-q', '-b', BRANCH, wt, base)
        commit(wt, 'docs/note.md', 'note\n', 'worker commit')
        const logPath = join(root, 'worker.log')
        writeFileSync(logPath, `[kovo-dispatch] DONE status=clean exit=0 stream=${STREAM}\n`)
        const at = { JOB_NAME: STREAM, JOB_EXIT: '0', JOB_NODE: 'local', JOB_LOG: logPath }
        await runJobDone(['--ctx', ctx], {
          env: { ...env, ...at },
          stderr: sink,
          runKernelReview: (j: Rec, deps: Rec) => {
            ctxJob = j
            return runPreMergeChain(j, {
              ...deps,
              runGate: () => o.gate,
              runReview: () => ({ verdict: 'PASS', findings: [] }),
              runRepair: () => ({ ok: false, exit: 1 }),
            })
          },
        })
        return {
          exitCode: 0,
          jobs: [{ name: STREAM, exit: 0, node: null, logPath, tail: '' }],
        }
      },
      mergeTrain: {
        jobStarted: () => {},
        enqueue: async () => land('enqueue'),
        remerge: async (branch: string, node: DeclaredNodeTicket | null) =>
          land(`remerge:${remergeFacts(branch, null, null, node).kind}`),
        flakeRetry: async () => land('flake'),
      },
    },
  )
  const onMain = sh(repo, 'log', '--format=%s', 'main').includes('worker commit')
  return { landings, onMain, log, ctxJob }
}

const HOLDS = [
  { name: '--hold', argv: ['--hold'] },
  { name: '"hold": true', node: { hold: true } },
]

for (const { name, ...how } of HOLDS)
  test(`${name}: a preflight pool fault leaves the held branch off main`, async t => {
    const r = await run(t, { ...how, gate: FAULT })
    assert.equal(r.ctxJob.autoMerge, false, r.log)
    assert.match(r.log, /PREFLIGHT_INFRA_FAULT job=held-note/)
    assert.deepEqual({ landings: r.landings, onMain: r.onMain }, { landings: [], onMain: false })
  })

test('a held node whose preflight fails with a verdict stays on its branch', async t => {
  const r = await run(t, { argv: ['--hold'], gate: RED })
  assert.match(r.log, /PREFLIGHT_REVIEW_FAILED job=held-note/)
  assert.deepEqual({ landings: r.landings, onMain: r.onMain }, { landings: [], onMain: false })
})

test('a node that lands by default is still re-landed after the same fault', async t => {
  const r = await run(t, { gate: FAULT })
  assert.equal(r.ctxJob.autoMerge, true, r.log)
  assert.deepEqual(
    { landings: r.landings, onMain: r.onMain },
    { landings: ['remerge:node_declared'], onMain: true },
  )
})
