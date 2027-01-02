/**
 * One `--dag` dispatcher as a real process: the real runner, `meta.json`, branch wait, exclusive gate and claims. Only the
 * coding worker is a stand-in. Every line it says is in `<dir>/<run>.log` before the next step.
 *
 * argv: <dir> <run> <stop>. `<dir>/<run>.json` holds the jobs. The process kills itself after its `stop`-th change of a file
 * under `dag-runs` or of the merge queue (0 = never).
 */
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { join } from 'node:path'
import { commit, sh } from './no-commits-fixture.ts'

const [dir, run, stop] = process.argv.slice(2) as [string, string, string]
const repo = join(dir, 'repo')
const say = (line: string) => fs.appendFileSync(join(dir, `${run}.log`), `${line}\n`)

let changes = 0
let diskFull = false
const counted =
  <A extends [fs.PathLike, ...unknown[]]>(change: (...args: A) => void) =>
  (...args: A) => {
    change(...args)
    if (!/\/dag-runs\/|\/merge-train-queue\.json/.test(String(args[0]))) return
    changes += 1
    if (changes === Number(stop)) process.kill(process.pid, 'SIGKILL')
  }
const rename = counted(fs.renameSync)
/** Stops the whole process, as a slow machine would, until the test lets it go on. */
const pauseAt = (at: string) => {
  if (at !== pause) return
  say(`CLAIM_PAUSED ${at}`)
  const cell = new Int32Array(new SharedArrayBuffer(4))
  while (!fs.existsSync(join(dir, 'claim-go'))) Atomics.wait(cell, 0, 0, 10)
}
fs.renameSync = (from, to) => {
  if (diskFull && String(to).endsWith('meta.json')) throw new Error('ENOSPC: no space left')
  const claims = /\/\.queue-claims\/.*\.json$/.test(String(to))
  if (claims) pauseAt('before')
  rename(from, to)
  if (claims) pauseAt('after')
}
fs.rmSync = counted(fs.rmSync)
syncBuiltinESMExports()

type Rec = Record<string, any>
const load = async (name: string) =>
  (await import(new URL(`../../scripts/lib/${name}`, import.meta.url).href)) as Rec
const { runDagDispatch } = await load('kovo-dispatch-dag.mjs')
const { openDagRun, dagRunsDir } = await load('kovo-dispatch-dag-inbox.mts')
const { nodeExclusiveWaiter } = await load('kovo-dispatch-exclusive-gate.mts')
const { nodeQueueWaiter } = await load('kovo-dispatch-lease-queue.mts')

/** Cuts `agents/<stream>`. Its commit is newer than every wait for it: git keeps whole seconds only. */
function cut(stream: string) {
  sh(repo, 'checkout', '-q', '-b', `agents/${stream}`)
  commit(repo, `src/${stream}.ts`, `export const name = '${stream}'\n`, stream)
  const date = `${Math.floor(Date.now() / 1000) + 5} +0000`
  sh(
    repo,
    '-c',
    `alias.at=!GIT_COMMITTER_DATE='${date}' git`,
    'at',
    'commit',
    '-q',
    '--amend',
    '--no-edit',
  )
  sh(repo, 'checkout', '-q', 'main')
}
const merge = (stream: string) =>
  sh(repo, 'merge', '-q', '--no-ff', '-m', `Merge agents/${stream}`, `agents/${stream}`)
function land(stream: string) {
  cut(stream)
  merge(stream)
}
const fileAt = async (name: string) => {
  while (!fs.existsSync(join(dir, name))) await new Promise(r => setTimeout(r, 10))
}
/** Also in the one log all runs share, so a test sees the order of work across runs. */
const work = (line: string) => {
  fs.appendFileSync(join(dir, 'work.log'), `${line}\n`)
  say(line)
}

const { env } = process
const { jobs, lands, fills, pause, ends } = {
  ...{ pause: 'never', ends: {} },
  ...JSON.parse(fs.readFileSync(join(dir, `${run}.json`), 'utf8')),
} as {
  jobs: Rec[]
  /** The branch this process lands itself once its own job waits for it. */
  lands: string | null
  /** The disk is full from the end of the branch wait on. */
  fills: boolean
  /** Stop `before` or `after` a claim file appears, until `<dir>/claim-go` exists. */
  pause: 'never' | 'before' | 'after'
  /**
   * How a job ends, by its stream, when it does not just land. `retried`: its landing faults and the retry waits for
   * `<dir>/land-<stream>`. `queued`: its merge ticket still waits when the job gives up waiting for it.
   */
  ends: Record<string, 'retried' | 'queued'>
}
const nodes = jobs.map(j => ({
  ...{ kind: 'job', dependsOn: [], ...j },
  job: { stream: j.id, promptFile: 'p.md', model: 'opus', mode: 'implement' },
}))
const queue = {
  repoDir: repo,
  stateDir: dagRunsDir(env),
  say: (line: string) => {
    say(line)
    if (fills && line.includes('QUEUE_READY')) diskFull = true
    if (lands !== null && line.includes(`QUEUE_WAIT id=`) && line.includes(lands)) land(lands)
  },
}
const waits = { queuePollMs: 50 }
const exit = await runDagDispatch(
  { dag: nodes, jobs: nodes.map(n => n.job), autoMerge: true, targetBranch: null },
  {
    planFor: (o: Rec) => ({
      repoRoot: repo,
      baseSha: sh(repo, 'rev-parse', 'main'),
      targetBranch: null,
      jobs: o.jobs.map((j: Rec) => ({
        branch: `agents/${j.stream}`,
        autoMerge: ends[j.stream] === 'retried' ? true : null,
      })),
    }),
    executePlan: async (_plan: Rec, o: Rec) => {
      const { stream } = o.jobs[0]
      const branch = `agents/${stream}`
      const row = (exit: number, detail: string | null) => ({
        exitCode: exit,
        rows: [{ stream, branch, mode: 'implement', exit, detail }],
      })
      work(`BODY_START ${stream}`)
      await fileAt(`finish-${stream}`)
      if (ends[stream] === 'retried') {
        cut(stream)
        return row(1, 'preflight-infra-fault')
      }
      if (ends[stream] === 'queued') {
        cut(stream)
        const { enqueueBranch } = await load('merge-train-queue-store.mts')
        enqueueBranch({ branch, sha: sh(repo, 'rev-parse', branch) }, { env })
        return row(1, 'still-queued')
      }
      land(stream)
      work(`BODY_END ${stream}`)
      return row(0, null)
    },
    remerge: async (branch: string) => {
      const stream = branch.slice('agents/'.length)
      say(`RETRY_START ${stream}`)
      await fileAt(`land-${stream}`)
      merge(stream)
      work(`BODY_END ${stream}`)
      return { exit: 0 }
    },
    openLiveRun: () =>
      openDagRun({
        ...{ env, repo, baseRef: 'main', waveTitle: 'w', appendWindowSec: 0, say },
        kernelFlags: { allowKernel: false, kernelReview: false },
      }),
    queueWait: nodeQueueWaiter(waits, queue),
    exclusiveWait: nodeExclusiveWaiter(waits, queue),
    leaseTouchedFiles: () => [],
    poolOk: () => true,
    env,
    stdout: { write: say },
    stderr: { write: say },
    signalTarget: {},
  },
)
say(`RESULT ${exit}`)
process.exit(0)
