/**
 * One `--dag` dispatcher as a real process: the real runner, `meta.json`, branch wait, exclusive gate and claims. Only the
 * coding worker is a stand-in. Every line it says is in `<dir>/<run>.log` before the next step.
 *
 * argv: <dir> <run> <stop>. `<dir>/<run>.json` holds the jobs. The process kills itself after its `stop`-th change of a file
 * under `dag-runs` (0 = never).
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
    if (!String(args[0]).includes('/dag-runs/')) return
    changes += 1
    if (changes === Number(stop)) process.kill(process.pid, 'SIGKILL')
  }
const rename = counted(fs.renameSync)
fs.renameSync = (from, to) => {
  if (diskFull && String(to).endsWith('meta.json')) throw new Error('ENOSPC: no space left')
  rename(from, to)
}
fs.rmSync = counted(fs.rmSync)
syncBuiltinESMExports()

type Rec = Record<string, any>
const load = async (name: string) =>
  (await import(new URL(`../../scripts/lib/${name}`, import.meta.url).href)) as Rec
const { runDagDispatch } = await load('kovo-dispatch-dag.mjs')
const { openDagRun, dagRunsDir } = await load('kovo-dispatch-dag-inbox.mts')
const { nodeExclusiveWaiter, nodeQueueWaiter } = await load('kovo-dispatch-lease-queue.mts')

/** Lands `agents/<stream>` on main. Its commit is newer than every wait for it: git keeps whole seconds only. */
function land(stream: string) {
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
  sh(repo, 'merge', '-q', '--no-ff', '-m', `Merge agents/${stream}`, `agents/${stream}`)
}

const { env } = process
const { jobs, lands, fills } = JSON.parse(fs.readFileSync(join(dir, `${run}.json`), 'utf8')) as {
  jobs: Rec[]
  /** The branch this process lands itself once its own job waits for it. */
  lands: string | null
  /** The disk is full from the end of the branch wait on. */
  fills: boolean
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
      jobs: o.jobs.map((j: Rec) => ({ branch: `agents/${j.stream}`, autoMerge: null })),
    }),
    executePlan: async (_plan: Rec, o: Rec) => {
      const { stream } = o.jobs[0]
      say(`BODY_START ${stream}`)
      while (!fs.existsSync(join(dir, `finish-${stream}`)))
        await new Promise(r => setTimeout(r, 10))
      land(stream)
      say(`BODY_END ${stream}`)
      const row = { stream, branch: `agents/${stream}`, mode: 'implement', exit: 0, detail: null }
      return { exitCode: 0, rows: [row] }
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
