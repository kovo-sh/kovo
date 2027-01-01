/**
 * The jobs of labs, each in a process of its own, so that a stop of one really ends it and nothing else. The process runs Kovo's real job
 * around a start that begins as the real one does. Docker and the programs of the computer are those of the test: it asks for them in
 * lines of JSON.
 */
import { createInterface } from 'node:readline'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { LAB_COMPOSE_FILE, labProjectName } from '../../packages/cli/src/lab-boot.mjs'
import { LABS_JOB } from '../../packages/cli/src/lab-held-files.mjs'
import { readLabRecord } from '../../packages/cli/src/lab-record.mjs'
import { beginStart } from '../../packages/cli/src/lab-stop.mjs'
import { startApart } from '../../packages/cli/src/nested-labs.mjs'
import { jobDeps, runJobTask } from '../../packages/cli/src/setup-jobs.mjs'
import { createContext } from '../../packages/cli/src/util.mjs'
import { recordLab } from './lab-computer.mjs'
import { portsOf, READY } from './lab-jobs.mjs'
import { startForTest } from './spawn-async.ts'

const ENTRY = fileURLToPath(import.meta.url)

/**
 * @param {any} pc a computer of `lab-computer.mjs` with jobs (`withJobs`) @param {() => number} tookMs how long the next start takes
 * @param {(did: { ms: number, rounds: number, docker: number }) => void} [onPause] hears of each pause of the job that starts labs in turn:
 *   how long it was to be, and what that job did since the one before: its looks at the jobs, and what it asked Docker
 */
export function withJobProcesses(t, pc, tookMs, onPause = () => {}) {
  const { world, labs } = pc
  const isOn = () => world.on && world.engine
  const off = { code: 1, stdout: '', stderr: 'no Docker answers' }
  const answers = {
    docker: words => (isOn() ? labs.engine.docker(words) : off),
    compose: words => (isOn() ? labs.engine.compose(words) : off),
    sandbox: (...call) => labs.engine.sandbox.runner(...call),
    runner: (...call) => world.runner(...call),
    runs: repo => labs.runs(labProjectName(repo)),
    up: repo => {
      if (!isOn()) return
      labs.up(labProjectName(repo))
      if (readLabRecord(pc.home, labProjectName(repo)) === null) recordLab(pc.home, repo)
    },
    spawn: (...job) => spawnJob(...job),
    pause: onPause,
  }
  const spawnJob = async (home, name, task, startedAt) => {
    const { homedir, platform } = pc
    const job = { home, name, task, startedAt, homedir, platform, tookMs: tookMs() }
    const { child } = startForTest(t, process.execPath, [ENTRY, JSON.stringify(job)], {
      ...{ cwd: homedir, env: process.env, stdin: 'pipe' },
    })
    // One that was ended reads no answer any more.
    child.stdin.on('error', () => {})
    child.stderr.pipe(process.stderr)
    createInterface({ input: child.stdout }).on('line', async line => {
      const { id, what, call } = JSON.parse(line)
      child.stdin.write(
        `${JSON.stringify({ id, answer: (await answers[what](...call)) ?? null })}\n`,
      )
    })
    return child.pid
  }
  world.setup.spawnJob = () => spawnJob
}

async function main({ home, name, task, startedAt, homedir, platform, tookMs }) {
  const waiting = new Map()
  createInterface({ input: process.stdin }).on('line', line => {
    const { id, answer } = JSON.parse(line)
    waiting.get(id)(answer)
    waiting.delete(id)
  })
  let asked = 0
  const ask =
    what =>
    (...call) =>
      new Promise(resolve => {
        waiting.set(++asked, resolve)
        process.stdout.write(`${JSON.stringify({ id: asked, what, call })}\n`)
      })
  /** The looks at the clock, one or more at each round of a loop, and the questions to Docker since the last pause. */
  let did = { rounds: 0, docker: 0 }
  const sleep = async ms => {
    if (name === LABS_JOB) await ask('pause')({ ms, ...did })
    did = { rounds: 0, docker: 0 }
    await delay(5)
  }
  const docker =
    what =>
    (...call) => {
      did.docker += Number(['ps', 'container'].includes(call[0][0]))
      return ask(what)(...call)
    }
  const engine = {
    ...{ kovoProject: 'kovo', docker: docker('docker'), compose: docker('compose') },
    sandbox: { now: Date.now, sleep, homedir, env: {}, err: () => {}, runner: ask('sandbox') },
  }
  const begin = async repo => {
    const project = labProjectName(repo)
    const begun = await beginStart(engine, home, project, repo, LAB_COMPOSE_FILE)
    if (begun.kind === 'failed') throw new Error(begun.reason)
    await delay(tookMs)
    await ask('up')(repo)
    return READY
  }
  const refused = ({ reason, fixes }) => ({
    ...{ kind: 'failed', stage: 'start', fixBy: 'kovo', services: [], logs: [], hint: reason },
    ...{ fixes, baseImageRegistries: [], credentialChecks: [], blockedHosts: [] },
    buildHosts: { kind: 'not_built' },
  })
  // The real look at the folders and at the labs around this one.
  const otherFolder = task.kind === 'lab_restore' ? 'refuse' : 'start'
  const start = (own, { repo, sameApp = null }) =>
    startApart(own, { engine, home, repo, otherFolder, sameApp }, refused, () => begin(repo))
  const ctx = createContext({
    ...{ env: { PATH: `${homedir}/no-programs` }, homedir, cwd: homedir, platform, sleep },
    ...{ runner: ask('runner'), stdout: () => {}, stderr: () => {} },
    request: async () => ({ status: 200, text: '{"status":"ok"}' }),
    now: () => (did.rounds++, Date.now()),
  })
  const ports = { ...jobDeps, ...portsOf(ask('runs')), labBoot: start, labRestore: start }
  const deps = { ...ports, labEngine: () => engine, spawnJob: () => ask('spawn') }
  await runJobTask(ctx, home, name, task, deps, startedAt)
}

if (process.argv[1] === ENTRY) {
  await main(JSON.parse(process.argv[2]))
  process.exit(0)
}
