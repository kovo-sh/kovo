// A job record names a pid. The system hands a pid out again, so another program of the user can have it now. When the system cannot
// say which program it is (no `ps`, a PowerShell that fails), Kovo must leave that program alone.
// Windows and macOS are played here by the answer of their own question program; the records, programs and signals are real.
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { signalJob } from '../packages/cli/src/background-job.mjs'
import { spawnAsync, startForTest } from './helpers/spawn-async.ts'

const MODULE = pathToFileURL(
  join(dirname(fileURLToPath(import.meta.url)), '../packages/cli/src/background-job.mjs'),
).href

/** Runs in its own process, because the CLI reads the platform once, when it is loaded. */
const COMMAND = `
const [platform, ending, home, pid, identity] = process.argv.slice(1)
import { readFileSync } from 'node:fs'
const real = process.platform
Object.defineProperty(process, 'platform', { value: platform })
await import(new URL('./process-identity.mjs', ${JSON.stringify(MODULE)}))
Object.defineProperty(process, 'platform', { value: real })
const jobs = await import(${JSON.stringify(MODULE)})
const isAlive = target => { try { process.kill(target, 0); return true } catch { return false } }
const began = Date.now()
let slept = 0
// Each answer of the system that says so took 15 seconds.
const slow = () => { try { return readFileSync(process.env.HOME + '/slow', 'utf8').length * 15_000 } catch { return 0 } }
const now = () => began + slept + slow()
const signalled = []
const port = {
  isAlive, now, sleep: async ms => { slept += ms; await new Promise(done => setTimeout(done, 20)) },
  kill: target => { process.kill(target, 'SIGTERM'); signalled.push(Math.abs(target)) },
}
jobs.publishJob(home, 'start', {
  schema: jobs.JOB_SCHEMA, kind: 'running', pid: Number(pid), identity, task: { kind: 'start' },
  startedAt: began - 60_000, progress: { label: 'starting Kovo', step: 1, steps: 2 },
})
const answer = ending === 'one job'
  ? await jobs.endJob(home, 'start', port, () => 'The user stopped it.', 'told')
  : jobs.stopAllJobs(home, port, 'Kovo was removed.')
process.stdout.write(JSON.stringify({ signalled, answer, waited: slept, left: jobs.readJob(home, 'start')?.kind ?? null }))
`

const SYSTEMS = {
  darwin: { asks: 'ps', started: 'Thu Jan  1 09:00:00 2026', earlier: 'Wed Dec 31 09:00:00 2025' },
  win32: { asks: 'powershell.exe', started: '639028620000000000', earlier: '639027756000000000' },
}

const groupRuns = pid => {
  try {
    return process.kill(-pid, 0)
  } catch {
    return false
  }
}

/** Ends the recorded job on `platform` and says which programs got a signal. `late`: what the system does before it answers. */
async function signalledBy(t, { platform, ending, answer, recorded, late = () => '' }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-stranger-'))
  // With a program of its own, as a job has docker and compose.
  const own = { cwd: tmpdir(), env: process.env }
  const { child: program } = startForTest(t, 'sh', ['-c', 'sleep 300 & wait'], own)
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const asks = join(dir, SYSTEMS[platform].asks)
  writeFileSync(
    asks,
    answer === null
      ? '#!/bin/sh\necho "not available" >&2\nexit 1\n'
      : `#!/bin/sh\n${late(program.pid)}\necho "${answer}"\n`,
  )
  chmodSync(asks, 0o700)
  const args = [
    '--input-type=module',
    '-e',
    COMMAND,
    '--',
    platform,
    ending,
    join(dir, 'home'),
    String(program.pid),
    recorded,
  ]
  const env = { ...process.env, PATH: `${dir}${delimiter}${process.env.PATH}`, HOME: dir }
  const run = await spawnAsync(t, process.execPath, args, { cwd: dir, env, signal: t.signal })
  assert.equal(run.status, 0, run.stderr)
  return { ...JSON.parse(run.stdout), pid: program.pid }
}

for (const [platform, { started, earlier }] of Object.entries(SYSTEMS))
  for (const ending of ['one job', 'all jobs'])
    describe(`${platform}, ending ${ending}`, () => {
      test('the own process of the job gets the signal', async t => {
        const own = { platform, ending, answer: started, recorded: started }
        // A system that answers late answers.
        const { signalled, pid, answer } = await signalledBy(t, { ...own, late: () => 'sleep 0.3' })
        assert.deepEqual(signalled, [pid])
        if (ending === 'all jobs') assert.deepEqual(answer, { stopped: ['start'], unsure: [] })
        else assert.equal(answer.kind, 'ended')
        while (groupRuns(pid)) await delay(5, undefined, { signal: t.signal })
      })
      test('another program that has the pid now is left alone when the system says so', async t => {
        const { signalled } = await signalledBy(t, {
          platform,
          ending,
          answer: started,
          recorded: earlier,
        })
        assert.deepEqual(signalled, [])
      })
      test('another program that has the pid now is left alone when the system does not answer', async t => {
        const { signalled, answer, waited, left } = await signalledBy(t, {
          platform,
          ending,
          answer: null,
          recorded: earlier,
        })
        assert.deepEqual(signalled, [])
        assert.deepEqual(
          [waited, left],
          [0, 'running'],
          'nothing is waited for, and the record stays',
        )
        if (ending === 'one job') assert.equal(answer.kind, 'outlived')
        else assert.deepEqual(answer.stopped, [])
        assert.match(String(answer.unsure), /the system does not say whose process that is/)
      })
    })

const MAC = { platform: 'darwin', answer: SYSTEMS.darwin.started, recorded: SYSTEMS.darwin.started }

test('a system that takes 15 s for each answer leaves the job its time to end', async t => {
  const late = () => 'printf x >> "$HOME/slow"'
  const { signalled, pid, answer } = await signalledBy(t, { ...MAC, ending: 'one job', late })
  assert.deepEqual([signalled, answer.kind], [[pid], 'ended'])
})

/** At the second question the job is gone; `first`: what happened to its record before that. */
const goneMeanwhile =
  (first = ':') =>
  pid =>
    `if [ -e "$HOME/asked" ]; then
  ${first}
  kill -- -${pid}
  while kill -0 ${pid} 2>/dev/null; do sleep 0.02; done
  exit 1
fi
: > "$HOME/asked"`

test('a job that ends while the system is asked leaves no end for the next install', async t => {
  const late = goneMeanwhile()
  const { signalled, answer, left } = await signalledBy(t, { ...MAC, ending: 'all jobs', late })
  assert.deepEqual([signalled, answer, left], [[], { stopped: [], unsure: [] }, null])
})

test('the next job that took the name while the system is asked keeps its record', async t => {
  const record = '"$HOME/home/run/start.json"'
  const late = goneMeanwhile(
    `sed 's/"startedAt":[0-9]*/"startedAt":1/' ${record} > "$HOME/next"; mv "$HOME/next" ${record}`,
  )
  const { signalled, left } = await signalledBy(t, { ...MAC, ending: 'all jobs', late })
  assert.deepEqual([signalled, left], [[], 'running'])
})

test('a signal goes to the process group of a job, and on Windows, which has none, to its process', t => {
  const { platform } = process
  t.after(() => Object.defineProperty(process, 'platform', { value: platform }))
  const targets = ['linux', 'darwin', 'win32'].map(value => {
    Object.defineProperty(process, 'platform', { value })
    const got = []
    signalJob(4711, pid => got.push(pid))
    return got
  })
  assert.deepEqual(targets, [[-4711], [-4711], [4711]])
})
