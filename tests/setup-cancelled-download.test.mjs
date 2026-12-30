// `kovo setup --runtime` while a background job still works for the sandbox chosen before: Kovo ends that job itself, so how it
// ended is no failure, and nothing it did counts for the new sandbox. The job is a real process, as in production.
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { startDetachedNode } from '../packages/cli/src/detached-process.mjs'
import { isPidAlive } from '../packages/cli/src/openrouter-signin.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const SETUP = ['setup', '--json', '--skip-model-key', '--app-current']
const PULLING = { label: "downloading Kovo's images (1 of 2, 505 MB)", step: 2, total: 3 }
const DIED = 'docker pull failed: Cannot connect to the Docker daemon at unix:///run/docker.sock'

/** A setup on native Docker whose job `kind` never ends by itself; every job after it runs with the harness's fakes. */
async function downloading(t, kind) {
  const h = harness(t)
  const inline = h.setup.spawnJob
  /** @type {{ pid: number } | null} */
  let slow = null
  const started = []
  h.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    started.push(task.kind)
    if (slow !== null || task.kind !== kind) return inline(ctx, deps)(home, name, task, startedAt)
    const entry = join(h.repo, 'download.mjs')
    writeFileSync(entry, 'setTimeout(() => {}, 60_000)')
    const pid = await startDetachedNode({ entry, payload: {}, env: process.env })
    t.after(() => isPidAlive(pid) && process.kill(pid, 'SIGKILL'))
    slow = { schema: JOB_SCHEMA, pid, identity: identityOf(pid), task, startedAt }
    publishJob(home, name, { ...slow, kind: 'running', progress: PULLING })
    return pid
  }
  const alive = () => isPidAlive(slow.pid)
  // The engine goes away under a job that is still at work, which then fails like any other pull.
  h.setup.stopSandbox = async (_ctx, home, engine) => {
    h.vm.push(`stop:${engine}`)
    const result = { kind: 'error', reason: DIED, fixes: [] }
    if (alive()) publishJob(home, kind, { ...slow, kind: 'finished', result })
    return { kind: 'stopped' }
  }
  // A poll waits 25 s for the job it starts: this clock runs fast.
  let now = Date.now()
  const clock = {
    now: () => now,
    sleep: async ms => {
      now += ms
      await new Promise(resolve => setTimeout(resolve, 5))
    },
  }
  const run = args => h.cli(args, clock)
  const first = await run([...SETUP, '--runtime', 'native'])
  assert.equal(first.data.next.kind, 'running', first.stdout)
  assert.equal(first.data.next.step, kind)
  assert.ok(alive())
  return { ...h, run, alive, started, slow: () => slow }
}

test('changing to the Kovo VM while Kovo downloads its images goes on in the same call', async t => {
  const h = await downloading(t, 'start')
  const switched = await h.run(['setup', '--json', '--runtime', 'vm'])
  assert.doesNotMatch(switched.stdout, /Cannot connect|stopped before it finished|started it again/)
  assert.equal(switched.envelope.status, 'ok', switched.stdout)
  assert.match(switched.data.message, /^Kovo now runs on the Kovo VM/)
  assert.equal(switched.data.complete, true)
  assert.equal(h.alive(), false, 'the download for the old sandbox has ended')
  assert.deepEqual(h.vm, ['stop:native', `mirror:${h.repo}`])
  assert.deepEqual(h.started, ['runtime', 'start', 'runtime', 'start', 'lab_boot'])
})

test('a download that failed just before the change is not told of the new sandbox either', async t => {
  const h = await downloading(t, 'start')
  process.kill(h.slow().pid, 'SIGKILL')
  while (h.alive()) await new Promise(resolve => setTimeout(resolve, 5))
  const result = { kind: 'error', reason: DIED, fixes: [] }
  publishJob(h.home, 'start', { ...h.slow(), kind: 'finished', result })
  const switched = await h.run(['setup', '--json', '--runtime', 'vm'])
  assert.equal(switched.data.complete, true, switched.stdout)
})

test('changing it while the sandbox itself is downloaded installs the new one, not the old one', async t => {
  const h = await downloading(t, 'runtime')
  const switched = await h.run(['setup', '--json', '--runtime', 'vm'])
  assert.equal(switched.data.complete, true, switched.stdout)
  assert.equal(h.alive(), false)
  assert.equal(h.vm[0], 'stop:native', 'what the ended job had started stops too')
  assert.deepEqual(h.started, ['runtime', 'runtime', 'start', 'lab_boot'])
})

test('clean twin: choosing the same sandbox again leaves its download alone', async t => {
  const h = await downloading(t, 'start')
  const same = await h.run(['setup', '--json', '--runtime', 'native'])
  assert.equal(same.data.next.kind, 'running', same.stdout)
  assert.ok(h.alive())
  assert.deepEqual(h.vm, [])
})

test('clean twin: a download that fails without a change is still reported', async t => {
  const h = await downloading(t, 'start')
  const result = { kind: 'error', reason: DIED, fixes: [] }
  publishJob(h.home, 'start', { ...h.slow(), kind: 'finished', result })
  const failed = await h.run(['setup', '--json'])
  assert.equal(failed.envelope.status, 'error')
  assert.match(failed.data.message, /Cannot connect to the Docker daemon/)
  assert.equal(readJob(h.home, 'start'), null)
})
