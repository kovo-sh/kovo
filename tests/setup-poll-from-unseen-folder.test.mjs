// `kovo setup` on Windows, called from a folder it cannot see or test (cmd.exe starts `kovo` in C:\Windows when the current
// folder is inside WSL or on the network). The "check again" command setup prints names no app, so once setup is under way it
// has to go on from there; only a call that would begin setup is refused.
// Hermetic: the real CLI over a temp home; the Windows runtime and its clock are fakes.
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import test from 'node:test'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { harness, parkedWindows } from './helpers/cli-setup-harness.ts'

const POLL = ['setup', '--json']
const LOST = { cwd: 'C:\\WINDOWS', env: { SYSTEMROOT: 'C:\\Windows' } }
const UBUNTU = String.raw`\\wsl.localhost\Ubuntu\home\u\app`
const IN_WSL = { cwd: UBUNTU, env: {} }
const UNSEEN = /cannot see your current folder|inside Ubuntu \(WSL\)/

/** What the real ports say in such a folder: git finds the WSL one only, and setup offers neither. */
function unseenFolder(h) {
  h.setup.gitTopLevel = async ({ cwd }) => (cwd === UBUNTU ? cwd : null)
  h.setup.listCandidates = async () => [{ kind: 'ask_folder' }]
}

/** A Windows setup whose sandbox install runs until `finish()`. */
function slowInstall(t) {
  const h = harness(t, 'win32')
  unseenFolder(h)
  const { install, ...runtime } = h.setup.runtime()
  let open
  const opened = new Promise(resolve => (open = resolve))
  h.setup.runtime = () => ({ ...runtime, install: () => opened.then(install) })
  const jobs = []
  h.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    const job = runJobTask(ctx, home, name, task, deps, startedAt)
    jobs.push(job)
    if (task.kind !== 'runtime') await job
    return process.pid
  }
  const finish = async () => {
    open()
    await Promise.all(jobs)
  }
  t.after(finish)
  let now = Date.now()
  const sleep = async ms => {
    now += ms
    await new Promise(resolve => setImmediate(resolve))
  }
  const run = (args, place) => h.cli(args, { ...place, now: () => now, sleep })
  return { ...h, run, finish }
}

for (const [where, place] of Object.entries({ 'a lost folder': LOST, 'a WSL folder': IN_WSL }))
  test(`setup's own poll command from ${where} reports the running job, then goes on to the app question`, async t => {
    const h = slowInstall(t)
    // Begun elsewhere, without an app: an app that the first call names is not asked about again.
    const first = await h.run([...POLL, '--skip-model-key'], {})
    assert.equal(first.data.next.kind, 'running', first.stdout)
    assert.equal(first.data.next.command, 'kovo setup --json')

    const poll = await h.run(POLL, place)
    assert.equal(poll.envelope.status, 'ok', poll.stdout)
    assert.deepEqual(poll.data.next, first.data.next)

    // The job ends between two polls: nothing runs any more, and the next poll still goes on.
    await h.finish()
    const after = await h.run(POLL, place)
    assert.equal(after.data.next.step, 'app', after.stdout)
    assert.match(after.data.message, /Which app should Kovo test/)
    assert.doesNotMatch(after.data.message, UNSEEN)
    assert.ok(h.calls.includes('start'))
  })

test('the restart choice setup prints works from a lost folder while no app is chosen', async t => {
  const h = parkedWindows(t)
  unseenFolder(h)
  const parked = await h.cli([...POLL, '--skip-model-key'])
  assert.match(parked.data.message, /Windows needs to restart/)
  assert.equal(JSON.parse(readFileSync(h.stateFile, 'utf8')).app, null)
  const later = await h.cli([...POLL, '--restart-later'], LOST)
  assert.match(later.data.message, /Restart Windows when you are ready/)
  assert.doesNotMatch(later.data.message, UNSEEN)
})

test('clean twin: a call that would begin setup, or that names the unseen folder, is still refused', async t => {
  for (const place of [LOST, IN_WSL]) {
    const h = slowInstall(t)
    const refused = async args => {
      const out = await h.run(args, place)
      assert.equal(out.envelope.status, 'needs_human', out.stdout)
      assert.match(out.data.message, UNSEEN)
    }
    await refused(POLL)
    assert.deepEqual(h.calls, [], 'no step ran')
    assert.equal(existsSync(h.stateFile), false)

    await h.run([...POLL, '--skip-model-key', '--app-folder', String.raw`C:\src\shop`], place)
    const before = readFileSync(h.stateFile, 'utf8')
    await refused([...POLL, '--app-current'])
    await refused([...POLL, '--reset'])
    assert.equal(readFileSync(h.stateFile, 'utf8'), before, 'a refused reset removes nothing')
  }
})

test('clean twin: a computer that failed the first check has nothing under way, so the folder is refused first', async t => {
  const h = harness(t, 'win32')
  unseenFolder(h)
  h.setup.preflight = async () => ({
    kind: 'blocked',
    reason: 'The disk is full.',
    remediation: [],
    facts: {},
    checks: [],
    warnings: [],
  })
  const failed = await h.cli([...POLL, '--app-folder', String.raw`C:\src\shop`], LOST)
  assert.match(failed.data.message, /disk is full/)
  assert.match((await h.cli(POLL, LOST)).data.message, UNSEEN)
})
