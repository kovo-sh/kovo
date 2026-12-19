/**
 * `kovo setup` across a Windows restart (hermetic: recorded fakes, inline jobs, temp homes): a "Later" model-key
 * choice survives the restart, `kovo status` names the image-load progress, the "Kovo setup"
 * window keeps polling a running job with progress lines, and every `--json` remediation keeps `--json`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { harness, parkedWindows, waitingSignIn } from './helpers/cli-setup-harness.ts'

const jobsModule = '../packages/cli/src/setup-jobs.mjs'
const jobs = await import(jobsModule)

/** Every remediation command of a `--json` envelope must itself use `--json`. */
function assertJsonCommands(envelope: { remediation: { command: string | null }[] } | null) {
  assert.ok(envelope, 'a --json call prints an envelope')
  for (const { command } of envelope.remediation)
    if (command !== null)
      assert.ok(command.split(' ').includes('--json'), `missing --json: ${command}`)
}

/** Pretend another process (our parent) holds the setup lock with `record`, so status reports a live run. */
function foreignLock(home: string, record: Record<string, unknown>) {
  mkdirSync(join(home, 'run'), { recursive: true })
  const lock = { pid: process.ppid, startedAt: new Date().toISOString(), ...record }
  writeFileSync(join(home, 'run', 'setup.lock'), JSON.stringify(lock))
}

test('--skip-model-key given before the Windows restart is persisted and honored by the resume window', async t => {
  const { cli, setup, state, stateFile } = parkedWindows(t)
  const signIns: string[] = []
  setup.browserSignIn = async () => {
    signIns.push('sign_in')
    return waitingSignIn()
  }
  assert.equal((await cli(['setup', '--json', '--skip-model-key', '--app-current'])).code, 3)
  assert.equal(JSON.parse(readFileSync(stateFile, 'utf8')).modelKeyChoice, 'skip')
  // The agent relays "Later" without repeating --skip-model-key.
  assert.equal((await cli(['setup', '--json', '--restart-later'])).code, 3)
  state.rebooted = true
  const window = await cli(['setup', '--resume'], { env: { KOVO_SETUP_WINDOW: '1' } })
  assert.equal(window.code, 0, window.stderr)
  assert.deepEqual(signIns, [], 'OpenRouter sign-in never opened for a "Later" user')
  // Only steps that run are printed: the skipped key and the app picked before the restart are not.
  assert.doesNotMatch(window.stderr, /Connecting OpenRouter/)
  assert.doesNotMatch(window.stderr, /Choosing the app/)
  assert.match(window.stderr, /Starting Kovo/)
  const saved = JSON.parse(readFileSync(stateFile, 'utf8'))
  assert.equal(saved.steps.model_key.status, 'skipped')
  assert.equal(saved.steps.ready.status, 'done')
})

test('an explicit --key-stdin overrides an earlier persisted skip', async t => {
  const { cli, calls, stateFile } = harness(t)
  const skip = await cli(['setup', '--json', '--skip-model-key'])
  assert.equal(skip.code, 3, 'stops at the app choice')
  assert.equal(JSON.parse(readFileSync(stateFile, 'utf8')).modelKeyChoice, 'skip')
  calls.length = 0
  assert.equal((await cli(['setup', '--json', '--key-stdin', '--app-current'])).code, 0)
  const saved = JSON.parse(readFileSync(stateFile, 'utf8'))
  assert.equal(saved.modelKeyChoice, 'ask')
  assert.ok(calls.includes('model_key_direct'), 'the piped key was used')
  assert.equal(saved.steps.model_key.status, 'done')
})

test('kovo status shows the start job image-load progress (image N of M, MB) of a live setup run', async t => {
  const { cli, home } = harness(t, 'win32')
  foreignLock(home, { step: 'start' })
  const progress = { label: 'loading Kovo image 1 of 2 (812 MB)', step: 2, total: 3 }
  const job = {
    schema: 'kovo.job/v1',
    kind: 'running',
    pid: process.pid,
    task: { kind: 'start' },
    startedAt: Date.now(),
    progress,
  }
  writeFileSync(join(home, 'run', 'start.json'), JSON.stringify(job))
  const status = await cli(['status', '--json'])
  assert.match(status.data.message, /loading Kovo image 1 of 2 \(812 MB\) \(step 2 of 3\)/)
  assert.deepEqual(status.data.job.progress, progress)
})

test('the resume window keeps polling a running start job and prints each image-load progress line once', async t => {
  const { cli, setup, state } = parkedWindows(t)
  assert.equal((await cli(['setup', '--json', '--skip-model-key', '--app-current'])).code, 3)
  assert.equal((await cli(['setup', '--json', '--restart-later'])).code, 3)
  state.rebooted = true
  let clock = 1_000_000
  let sleeps = 0
  let finish: (() => Promise<void>) | null = null
  let jobHome = ''
  const publish = (label: string) =>
    writeFileSync(
      join(jobHome, 'run', 'start.json'),
      JSON.stringify({
        schema: 'kovo.job/v1',
        kind: 'running',
        pid: process.pid,
        task: { kind: 'start' },
        startedAt: clock,
        progress: { label, step: 2, total: 3 },
      }),
    )
  setup.spawnJob =
    (ctx: unknown, deps: unknown) =>
    async (home: string, name: string, task: unknown, startedAt: number) => {
      if (name !== 'start') {
        await jobs.runJobTask(ctx, home, name, task, deps, startedAt)
        return process.pid
      }
      jobHome = home
      publish('loading Kovo image 1 of 2 (812 MB)')
      finish = () => jobs.runJobTask(ctx, home, name, task, deps, startedAt)
      return process.pid
    }
  const sleep = async () => {
    clock += 30_000
    sleeps += 1
    if (sleeps === 2) publish('loading Kovo image 2 of 2 (95 MB)')
    if (sleeps === 4) await finish!()
  }
  const window = await cli(['setup', '--resume'], {
    env: { KOVO_SETUP_WINDOW: '1' },
    now: () => clock,
    sleep,
  })
  assert.equal(window.code, 0, window.stderr)
  const lines = window.stderr.split('\n')
  assert.equal(lines.filter(l => l.includes('image 1 of 2 (812 MB)')).length, 1)
  assert.equal(lines.filter(l => l.includes('image 2 of 2 (95 MB)')).length, 1)
  assert.equal(
    lines.filter(l => l.includes('[3/7] Starting Kovo')).length,
    1,
    'the step line is printed once',
  )
  assert.doesNotMatch(
    window.stderr,
    /Run `kovo setup --json` again/,
    'the window never asks to be re-run',
  )
})

test('every remediation command of a --json invocation includes --json', async t => {
  // Restart choices (status and setup).
  const parked = parkedWindows(t)
  parked.setup.browserSignIn = waitingSignIn
  assertJsonCommands((await parked.cli(['setup', '--json', '--app-current'])).envelope)
  assertJsonCommands((await parked.cli(['status', '--json'])).envelope)
  // App choice, OpenRouter sign-in wait, undelivered dashboard and skip follow-ups.
  const linux = harness(t)
  linux.setup.listCandidates = async () => [{ kind: 'ask_folder' }]
  assertJsonCommands((await linux.cli(['setup', '--json', '--skip-model-key'])).envelope)
  const signIn = harness(t)
  signIn.setup.browserSignIn = waitingSignIn
  assertJsonCommands((await signIn.cli(['setup', '--json'])).envelope)
  const undelivered = harness(t)
  undelivered.setup.presentDashboard = async () => false
  const done = await undelivered.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.code, 0, done.stderr)
  assert.ok(done.envelope!.remediation.some(r => r.command === 'kovo login --json'))
  assertJsonCommands(done.envelope)
  // A corrupt state file's reset hint and a busy setup lock.
  writeFileSync(undelivered.stateFile, '{')
  assertJsonCommands((await undelivered.cli(['status', '--json'])).envelope)
  foreignLock(signIn.home, { step: 'model_key' })
  assertJsonCommands((await signIn.cli(['setup', '--json'])).envelope)
})

test('without --json the printed commands are left as written', async t => {
  const { cli, setup } = parkedWindows(t)
  setup.browserSignIn = waitingSignIn
  const human = await cli(['setup', '--app-current'], { setup: { interactive: false } })
  assert.match(human.stderr, /\(kovo setup --restart-now\)/)
  assert.doesNotMatch(human.stderr, /--restart-now --json/)
})
