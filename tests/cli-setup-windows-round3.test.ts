/**
 * `kovo setup` on Windows, round-3 fixes (hermetic: recorded fakes, jobs run in-process, temp homes): the UAC
 * dialog never blocks a `--json` call (the sandbox install is a background job whose waiting state every surface
 * shows), only steps that run are printed, and "Later" for the key stops the browser sign-in listener.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { harness } from './helpers/cli-setup-harness.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const jobsModule = '../packages/cli/src/setup-jobs.mjs'
const jobs = await import(jobsModule)
const windowsModule = '../packages/cli/src/runtime/windows.mjs'
const UAC: string = (await import(windowsModule)).UAC_WAITING

/** A Windows harness whose sandbox install waits on the UAC dialog until `approve()`; the job runs in-process. */
function uacHarness(t: Parameters<typeof harness>[0]) {
  const h = harness(t, 'win32')
  let approve: () => void = () => assert.fail('the install never reached the dialog')
  const dialog = new Promise<void>(resolve => {
    approve = resolve
  })
  let job: Promise<void> | null = null
  h.setup.runtime = ((ctx: { onRuntimeNotice: (event: object) => void }) => ({
    install: async () => {
      h.calls.push('runtime')
      ctx.onRuntimeNotice({ kind: 'uac_waiting', message: UAC })
      await dialog
      ctx.onRuntimeNotice({ kind: 'uac_settled' })
      return h.readyRuntime
    },
    detect: async () => h.readyRuntime,
    ensureRunning: async () => h.readyRuntime,
  })) as unknown as typeof h.setup.runtime
  // The runtime job keeps running after the call returns (like the detached job); other jobs finish inline.
  h.setup.spawnJob =
    (ctx: unknown, deps: unknown) =>
    async (home: string, name: string, task: unknown, startedAt: number) => {
      const run = jobs.runJobTask(ctx, home, name, task, deps, startedAt)
      if (name === 'runtime') job = run
      else await run
      return process.pid
    }
  return { ...h, approve: () => approve(), job: () => job }
}

test('the first setup --json returns at once while the UAC dialog is open; status and the next call report it', async t => {
  const h = uacHarness(t)
  const started = Date.now()
  const first = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  checkPerfBudget({
    file: import.meta.filename,
    name: 'setup-returns-while-uac-open',
    ms: Date.now() - started,
    budgetMs: 10_000,
  })
  assert.equal(first.envelope!.status, 'needs_human')
  assert.match(first.data.message, new RegExp(`^${UAC} on this computer\\.`))
  assert.equal(first.data.job.progress.label, UAC)
  assert.deepEqual(first.data.next, {
    kind: 'running',
    step: 'runtime',
    command: 'kovo setup --json',
  })
  assert.ok(first.envelope!.remediation.every(r => r.command === 'kovo setup --json'))

  const status = await h.cli(['status', '--json'])
  assert.equal(status.envelope!.status, 'ok')
  assert.match(status.data.message, new RegExp(`^${UAC}\\.`))
  assert.equal(status.data.next.kind, 'running')
  assert.equal(status.data.job.progress.label, UAC)

  h.approve()
  await h.job()
  const done = await h.cli(['setup', '--json', '--app-current'])
  assert.equal(done.code, 0, JSON.stringify(done.data))
  assert.equal(h.calls.filter(c => c === 'runtime').length, 1, 'one install, run by the job')
})

test('the setup window shows the UAC waiting line and keeps polling until the dialog is approved', async t => {
  const h = uacHarness(t)
  let clock = 1_000_000
  let sleeps = 0
  const window = await h.cli(['setup', '--resume', '--skip-model-key', '--app-current'], {
    env: { KOVO_SETUP_WINDOW: '1' },
    now: () => clock,
    sleep: async () => {
      clock += 1_000
      sleeps += 1
      if (sleeps === 6) {
        h.approve()
        await h.job()
      }
    },
  })
  assert.equal(window.code, 0, window.stderr)
  const lines = window.stderr.split('\n')
  assert.equal(lines.filter(l => l.includes(UAC)).length, 1, 'printed once while it waits')
  // Only steps that run are printed: the skipped key and the app given on the command line are not.
  assert.doesNotMatch(window.stderr, /Connecting OpenRouter/)
  assert.doesNotMatch(window.stderr, /Choosing the app/)
  assert.match(window.stderr, /\[2\/7\] Preparing the sandbox/)
})

test('a terminal run prints only the steps that run', async t => {
  const h = harness(t)
  const run = await h.cli(['setup', '--skip-model-key', '--app-current'])
  assert.equal(run.code, 0, run.stderr)
  assert.doesNotMatch(run.stderr, /Connecting OpenRouter/)
  assert.doesNotMatch(run.stderr, /Choosing the app/)
  assert.match(run.stderr, /\[kovo\] Starting the app in the lab/)
})

test('--skip-model-key stops a browser sign-in listener an earlier call started', async t => {
  const h = harness(t)
  const stopped: string[] = []
  Object.assign(h.setup, { stopSignInListener: (home: string) => stopped.push(home) })
  h.setup.listCandidates = async () => [{ kind: 'ask_folder' }]
  await h.cli(['setup', '--json'])
  assert.deepEqual(stopped, [], 'a call that asks for the key leaves its listener running')
  await h.cli(['setup', '--json', '--skip-model-key'])
  assert.deepEqual(stopped, [h.home])
})
