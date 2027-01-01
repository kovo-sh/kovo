// The overview of setup: the block an agent copies into its chat (`data.overview`), `kovo status` prints and `--watch` redraws.
// Pure states for the lines; the setup harness (fakes, temp home) for the answers that carry them; one real process for Ctrl+C.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { JOB_SCHEMA, publishJob } from '../packages/cli/src/background-job.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { UAC_WAITING } from '../packages/cli/src/runtime/windows-features.mjs'
import { overviewLines, standingOf } from '../packages/cli/src/setup-overview.mjs'
import {
  applyOutcome,
  initialSetupState,
  loadSetupState,
  saveSetupState,
  validateSetupState,
} from '../packages/cli/src/setup-state.mjs'
import { CHAT_MARKS, PLAIN_MARKS } from '../packages/cli/src/terminal-progress.mjs'
import { harness, signInUrl, waitingSignIn } from './helpers/cli-setup-harness.ts'
import { startForTest } from './helpers/spawn-async.ts'

const T0 = Date.parse('2026-12-30T10:00:00.000Z')
const DONE = { kind: 'done', details: {} }
const RUNNING = { kind: 'running', step: 'start', command: 'kovo status --json' }
const AMOUNT = { done: 65, total: 100, unit: 'bytes', percent: 65 }
const FAILED = { kind: 'failed', reason: 'No Docker.', remediation: [] }
const job = (progress, startedAt = T0 - 110_000) => ({
  kind: 'running',
  progress: { label: 'loading a secret sk-or-1', step: 1, total: 2, ...progress },
  startedAt: new Date(startedAt).toISOString(),
})

/** The first steps are done, each with its time. */
function passed(...times) {
  let state = initialSetupState(T0)
  const steps = ['preflight', 'runtime', 'start', 'model_key', 'app', 'lab_boot', 'ready']
  times.forEach((ms, n) => {
    const app = steps[n] === 'app' ? { app: { kind: 'url', url: 'http://localhost' } } : {}
    state = applyOutcome(state, steps[n], { ...DONE, ...app }, T0, ms)
  })
  return state
}

function block(state, data, { status = 'ok', columns = Infinity, marks = CHAT_MARKS } = {}) {
  const standing = standingOf(status, data, state)
  return overviewLines({ state, standing, key: 'missing' }, { now: T0, columns, marks })
}
const lineOf = (lines, title) => lines.find(line => line.includes(title))

test('work with a known amount has a bar, a percentage and the time so far', () => {
  const lines = block(passed(5_000, 93_000), { next: RUNNING, job: job({ amount: AMOUNT }) })
  assert.deepEqual(lines, [
    'Kovo setup  [######------------------]  2 of 7 steps done',
    '',
    ' ✓ Checking this computer        5 s',
    ' ✓ Preparing the sandbox         1 min 33 s',
    ' > Starting Kovo                 [######----] 65%  1 min 50 s so far',
    '   Connecting the AI model',
    '   Choosing the app              about a minute',
    '   Starting the app in the lab   typically a few minutes',
    '   Finishing setup               a few seconds',
  ])
})

test('without a known amount there is no percentage, and without a known start no time', () => {
  const state = passed(5_000, 93_000)
  const line = data => lineOf(block(state, { next: RUNNING, ...data }), 'Starting Kovo')
  assert.match(line({ job: job({}) }), /Kovo +1 min 50 s so far$/)
  const setupRun = { step: 'start', stepStartedAt: new Date(T0 - 3_000).toISOString() }
  assert.match(line({ setupRun }), /Kovo +3 s so far$/)
  assert.match(line({ setupRun: { step: 'start' } }), /Kovo +at work$/)
})

test('a step that waits for the user, a failed one, a skipped one and the end', () => {
  const state = passed(5_000, 93_000, 60_000)
  const asks = { kind: 'needs_human', step: 'model_key', reason: signInUrl }
  const waits = block(state, { next: asks })
  assert.equal(lineOf(waits, 'Connecting'), ' > Connecting the AI model       waits for you')
  const chosen = { ...state, modelProvider: { provider: 'openrouter', region: 'any' } }
  assert.match(lineOf(block(chosen, { next: asks }), 'Connecting'), /> Connecting OpenRouter /)
  assert.doesNotMatch(waits.join('\n'), /http|sk-or/)
  const admin = { next: { ...RUNNING, step: 'runtime' }, job: job({ label: UAC_WAITING }) }
  assert.match(lineOf(block(passed(5_000), admin), 'sandbox'), /> .*waits for you$/)
  // The browser sign-in of a setup that still runs in another terminal.
  const signIn = { setupRun: { step: 'model_key' }, modelKey: { kind: 'waiting' } }
  assert.match(lineOf(block(state, signIn), 'Connecting'), /waits for you$/)

  const failed = applyOutcome(passed(5_000), 'runtime', FAILED, T0, 40_000)
  const next = { kind: 'failed', step: 'runtime', reason: 'No Docker.' }
  assert.match(lineOf(block(failed, { next }), 'sandbox'), /^ ✗ .* failed after 40 s$/)
  const plain = block(failed, { next }, { marks: PLAIN_MARKS })
  assert.match(lineOf(plain, 'sandbox'), /^ x {2}Preparing/)
  assert.doesNotMatch(plain.join('\n'), /[^\x20-\x7e\n]/)

  const skipped = applyOutcome(state, 'model_key', { kind: 'skipped', reason: 'Later.' }, T0, 10)
  assert.match(lineOf(block(skipped, { next: { step: 'app' } }), 'Connecting'), /✓ .* skipped$/)
  const end = block(passed(1, 1, 1, 1, 1, 1, 1), { complete: true })
  assert.equal(end[0], 'Kovo setup  [########################]  7 of 7 steps done')
  // An error of an answer that is about no step, and a command typed wrong, draw nothing.
  assert.equal(standingOf('error', {}, passed(1, 1, 1, 1, 1, 1, 1)), null)
  assert.equal(standingOf('usage', {}, state), null)
})

test('after a restart of the computer a step that is done again is the one at work, and is not counted', () => {
  const lines = block(passed(1, 1, 60_000, 1, 1, 1, 1), {
    complete: false,
    next: RUNNING,
    job: job({}, T0 - 4_000),
  })
  assert.match(lines[0], /6 of 7 steps done/)
  assert.match(lineOf(lines, 'Starting Kovo'), /^ > .* 4 s so far$/)
})

test('the time of a step adds up over its tries, and an old state without times shows none', () => {
  let state = applyOutcome(passed(5_000), 'runtime', FAILED, T0, 40_000)
  const again = { next: { ...RUNNING, step: 'runtime' }, job: job({}, T0 - 5_000) }
  assert.match(lineOf(block(state, again), 'sandbox'), / 45 s so far$/)
  state = applyOutcome(state, 'runtime', DONE, T0, 20_000)
  assert.equal(state.steps.runtime.tookMs, 60_000)
  // Only looked at again: it keeps its time.
  assert.equal(applyOutcome(state, 'runtime', DONE, T0, 7).steps.runtime.tookMs, 60_000)

  const old = applyOutcome(initialSetupState(T0), 'preflight', DONE, T0)
  assert.equal('tookMs' in old.steps.preflight, false)
  assert.equal(validateSetupState(old), null)
  assert.equal(
    lineOf(block(old, { next: { step: 'runtime' } }), 'computer'),
    ' ✓ Checking this computer',
  )
  old.steps.preflight.tookMs = -1
  assert.match(validateSetupState(old), /invalid step record: preflight/)
})

test('no line is wider than a chat or than the terminal', () => {
  const state = passed(36_000_000, 3_599_000)
  const data = { next: RUNNING, job: job({ amount: AMOUNT }, T0 - 39_000_000) }
  for (const marks of [CHAT_MARKS, PLAIN_MARKS])
    for (const columns of [16, 24, 40, 61, 73, 80, 200, Infinity]) {
      const lines = block(state, data, { columns, marks })
      for (const line of lines)
        assert.ok(line.length <= 72 && line.length < columns, `${columns}: ${line}`)
      assert.match(lines.join(' '), /65%/)
      assert.equal(
        !lines.some(line => /\w:/.test(line)),
        columns >= 73,
        `${columns} columns: a table or a list`,
      )
    }
})

// ---- The answers that carry it

const answer = async (h, ...args) => {
  const { data } = await h.cli([...args, '--json'])
  // The answer itself says when to show it, and not in the text for the user.
  const note = data.overviewChanged ? 'Agent: copy data.overview into your reply now.' : undefined
  assert.equal(data.overviewNote, note)
  assert.doesNotMatch(data.message, /data\.overview/)
  return { text: data.overview, isNew: data.overviewChanged, data }
}

test('over a run of answers it is new when a step has ended or there is a new question, not at every check', async t => {
  const h = harness(t)
  assert.equal((await answer(h, 'status')).text, undefined, 'setup has not begun')
  assert.equal(existsSync(h.home), false)

  h.setup.browserSignIn = waitingSignIn
  const asked = await answer(h, 'setup')
  assert.deepEqual([asked.data.next.step, asked.isNew], ['model_key', true])
  assert.match(asked.text, /^ > Connecting the AI model +waits for you$/m)
  const same = await answer(h, 'status')
  assert.deepEqual([same.text, same.isNew], [asked.text, false])
  assert.equal((await answer(h, 'setup')).isNew, false)
  assert.equal((await answer(h, 'wait')).isNew, false)

  h.setup.browserSignIn = async () => ({ ...(await waitingSignIn()), reason: 'A fresh link.' })
  assert.equal((await answer(h, 'setup')).isNew, true, 'a new question at the same step')
  // A person who looks takes nothing from the agent.
  h.setup.browserSignIn = async () => h.model
  const person = await h.cli(['status'])
  assert.match(person.stdout, /^Kovo setup {2}\[#+-+\] {2}3 of 7 steps done\n\n ok Checking/)
  assert.doesNotMatch(person.stdout, /✓/)
  const app = await answer(h, 'setup')
  assert.deepEqual([app.data.next.step, app.isNew], ['app', true])
  assert.equal(
    readFileSync(join(h.home, 'run/setup-overview.json'), 'utf8').includes('http'),
    false,
  )

  const end = await answer(h, 'setup', '--app-current')
  assert.deepEqual([end.data.complete, end.isNew], [true, true])
  assert.match(end.text, /7 of 7 steps done/)
  assert.equal((await answer(h, 'setup')).isNew, false)
  assert.equal((await answer(h, 'status')).text, undefined, 'finished: as short as before')
  assert.equal((await h.cli(['status'])).stdout.startsWith('Kovo setup is complete.'), true)
})

test('an answer whose next command brings a newer one at once does not ask for it: the first one at work does, and the question', async t => {
  const h = harness(t)
  mkdirSync(h.home, { recursive: true })
  saveSetupState(h.home, passed(5_000, 93_000))
  const owner = { schema: JOB_SCHEMA, pid: process.pid, identity: identityOf(process.pid) }
  const record = { ...owner, task: { kind: 'start' }, startedAt: Date.now() - 1_000 }
  const progress = { label: 'loading', step: 1, total: 2, amount: AMOUNT }
  publishJob(h.home, 'start', { ...record, kind: 'running', progress })
  const atWork = await answer(h, 'status')
  assert.match(atWork.text, /^ > Starting Kovo +\[######----\] 65%/m)
  assert.equal(atWork.isNew, true, 'the user has seen nothing yet')

  const { data: over } = await h.cli(['wait', '--json'], {
    sleep: async () =>
      publishJob(h.home, 'start', { ...record, kind: 'finished', result: { kind: 'ready' } }),
  })
  assert.deepEqual([over.next.kind, over.next.command], ['run', 'kovo setup --json'])
  assert.match(over.overview, /3 of 7 steps done/)
  assert.deepEqual([over.overviewChanged, over.overviewNote], [false, undefined])

  h.setup.browserSignIn = waitingSignIn
  const asked = await answer(h, 'setup')
  assert.deepEqual([asked.data.next.step, asked.isNew], ['model_key', true])
})

test('a failure is new once, and a damaged state or a wrong option has no overview', async t => {
  const h = harness(t)
  const reason = 'This computer has no room left.'
  h.setup.preflight = async () => ({
    ...{ kind: 'blocked', reason, remediation: [], facts: {}, checks: [], warnings: [] },
  })
  const failed = await answer(h, 'setup')
  assert.equal(failed.isNew, true)
  assert.match(failed.text, /^ ✗ Checking this computer +failed after \d s$/m)
  assert.equal((await answer(h, 'status')).isNew, false)
  assert.equal((await answer(h, 'setup', '--restart-now', '--restart-later')).text, undefined)
  writeFileSync(h.stateFile, '{')
  assert.equal((await answer(h, 'status')).text, undefined)
})

test('a step that a background job did has the time of the job, not of the call that read its end', async t => {
  const h = harness(t)
  const clock = { now: T0 }
  const inline = h.setup.spawnJob
  h.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    const pid = await inline(ctx, deps)(home, name, task, startedAt)
    // The agent asks again an hour later.
    if (task.kind === 'start') clock.now += 3_600_000
    return pid
  }
  h.setup.startStack = async () => {
    clock.now += 93_000
    return { config: { url: h.localUrl, origin: h.localUrl } }
  }
  await h.cli(['setup', '--json', '--skip-model-key'], { now: () => clock.now })
  const { start, preflight } = loadSetupState(h.home, clock.now).steps
  assert.deepEqual([start.tookMs, preflight.tookMs], [93_000, 0])
})

// ---- kovo status --watch

/** `kovo status --watch` on a stand-in terminal; `atLook(n)` runs after its n-th look. */
async function watch(h, atLook, args = []) {
  let looks = 0
  const screen = { kind: 'console', columns: () => 80, rows: () => 30, marks: PLAIN_MARKS }
  const out = await h.cli(['status', '--watch', ...args], {
    setup: { watchScreen: screen },
    sleep: async () => {
      assert.ok((looks += 1) < 20, 'it never ends')
      await atLook(looks)
    },
  })
  const frames = out.stdout
    .split('\x1b[J')
    .map(frame => frame.replace(/\x1b\[[\d?]*[A-Za-z]|\r/g, ''))
  return { ...out, looks, frames }
}

test('--watch follows setup until it is complete, and changes nothing', async t => {
  const h = harness(t)
  mkdirSync(h.home, { recursive: true })
  saveSetupState(h.home, passed(5_000, 93_000))
  const owner = { schema: JOB_SCHEMA, pid: process.pid, identity: identityOf(process.pid) }
  const record = { ...owner, task: { kind: 'start' }, startedAt: Date.now() - 1_000 }
  const progress = { label: 'loading', step: 1, total: 2, amount: AMOUNT }
  publishJob(h.home, 'start', { ...record, kind: 'running', progress })
  const before = readFileSync(h.stateFile, 'utf8')
  const out = await watch(h, look => {
    if (look === 1) {
      assert.equal(readFileSync(h.stateFile, 'utf8'), before)
      assert.equal(existsSync(join(h.home, 'run/setup-overview.json')), false)
      return rmSync(join(h.home, 'run/start.json'))
    }
    // Between two calls of the agent nothing works on it: that is no end.
    if (look === 3) saveSetupState(h.home, passed(1, 1, 1, 1, 1, 1, 1))
  })
  assert.equal(out.code, 0, out.stderr)
  assert.equal(out.looks, 3)
  assert.match(out.frames[0], /> {2}Starting Kovo +\[######----\] 65% {2}\d s so far/)
  assert.match(out.frames[1], /> {2}Starting Kovo +next/)
  assert.match(out.stdout, /7 of 7 steps done[^]*\x1b\[J\nKovo setup is complete\.\n$/)
  assert.ok(out.stdout.lastIndexOf('\x1b[?25h') > out.stdout.lastIndexOf('\x1b[?25l'), 'the cursor')
})

test('--watch ends when setup needs the user, and is refused without a terminal', async t => {
  const h = harness(t)
  h.setup.browserSignIn = waitingSignIn
  await h.cli(['setup', '--json'])
  const out = await watch(h, () => assert.fail('it is the turn of the user'))
  assert.match(
    out.stdout,
    /Connecting the AI model +waits for you[^]*Setup waits for you\. `kovo status` says what to do\.\n$/,
  )
  assert.doesNotMatch(out.stdout, /http/)

  const piped = await h.cli(['status', '--watch'], { setup: { watchScreen: { kind: 'plain' } } })
  assert.equal(piped.code, 8)
  assert.equal(piped.stdout, '')
  assert.match(piped.stderr, /^--watch redraws its lines in place, which needs a terminal\./)
  assert.equal((await h.cli(['status', '--watch', '--json'])).envelope.status, 'usage')
  assert.equal((await h.cli(['status', '--watch', '--url', 'http://127.0.0.1:1'])).code, 8)
})

test(
  'Ctrl+C ends --watch with the last lines and the cursor on the screen',
  { skip: process.platform === 'win32' },
  async t => {
    const h = harness(t)
    mkdirSync(h.home, { recursive: true })
    saveSetupState(h.home, passed(5_000))
    const cli = pathToFileURL(join(import.meta.dirname, '../packages/cli/src/cli.mjs')).href
    const script = `
      import { runCli } from ${JSON.stringify(cli)}
      const marks = ${JSON.stringify(PLAIN_MARKS)}
      const watchScreen = { kind: 'console', columns: () => 80, rows: () => 30, marks }
      await runCli(['status', '--watch'], { setup: { watchScreen } })`
    const env = { ...process.env, KOVO_HOME: h.home }
    const { child, output } = startForTest(
      t,
      process.execPath,
      ['--input-type=module', '-e', script],
      { cwd: h.repo, env },
    )
    await new Promise(resolve => child.stdout.once('data', resolve))
    const ended = new Promise(resolve => child.on('close', (_code, signal) => resolve(signal)))
    child.kill('SIGINT')
    assert.equal(await ended, 'SIGINT')
    assert.match(output(), /\x1b\[\?25h[^]*1 of 7 steps done[^]*Finishing setup[^]*\n$/)
  },
)
