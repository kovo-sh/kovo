/**
 * `kovo setup` on Windows, round-6 fixes (hermetic: recorded fakes, jobs inline, temp homes): a revive that ends
 * ready records a fresh `ready` (the signal the failed-revive window waits for to close), the toast carries a short
 * sentence instead of a cut dockerd log, wrapped window lines keep their margin, and an unchanged healthy stack is
 * not started again on every `setup --json`, and a newer pending sign-in supersedes a recorded sign-in failure.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { harness, parkedWindows } from './helpers/cli-setup-harness.ts'

const setupWindowsModule = '../packages/cli/src/setup-windows.mjs'
const { toastText, windowOutput } = await import(setupWindowsModule)
const signInModule = '../packages/cli/src/openrouter-signin.mjs'
const signin = await import(signInModule)

const ENGINE_LOG = `dockerd did not become ready within 60s; last log lines: ${'level=info msg="loading plugin" '.repeat(12)}`
const ENGINE_DOWN = `The Docker engine in the Kovo WSL distro did not start. Engine log: ${ENGINE_LOG}.`

const readyAt = (stateFile: string): string =>
  JSON.parse(readFileSync(stateFile, 'utf8')).steps.ready.at

test('a successful revive after a failed one records a fresh ready, so the resume window closes', async t => {
  const h = harness(t, 'win32')
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.code, 0, JSON.stringify(done.data))
  const finishedAt = readyAt(h.stateFile)
  const engine = { broken: true }
  Object.assign(h.setup, {
    runtime: () => ({
      ensureRunning: async () =>
        engine.broken
          ? {
              kind: 'blocked',
              reason: ENGINE_DOWN,
              remediation: [{ title: 'Retry', command: 'kovo setup --json' }],
            }
          : h.readyRuntime,
    }),
  })
  const window = await h.cli(['setup', '--resume'], { env: { KOVO_SETUP_WINDOW: '1' } })
  assert.equal(window.code, 4)
  assert.equal(readyAt(h.stateFile), finishedAt, 'a failed revive records nothing new')

  await new Promise(resolve => setTimeout(resolve, 5))
  engine.broken = false
  const recovered = await h.cli(['setup', '--json'])
  assert.equal(recovered.code, 0, JSON.stringify(recovered.data))
  const revivedAt = readyAt(h.stateFile)
  assert.ok(revivedAt > finishedAt, `ready re-recorded: ${finishedAt} -> ${revivedAt}`)
  assert.equal(recovered.data.dashboardUrl, done.data.dashboardUrl, 'the ready details are kept')
})

test('the toast shows a short plain sentence, never dockerd log text cut mid-word', () => {
  assert.equal(toastText(ENGINE_DOWN), 'The Docker engine in the Kovo WSL distro did not start.')
  assert.equal(toastText('Choose the app.'), 'Choose the app.')
  assert.equal(toastText('x'.repeat(300)), 'The Kovo setup window shows what went wrong.')
})

test('wrapped window lines keep the 2-space margin and fit the console width', () => {
  const lines: string[] = []
  const ctx = windowOutput({ out: () => {}, err: (l: string) => lines.push(l) }, 60)
  ctx.err(`${ENGINE_DOWN}\n\n  Ask your coding agent to run: kovo setup --json`)
  const printed = lines.join('\n').split('\n')
  assert.ok(printed.length > 4, printed.join('\n'))
  for (const line of printed) {
    if (line === '') continue
    assert.ok(line.startsWith('  '), `margin kept: ${JSON.stringify(line)}`)
    assert.ok(line.length <= 59, `fits: ${JSON.stringify(line)}`)
  }
  assert.ok(
    printed.includes('    Ask your coding agent to run: kovo setup --json'),
    'own indent kept',
  )
  assert.equal(
    printed
      .map(l => l.trim())
      .filter(Boolean)
      .join(' '),
    `${ENGINE_DOWN} Ask your coding agent to run: kovo setup --json`.replace(/ +/g, ' '),
    'no text lost',
  )
  const flat: string[] = []
  windowOutput({ out: () => {}, err: (l: string) => flat.push(l) }, null).err(ENGINE_DOWN)
  assert.deepEqual(flat, [`  ${ENGINE_DOWN}`], 'no console width: one line')
})

test('setup --json on a ready Kovo skips image load and compose up while the stack is unchanged and healthy', async t => {
  const h = harness(t, 'win32')
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.code, 0, JSON.stringify(done.data))
  assert.equal(h.calls.filter(c => c === 'start').length, 1)

  h.calls.length = 0
  const again = await h.cli(['setup', '--json'])
  assert.equal(again.code, 0, JSON.stringify(again.data))
  assert.ok(h.calls.includes('ensure_running'), 'the engine is still proven by the start job')
  assert.ok(!h.calls.includes('start'), 'no compose up for an unchanged healthy stack')

  h.calls.length = 0
  h.setup.checkHealth = async () => ({ ok: false, status: 0 })
  const down = await h.cli(['setup', '--json'])
  assert.ok(
    h.calls.includes('start'),
    `an unhealthy server is started again: ${JSON.stringify(down.data)}`,
  )

  h.setup.checkHealth = async () => ({ ok: true, status: 200 })
  h.calls.length = 0
  const changed = await h.cli(['setup', '--json'], {
    env: { KOVO_IMAGE: 'ghcr.io/kovo-sh/kovo:other' },
  })
  assert.equal(changed.code, 0, JSON.stringify(changed.data))
  assert.ok(h.calls.includes('start'), 'a changed stack is started again')
})

test('status --json while a Windows restart is pending reports the fresh sign-in, not the failure it superseded', async t => {
  const h = parkedWindows(t)
  const listener = (value: Record<string, unknown>) => {
    mkdirSync(join(h.home, 'run'), { recursive: true })
    writeFileSync(join(h.home, 'run', 'openrouter-signin.json'), JSON.stringify(value))
  }
  const freshUrl = 'https://openrouter.ai/auth?fresh=6'
  const failed = {
    kind: 'needs_human',
    pid: 2 ** 30,
    sink: 'stage',
    stage: 'callback',
    at: '2026-12-17T10:00:00.000Z',
    reason: 'The OpenRouter sign-in was cancelled.',
    action: 'x',
    url: null,
  }
  h.setup.browserSignIn = async () => {
    listener(failed)
    return { kind: 'needs_human', reason: 'Waiting.', action: 'Sign in.', url: 'https://x' }
  }
  assert.equal((await h.cli(['setup', '--json', '--app-current'])).data.restartPending, true)
  const before = await h.cli(['status', '--json'])
  assert.match(before.data.message, /^The OpenRouter sign-in failed while waiting for the browser/)

  // The agent retries: a fresh listener (injected, no process) waits at a new URL.
  const freshSignIn = (ctx: unknown, home: string, options: object) =>
    signin.browserSignIn(ctx, home, {
      ...options,
      spawnListener: () => {
        listener({
          kind: 'waiting',
          pid: process.pid,
          sink: 'stage',
          url: freshUrl,
          expiresAt: Date.now() + 60_000,
        })
        return process.pid
      },
    })
  Object.assign(h.setup, { browserSignIn: freshSignIn })
  const retry = await h.cli(['setup', '--json'])
  assert.equal(retry.envelope!.status, 'needs_human')
  const status = await h.cli(['status', '--json'])
  assert.equal(status.data.signInFailure, null)
  assert.doesNotMatch(status.data.message, /sign-in failed/)
  assert.equal(
    status.data.steps.find((s: { step: string }) => s.step === 'model_key').status,
    'pending',
  )
  assert.ok(
    status.envelope!.remediation.every(r => r.message !== 'Retry the OpenRouter sign-in'),
    JSON.stringify(status.envelope!.remediation),
  )
})
