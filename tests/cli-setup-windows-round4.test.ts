/**
 * `kovo setup` on Windows, round-4 fixes (hermetic: recorded fakes, jobs inline, temp homes): every stop of the
 * resume window is toasted (env_missing included), a sign-in that failed before the restart leads `kovo status`, a
 * `--skip-model-key` call settles it at once, the start step's time label is honest, and the window text matches how
 * it was opened.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { harness, parkedWindows, waitingSignIn } from './helpers/cli-setup-harness.ts'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const setupWindowsModule = '../packages/cli/src/setup-windows.mjs'
const signInFailureModule = '../packages/cli/src/signin-failure.mjs'
const { notifyStopped } = await import(setupWindowsModule)
const { recordSignInFailure } = await import(signInFailureModule)

test('the resume window toasts every stop that is not ok (env_missing too), never a finished run', async () => {
  const toasts: string[][] = []
  const deps = {
    notify: async (_ctx: unknown, title: string, body: string) => {
      toasts.push([title, body])
      return { kind: 'toast' }
    },
  }
  const engine = 'The Docker engine in the Kovo WSL distro did not start.'
  await notifyStopped({}, deps, { status: 'env_missing', message: engine, data: {} })
  await notifyStopped({}, deps, { status: 'needs_human', message: 'Choose the app.', data: {} })
  await notifyStopped({}, deps, {
    status: 'lab_boot_failed',
    message: 'The lab did not boot.',
    data: {},
  })
  assert.deepEqual(
    await notifyStopped({}, deps, { status: 'ok', message: 'Kovo is ready.', data: {} }),
    { kind: 'none' },
  )
  assert.deepEqual(toasts, [
    ['Kovo setup stopped', engine],
    ['Kovo setup needs you', 'Choose the app.'],
    ['Kovo setup stopped', 'The lab did not boot.'],
  ])
})

test('a sign-in that failed before the Windows restart leads status; --skip-model-key settles it in that call', async t => {
  const h = parkedWindows(t)
  h.setup.browserSignIn = waitingSignIn
  const parked = await h.cli(['setup', '--json', '--app-current'])
  assert.equal(parked.envelope!.status, 'needs_human')
  assert.equal(parked.data.restartPending, true)

  const failure = {
    stage: 'callback',
    reason: 'The browser sign-in was cancelled.',
    at: '2026-12-17T10:00:00.000Z',
  }
  recordSignInFailure(h.home, failure, Date.now())
  const status = await h.cli(['status', '--json'])
  assert.match(
    status.data.message,
    /^The OpenRouter sign-in failed while waiting for the browser: The browser sign-in was cancelled\. /,
  )
  assert.match(status.data.message, /restart/i, 'the restart is still part of the message')
  const commands = status.envelope!.remediation.map(r => r.command)
  assert.deepEqual(commands.slice(0, 3), [
    'kovo setup --json',
    'kovo setup --json --key-stdin',
    'kovo setup --json --skip-model-key',
  ])
  assert.deepEqual(
    commands.slice(3),
    ['kovo setup --restart-now --json', 'kovo setup --restart-later --json'],
    'the restart choices stay offered',
  )
  const keyStep = status.data.steps.find((s: { step: string }) => s.step === 'model_key')
  assert.equal(keyStep.status, 'failed')
  assert.equal(status.data.next.kind, 'restart', 'the restart is still the next step')

  await h.cli(['setup', '--json', '--skip-model-key'])
  const saved = JSON.parse(readFileSync(h.stateFile, 'utf8'))
  assert.equal(saved.signInFailure, undefined, 'the skip call itself clears the failure')
  assert.equal(saved.steps.model_key.status, 'pending')
  assert.equal(saved.modelKeyChoice, 'skip')
  const after = await h.cli(['status', '--json'])
  assert.doesNotMatch(after.data.message, /sign-in failed/)
  assert.equal(after.data.signInFailure, null)
})

test('the start step label leaves room for the measured 4-5 minute first image load', async t => {
  const h = harness(t)
  const run = await h.cli(['setup', '--skip-model-key', '--app-current'])
  assert.equal(run.code, 0, run.stderr)
  assert.match(run.stderr, /\[kovo\] Starting Kovo \(about 5 minutes the first time/)
  assert.doesNotMatch(run.stderr, /up to 3 minutes/)
})

test('the window says "before Windows restarted" only at logon after one, and "opens again" only with the task', () => {
  const assets = join(PKG_DIR, 'assets', 'windows')
  const resume = readFileSync(join(assets, 'resume.ps1'), 'utf8')
  assert.match(
    resume,
    /if \(\$AtLogon -and \$null -ne \$before -and \$before\.restartPending -eq \$true\) \{\s+Write-Host '  Finishing the setup you started before Windows restarted\.'/,
  )
  assert.match(
    resume,
    /\$next = if \(Get-ScheduledTask -TaskName \$taskName [^{]*\{\s+'  Kovo setup opens again at your next sign-in/,
  )
  assert.match(resume, /\$taskName = 'Kovo setup'/, 'same name as RESUME_TASK')
  // The window closes by itself once setup finishes elsewhere (a `ready` recorded after it opened; a stored `ready`
  // from an earlier setup is not a transition) or Kovo is uninstalled.
  assert.match(resume, /\$readyAtStart = Get-ReadyAt \$before/)
  assert.match(resume, /if \(\$readyAt -ne '' -and \$readyAt -ne \$readyAtStart\) \{ return \}/)
  assert.doesNotMatch(resume, /\$s\.steps\.ready\.status -eq 'done'\) \{ return \}/)
  assert.match(
    resume,
    /-not \(Test-Path -LiteralPath \$Cli\) -or -not \(Test-Path -LiteralPath \$stateFile\)/,
  )
  const task = readFileSync(join(assets, 'register-resume.ps1'), 'utf8')
  assert.match(
    task,
    /-Argument "\$env:KOVO_LAUNCH_ARGS -AtLogon"/,
    'only the logon task passes -AtLogon',
  )
})
