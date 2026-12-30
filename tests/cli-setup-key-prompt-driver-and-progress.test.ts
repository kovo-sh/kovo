/**
 * The model_key progress line names the key's real source (only a browser sign-in mentions the browser), and
 * `kovo setup --key-prompt` decides from the recorded setup driver what happens after the key is saved: an agent's
 * earlier `kovo setup --json` call means save-and-stop; terminal-only (or no) setup so far means setup continues in
 * this terminal like plain `kovo setup`.
 */
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const recovery = await import(pathToFileURL(join(PKG_DIR, 'src/setup-recovery.mjs')).href)
const setupState = await import(pathToFileURL(join(PKG_DIR, 'src/setup-state.mjs')).href)
const KEY = 'sk-or-v1-typed-at-the-hidden-prompt'
const typedKey = async () => ({ kind: 'key', key: KEY })
const BROWSER = /sign-in continues in the browser|browser/i

/** A scripted app menu answering "1. This repo". */
function menu() {
  const asked: string[] = []
  return { asked, ask: async (question: string) => (asked.push(question), '1') }
}

test('the model_key source follows the precedence staged > typed > piped > env > browser', t => {
  const { home } = harness(t)
  const source = (flags: Record<string, unknown>, env: Record<string, string> = {}) =>
    recovery.modelKeySource({ env }, home, flags)
  assert.equal(source({}), 'browser')
  assert.equal(source({}, { OPENROUTER_API_KEY: '  ' }), 'browser')
  assert.equal(source({}, { OPENROUTER_API_KEY: 'sk-or-v1-from-env' }), 'env')
  assert.equal(source({ 'key-stdin': true }, { OPENROUTER_API_KEY: 'sk-or-v1-from-env' }), 'piped')
  assert.equal(source({ 'key-prompt': true, 'key-stdin': true }), 'typed')
})

test('only the browser sign-in progress line mentions the browser', () => {
  for (const source of ['typed', 'piped', 'env'])
    assert.doesNotMatch(recovery.modelKeyProgress(source), BROWSER)
  assert.match(recovery.modelKeyProgress('typed'), /you typed/)
  assert.match(recovery.modelKeyProgress('env'), /OPENROUTER_API_KEY/)
  assert.match(recovery.modelKeyProgress('browser'), /browser/)
  assert.match(recovery.modelKeyProgress('staged'), /browser sign-in/)
  assert.throws(() => recovery.modelKeyProgress('nope'), /Unexpected OpenRouter key source/)
})

test('a typed key prints a typed-key progress line and never mentions the browser', async t => {
  const { cli } = harness(t)
  const result = await cli(['setup', '--key-prompt'], {
    setup: { promptKey: typedKey, ask: menu().ask },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.match(result.stderr, /\[kovo\] Saving the OpenRouter key you typed/)
  assert.doesNotMatch(result.stderr, /sign-in continues in the browser/)
  assert.ok(!result.stderr.includes(KEY))
})

test('a key from OPENROUTER_API_KEY names the variable; a browser sign-in names the browser', async t => {
  const keyed = harness(t)
  const result = await keyed.cli(['setup'], {
    env: { OPENROUTER_API_KEY: 'sk-or-v1-from-the-environment' },
    setup: { ask: menu().ask },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.match(result.stderr, /\[kovo\] Saving the OpenRouter key from OPENROUTER_API_KEY/)
  assert.doesNotMatch(result.stderr, /sign-in continues in the browser/)
  assert.ok(keyed.calls.includes('model_key_direct'))
  const browser = harness(t)
  const parked = await browser.cli(['setup'], { setup: { browserSignIn: waitingSignIn } })
  assert.match(parked.stderr, /\[kovo\] Connecting OpenRouter \(sign-in continues in the browser\)/)
})

test('a fresh state records a human driver; any agent-surface call records an agent driver for good', () => {
  const fresh = setupState.initialSetupState(0)
  assert.deepEqual(fresh.driver, { kind: 'human' })
  assert.equal(setupState.agentDriven(fresh), false)
  assert.equal(setupState.recordDriver(fresh, 'terminal', 5), fresh)
  assert.equal(setupState.recordDriver(fresh, 'resume_window', 5), fresh)
  const agent = setupState.recordDriver(fresh, 'agent', 5)
  assert.deepEqual(agent.driver, { kind: 'agent', since: new Date(5).toISOString() })
  assert.equal(setupState.agentDriven(agent), true)
  assert.equal(setupState.recordDriver(agent, 'agent', 9), agent)
  assert.equal(setupState.recordDriver(agent, 'terminal', 9), agent)
  assert.equal(setupState.validateSetupState(agent), null)
  assert.equal(
    setupState.validateSetupState({ ...fresh, driver: { kind: 'agent' } }),
    'invalid driver',
  )
  // A state file written before the driver was recorded never lets a terminal run past an agent.
  const { driver: _driver, ...legacy } = fresh
  assert.equal(setupState.validateSetupState(legacy), null)
  assert.equal(setupState.agentDriven(legacy), true)
})

test('agent-driven: --key-prompt saves the key, keeps the go-back message and runs no later step', async t => {
  const { cli, calls, stateFile } = harness(t)
  const parked = await cli(['setup', '--json'], { setup: { browserSignIn: waitingSignIn } })
  assert.deepEqual([parked.envelope?.status, parked.code], ['needs_human', 0], parked.stderr)
  assert.equal(JSON.parse(readFileSync(stateFile, 'utf8')).driver.kind, 'agent')
  calls.length = 0
  const result = await cli(['setup', '--key-prompt'], {
    setup: {
      promptKey: typedKey,
      ask: async () => assert.fail('no app menu while an agent drives setup'),
    },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.deepEqual(calls, ['model_key_direct'])
  const state = JSON.parse(readFileSync(stateFile, 'utf8'))
  assert.equal(state.steps.model_key.status, 'done')
  assert.equal(state.steps.app.status, 'pending')
})

test('human-only: after a plain kovo setup, --key-prompt saves the key and continues with the app menu', async t => {
  const { cli, calls, stateFile } = harness(t)
  const parked = await cli(['setup'], { setup: { browserSignIn: waitingSignIn } })
  assert.equal(parked.code, 0, parked.stderr)
  assert.equal(JSON.parse(readFileSync(stateFile, 'utf8')).driver.kind, 'human')
  calls.length = 0
  const io = menu()
  const result = await cli(['setup', '--key-prompt'], {
    setup: { promptKey: typedKey, ask: io.ask },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.deepEqual(calls, ['model_key_direct', 'app', 'lab_boot'])
  assert.match(io.asked[0], /\n1\. This repo\n/)
  assert.doesNotMatch(result.stderr, /Go back to your coding agent/)
  const state = JSON.parse(readFileSync(stateFile, 'utf8'))
  assert.equal(setupState.nextStep(state), null)
  assert.equal(state.driver.kind, 'human')
})

test('no setup yet: --key-prompt runs every step in this terminal, the key typed once', async t => {
  const { cli, calls } = harness(t)
  const io = menu()
  const result = await cli(['setup', '--key-prompt'], {
    setup: { promptKey: typedKey, ask: io.ask },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.deepEqual(calls, [
    'preflight',
    'runtime',
    'ensure_running',
    'start',
    'model_key_direct',
    'app',
    'lab_boot',
  ])
  assert.equal(io.asked.length, 1)
  assert.doesNotMatch(result.stderr, /Go back to your coding agent/)
})

test('a legacy state file without a driver keeps the save-and-stop behavior', async t => {
  const { cli, calls, stateFile } = harness(t)
  await cli(['setup'], { setup: { browserSignIn: waitingSignIn } })
  const { driver: _driver, ...legacy } = JSON.parse(readFileSync(stateFile, 'utf8'))
  writeFileSync(stateFile, JSON.stringify(legacy), { mode: 0o600 })
  calls.length = 0
  const result = await cli(['setup', '--key-prompt'], {
    setup: { promptKey: typedKey, ask: async () => assert.fail('no app menu for a legacy state') },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.deepEqual(calls, ['model_key_direct'])
})
