/**
 * `kovo setup --key-prompt` while a Windows restart is pending (hermetic: recorded fakes, jobs inline, temp homes).
 * The key prompt's rule is applied before any restart handling: with an agent driving setup the typed key is kept and
 * setup stops (no app menu, no restart question in the user's terminal); with no agent, setup continues to the app
 * menu and the restart question. A refused typed key stops with plain words for the person at the keyboard, is
 * recorded so `kovo status --json` reports it, and no message ever offers an "undefined" link. Setup ends in the chat:
 * after a Windows restart the resume window sends the user back to their agent and never opens the dashboard.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { harness, parkedWindows } from './helpers/cli-setup-harness.ts'

const signin = (await import('../packages/cli/src/openrouter-signin.mjs' as string)) as {
  pendingKeyFile: (home: string) => string
}
const KEY = 'sk-or-v1-typed-at-the-hidden-prompt'
const typedKey = async () => ({ kind: 'key', key: KEY })
const REJECTED = 'OpenRouter rejected that key; sign in again or paste a different key.'
const LISTENER_URL = 'https://openrouter.ai/auth?callback_url=http%3A%2F%2F127.0.0.1%3A3999'

/** prepareOpenRouter fakes: OpenRouter refuses the typed key, or takes it (and the typed key is what was read). */
const refused = async () => ({
  kind: 'needs_human',
  stage: 'key_check',
  reason: REJECTED,
  action: 'Retry.',
  url: null,
})
const accepted = async (_ctx: unknown, options: { readStdin: () => Promise<string> }) => {
  assert.equal(await options.readStdin(), KEY)
  return {
    kind: 'prepared',
    key: KEY,
    source: 'stdin',
    credit: { kind: 'ok', balanceUsd: 2 },
    answer: () => {},
  }
}

type Parked = ReturnType<typeof parkedWindows>

/** The DPAPI staging is a host effect: the fake writes the pending-key marker only (never the key). */
function stageFake(h: Parked) {
  return async () => {
    mkdirSync(join(h.home, 'run'), { recursive: true })
    writeFileSync(signin.pendingKeyFile(h.home), 'staged')
  }
}

/** An agent's `kovo setup --json` parks on the restart with a browser sign-in still waiting (sink `stage`). */
async function agentParked(t: Parameters<typeof parkedWindows>[0]) {
  const h = parkedWindows(t)
  const stopped: string[] = []
  // The waiting listener has this test's own pid: a stop is recorded, never signalled.
  const stopSignInListener = (home: string) => {
    stopped.push(home)
    rmSync(join(home, 'run', 'openrouter-signin.json'), { force: true })
  }
  Object.assign(h.setup, { stopSignInListener })
  h.setup.browserSignIn = async () => {
    mkdirSync(join(h.home, 'run'), { recursive: true })
    const waiting = {
      kind: 'waiting',
      pid: process.pid,
      sink: 'stage',
      url: LISTENER_URL,
      expiresAt: Date.now() + 600_000,
    }
    writeFileSync(join(h.home, 'run', 'openrouter-signin.json'), JSON.stringify(waiting))
    return {
      kind: 'needs_human',
      reason: `Sign in to OpenRouter at ${LISTENER_URL}.`,
      action: 'Sign in.',
      url: LISTENER_URL,
    }
  }
  const parked = await h.cli(['setup', '--json'])
  assert.deepEqual(
    [parked.envelope?.status, parked.code],
    ['needs_human', 0],
    JSON.stringify(parked.data),
  )
  assert.equal(JSON.parse(readFileSync(h.stateFile, 'utf8')).restartPending, true)
  h.win.length = 0
  return { ...h, stopped }
}

const noQuestion = async (question: string) =>
  assert.fail(`no question in the user's terminal: ${question}`)

test('agent-driven, restart pending: a refused typed key stops at once in plain words, no app menu or restart question', async t => {
  const h = await agentParked(t)
  const result = await h.cli(['setup', '--key-prompt'], {
    setup: { promptKey: typedKey, prepareOpenRouter: refused, ask: noQuestion },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.match(
    result.stderr,
    /^OpenRouter did not accept that key\. Run this line again with a valid key:\n  .*setup --key-prompt$/m,
  )
  assert.match(result.stderr, /Or go back to your coding agent and tell it the key did not work\./)
  assert.doesNotMatch(result.stderr, /undefined/)
  assert.doesNotMatch(result.stderr, /kovo setup --json|Restart Windows|Which app/)
  assert.ok(!result.stderr.includes(KEY))
  assert.deepEqual(h.win, [], 'no image prefetch and no other Windows effect')
  assert.equal(existsSync(signin.pendingKeyFile(h.home)), false)

  // The refusal is recorded: status reports it, beside the browser sign-in that still waits.
  const status = await h.cli(['status', '--json', '--full'])
  assert.equal(status.data.signInFailure.stage, 'key_check')
  assert.match(status.data.signInFailure.reason, /OpenRouter rejected that key/)
  assert.match(status.data.message, /OpenRouter rejected that key/)
  assert.ok(!JSON.stringify(status.envelope).includes(KEY))
})

test('agent-driven, restart pending: an accepted typed key is kept and setup stops with the go-back line', async t => {
  const h = await agentParked(t)
  const result = await h.cli(['setup', '--key-prompt'], {
    setup: {
      promptKey: typedKey,
      prepareOpenRouter: accepted,
      stageModel: stageFake(h),
      ask: noQuestion,
    },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.match(
    result.stdout,
    /^Your OpenRouter key was received; Kovo saves it as soon as it runs\. Go back to your coding agent and tell it you're done\./,
  )
  assert.doesNotMatch(result.stdout, /key saved/)
  assert.deepEqual(h.stopped, [h.home], 'the older sign-in that still waited has ended')
  assert.ok(existsSync(signin.pendingKeyFile(h.home)))
  assert.deepEqual(h.win, [])
  assert.ok(!result.stdout.includes(KEY) && !result.stderr.includes(KEY))

  // The agent continues: the key is no longer asked for, only the app and the restart.
  const next = await h.cli(['setup', '--json'], {
    setup: { browserSignIn: async () => assert.fail('the kept key is not asked for again') },
  })
  assert.deepEqual([next.envelope?.status, next.code], ['needs_human', 0])
  assert.match(next.data.message, /^Your OpenRouter key was received; Kovo saves it as soon/)
  assert.doesNotMatch(next.data.message, /sign in|https:/i)
  assert.deepEqual(next.data.modelKey, { kind: 'received' })
  assert.match(next.data.message, /Which app should Kovo test\?/)
})

test('no agent, restart pending: an accepted typed key goes on to the app menu and the restart question', async t => {
  const h = parkedWindows(t)
  const asked: string[] = []
  const answers = ['1', '2']
  const result = await h.cli(['setup', '--key-prompt'], {
    setup: {
      promptKey: typedKey,
      prepareOpenRouter: accepted,
      stageModel: stageFake(h),
      ask: async (question: string) => (asked.push(question), answers.shift() ?? ''),
    },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.equal(asked.length, 2)
  assert.match(asked[0], /1\. This repo/)
  assert.match(asked[1], /Windows needs to restart to finish Kovo/)
  assert.match(result.stderr, /Restart Windows when you are ready\./)
  assert.doesNotMatch(result.stderr, /Go back to your coding agent/)
  const state = JSON.parse(readFileSync(h.stateFile, 'utf8'))
  assert.equal(state.restart.choice, 'later')
  assert.equal(state.app.kind, 'repo')
  assert.ok(existsSync(signin.pendingKeyFile(h.home)))
})

test('no agent, restart pending: a refused typed key asks to run the line again, without the agent line', async t => {
  const h = parkedWindows(t)
  const result = await h.cli(['setup', '--key-prompt'], {
    setup: { promptKey: typedKey, prepareOpenRouter: refused, ask: noQuestion },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.match(
    result.stderr,
    /^OpenRouter did not accept that key\. Run this line again with a valid key:\n  \S/m,
  )
  assert.doesNotMatch(result.stderr, /coding agent|undefined/)
})

test('a refused piped key before the restart offers the waiting link or none, never "undefined"', async t => {
  const h = await agentParked(t)
  const withListener = await h.cli(['setup', '--json', '--key-stdin'], {
    setup: { prepareOpenRouter: refused },
  })
  assert.deepEqual([withListener.envelope?.status, withListener.code], ['needs_human', 0])
  assert.doesNotMatch(withListener.data.message, /undefined/)
  assert.ok(withListener.data.message.includes(`Or sign in to OpenRouter at ${LISTENER_URL}`))
  assert.equal(withListener.data.signInUrl, LISTENER_URL)

  const bare = parkedWindows(t)
  const parked = await bare.cli(['setup', '--json', '--key-stdin'], {
    setup: { prepareOpenRouter: refused },
  })
  assert.deepEqual([parked.envelope?.status, parked.code], ['needs_human', 0])
  assert.doesNotMatch(parked.data.message, /undefined|Or sign in to OpenRouter at/)
  assert.equal(parked.data.signInUrl, null)
})

test('with --json, a refused typed key keeps the agent-facing reason and fixes', async t => {
  const h = await agentParked(t)
  const result = await h.cli(['setup', '--json', '--key-prompt'], {
    setup: { promptKey: typedKey, prepareOpenRouter: refused },
  })
  assert.equal(result.envelope?.status, 'needs_human')
  assert.match(result.data.message, /^OpenRouter rejected that key/)
  assert.doesNotMatch(result.data.message, /undefined|Restart Windows/)
  assert.ok(result.envelope?.remediation.some(item => item.command === 'kovo setup --json'))
})

test('without a restart, a typed key OpenRouter refuses reads as plain words in the terminal', async t => {
  const h = harness(t)
  await h.cli(['setup', '--json'], {
    setup: {
      browserSignIn: async () => ({
        kind: 'needs_human',
        reason: 'Waiting.',
        action: 'Sign in.',
        url: LISTENER_URL,
      }),
    },
  })
  const result = await h.cli(['setup', '--key-prompt'], {
    setup: {
      promptKey: typedKey,
      prepareOpenRouter: async () => ({
        kind: 'needs_human',
        stage: 'key_check',
        reason: REJECTED,
        action: 'Retry.',
        url: null,
      }),
      ask: noQuestion,
    },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.match(
    result.stderr,
    /^OpenRouter did not accept that key\. Run this line again with a valid key:\n  ~\/\.kovo\/bin\/kovo setup --key-prompt$/m,
  )
  assert.match(result.stderr, /Or go back to your coding agent/)
  assert.doesNotMatch(
    result.stderr,
    /kovo setup --json|--key-stdin|--skip-model-key|Or sign in to OpenRouter at/,
  )
})

test('after a Windows restart the resume window ends with a back-to-your-agent toast and opens no dashboard', async t => {
  const h = parkedWindows(t)
  const parked = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.deepEqual(
    [parked.envelope?.status, parked.code],
    ['needs_human', 0],
    JSON.stringify(parked.data),
  )
  h.state.rebooted = true
  h.toasts.length = 0
  const done = await h.cli(['setup', '--resume'], { env: { KOVO_SETUP_WINDOW: '1' } })
  assert.equal(done.code, 0, done.stderr)
  assert.deepEqual(h.toasts, [
    { title: 'Kovo is ready', body: 'Go back to your coding agent to continue.', url: undefined },
  ])
  assert.ok(h.win.includes('unregister_task'))
  assert.match(done.stdout, /Kovo is ready\. Go back to your coding agent/)
})
