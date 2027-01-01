// The OpenRouter sign-in of `kovo setup`: Kovo opens no browser on any system. The agent (or the terminal) first says why the
// sign-in is needed, then gives the link, and the user clicks it. The real sign-in code runs with a fake listener.
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  browserSignIn,
  pendingKeyFile,
  runDir,
  runSignInListener,
} from '../packages/cli/src/openrouter-signin.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness, parkedWindows } from './helpers/cli-setup-harness.ts'

const WINDOW = { env: { KOVO_SETUP_WINDOW: '1' } }
const link = n => `https://openrouter.ai/auth?link=${n}`
const stateFile = home => join(runDir(home), 'openrouter-signin.json')
const listener = home => JSON.parse(readFileSync(stateFile(home), 'utf8'))
const publish = (home, state) => {
  mkdirSync(runDir(home), { recursive: true })
  writeFileSync(stateFile(home), JSON.stringify({ pid: process.pid, ...state }))
}

/** `h` with the real sign-in: each listener publishes `link(1)`, `link(2)`, ... and every browser open is recorded. */
function signIn(h) {
  const seen = { opened: [], links: 0 }
  h.setup.openBrowser = async (_ctx, url) => void seen.opened.push(url)
  // Never signals this test's own process.
  h.setup.stopSignInListener = () => {}
  h.setup.browserSignIn = (ctx, home, options) =>
    browserSignIn(ctx, home, {
      ...options,
      spawnListener: (_ctx, { sink, timeoutMs }) => {
        const url = link(++seen.links)
        publish(home, { kind: 'waiting', sink, url, expiresAt: ctx.now() + timeoutMs })
        return process.pid
      },
    })
  return seen
}

/** Everything a person needs before the click. */
function assertExplains(text, url) {
  assert.match(text, /Kovo needs access to an AI model to test your app\./)
  assert.match(text, /OpenRouter provides it and bills your own OpenRouter account/)
  assert.match(
    text,
    /setting up needs no credit \(one test message, under a cent\), only a scan does/,
  )
  assert.match(text, /sign up/)
  assert.match(text, /approve Kovo/)
  assert.match(text, /skip this now and add a key later/)
  assert.ok(text.includes(`${url} `), text)
  assert.doesNotMatch(text, /browser tab|already be open/)
}

/** A listener's link that nobody used in time, as the real listener leaves it. */
async function endLink(home) {
  const { sink } = listener(home)
  const config = {
    sink,
    home,
    conn: null,
    openRouterOrigin: 'http://127.0.0.1:1',
    timeoutMs: 1,
    madeAt: Date.now(),
  }
  await runSignInListener(
    createContext({ env: {}, stdout: () => {}, stderr: () => {} }),
    config,
    process.pid,
  )
}

for (const platform of ['linux', 'darwin', 'win32'])
  test(`setup on ${platform} explains the sign-in, gives the link and opens nothing`, async t => {
    const h = harness(t, platform)
    const seen = signIn(h)
    const first = await h.cli(['setup', '--json'])
    assert.equal(first.envelope.status, 'needs_human', first.stdout)
    assert.equal(first.data.signInUrl, link(1))
    assertExplains(first.data.message, link(1))
    assert.ok(
      first.data.message.indexOf('AI model') < first.data.message.indexOf(link(1)),
      'why comes before the link',
    )

    const again = await h.cli(['setup', '--json'])
    assert.equal(again.data.signInUrl, link(1), 'the same link while Kovo waits')
    assertExplains(again.data.message, link(1))
    assert.deepEqual(seen.opened, [])
  })

test('before a Windows restart setup explains the sign-in and opens nothing', async t => {
  const h = parkedWindows(t)
  const seen = signIn(h)
  const parked = await h.cli(['setup', '--json', '--app-current'])
  assert.equal(parked.data.signInUrl, link(1))
  assertExplains(parked.data.message, link(1))
  const status = await h.cli(['status', '--json'])
  assertExplains(status.data.message, link(1))
  assert.deepEqual(seen.opened, [])
})

test('a link that ended is replaced by a fresh one, and the message says so instead of reporting a failure', async t => {
  const h = harness(t)
  const seen = signIn(h)
  await h.cli(['setup', '--json'])
  await endLink(h.home)
  assert.equal(listener(h.home).stage, 'link_ended')
  const status = await h.cli(['status', '--json'])
  assert.match(
    status.data.message,
    /sign-in link ended before it was used\. The next `kovo setup --json` gives a fresh one/,
  )

  const timedOut = await h.cli(['setup', '--json'])
  assert.equal(timedOut.data.signInUrl, link(2))
  assertExplains(timedOut.data.message, link(2))
  assert.match(timedOut.data.message, /This is a fresh link: the earlier one has ended\./)
  assert.doesNotMatch(timedOut.data.message, /failed/)

  // The listener is gone without a word: the computer slept or restarted.
  publish(h.home, { ...listener(h.home), expiresAt: 0 })
  const gone = await h.cli(['setup', '--json'])
  assert.equal(gone.data.signInUrl, link(3))
  assert.match(gone.data.message, /the earlier one has ended/)
  assert.deepEqual(seen.opened, [])
})

test('a sign-in that failed names the failure, then explains again with a fresh link', async t => {
  const h = harness(t)
  const seen = signIn(h)
  const failure = {
    stage: 'callback',
    at: '2026-12-28T10:00:00.000Z',
    reason: 'The OpenRouter sign-in was cancelled.',
  }
  publish(h.home, { kind: 'needs_human', sink: 'save', ...failure, action: 'x', url: null })
  const out = await h.cli(['setup', '--json'])
  assert.match(
    out.data.message,
    /^The OpenRouter sign-in failed .*was cancelled\. Kovo needs access/,
  )
  assertExplains(out.data.message, link(1))
  assert.deepEqual(seen.opened, [])
})

test('after a Windows restart the window sends the user back to the agent, which then explains the sign-in', async t => {
  const h = parkedWindows(t)
  const seen = signIn(h)
  await h.cli(['setup', '--json', '--app-current'])
  h.state.rebooted = true
  // The restart ended the listener of the first link.
  publish(h.home, { ...listener(h.home), expiresAt: 0 })
  h.toasts.length = 0

  const window = await h.cli(['setup', '--resume'], WINDOW)
  assert.equal(window.code, 0, window.stderr)
  assert.match(
    window.stderr.replace(/\s+/g, ' '),
    /The OpenRouter sign-in is next\. Go back to your coding agent/,
  )
  assert.doesNotMatch(window.stderr, /https:/, 'no link without its explanation')
  assert.equal(seen.links, 1, 'the time of a new link starts when the agent shows it')
  assert.equal(h.toasts.length, 1)
  assert.match(h.toasts[0].body, /Go back to your coding agent/)
  assert.equal(h.toasts[0].url, undefined, 'a click on the notification opens no page')

  const agent = await h.cli(['setup', '--json'])
  assert.equal(agent.data.signInUrl, link(2))
  assertExplains(agent.data.message, link(2))
  assert.match(agent.data.message, /the earlier one has ended/)
  assert.deepEqual(seen.opened, [])
})

test('the window still uses a sign-in that was finished before the restart', async t => {
  const h = parkedWindows(t)
  signIn(h)
  await h.cli(['setup', '--json', '--app-current'])
  h.state.rebooted = true
  writeFileSync(pendingKeyFile(h.home), 'staged')
  h.setup.readStagedModel = async () => ({})
  h.setup.saveOpenRouter = async () => h.model
  const window = await h.cli(['setup', '--resume'], WINDOW)
  assert.equal(window.code, 0, window.stderr)
})

test('without an agent, the window and the terminal print the explanation and the link', async t => {
  const h = parkedWindows(t)
  const seen = signIn(h)
  h.setup.ask = async () => '2'
  const terminal = await h.cli(['setup', '--app-current'])
  assertExplains(terminal.stderr, link(1))
  h.state.rebooted = true
  publish(h.home, { ...listener(h.home), expiresAt: 0 })
  h.toasts.length = 0
  // It waits for the sign-in as long as the link lasts.
  const window = await h.cli(['setup', '--resume'], { ...WINDOW, sleep: () => endLink(h.home) })
  assert.equal(window.code, 0)
  assertExplains(`${window.stderr.replace(/\s+/g, ' ')} `, link(2))
  assert.equal(h.toasts.length, 1)
  assert.equal(h.toasts[0].body, 'Kovo needs access to an AI model to test your app.')
  assert.equal(h.toasts[0].url, undefined)
  assert.deepEqual(seen.opened, [])
})

test('a remote session gets the link and brings a code back; nothing is opened', async t => {
  const h = harness(t)
  const seen = signIn(h)
  const out = await h.cli(['setup', '--json'], { env: { SSH_TTY: '/dev/pts/1' } })
  assert.equal(out.data.signInUrl, link(1))
  assertExplains(out.data.message, link(1))
  assert.match(out.data.message, /shows a code: copy it and paste it here/)
  assert.deepEqual(seen, { opened: [], links: 1 })
})

test('skipping the key goes on without a sign-in', async t => {
  const h = harness(t)
  const seen = signIn(h)
  const asked = await h.cli(['setup', '--json', '--app-current'])
  assert.ok(
    asked.envelope.remediation.some(fix => fix.command === 'kovo setup --json --skip-model-key'),
  )
  const skipped = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(skipped.envelope.status, 'ok', skipped.stdout)
  assert.deepEqual(skipped.data.skipped, ['model_key'])
  assert.deepEqual(seen, { opened: [], links: 1 })
})
