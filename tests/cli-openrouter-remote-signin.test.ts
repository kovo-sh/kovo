/**
 * OpenRouter sign-in over SSH and link visibility: a remote session gets a link whose page shows a code, and
 * the hidden `kovo setup --key-prompt` line as the second way; local sign-in envelopes carry the link in both `message` and `action`.
 * Hermetic: fake env, temp Kovo home, a fake listener spawner.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const signin = await load('src/openrouter-signin.mjs')
const recovery = await load('src/setup-recovery.mjs')
const util = await load('src/util.mjs')

function home(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-remote-signin-'))
  t.after(() => rmSync(dir, { force: true, recursive: true }))
  return dir
}
const ctx = (env: Record<string, string>) =>
  util.createContext({ env, homedir: '/nonexistent', platform: 'linux', now: () => 1_000 })

test('SSH_CONNECTION or SSH_TTY makes a link whose page shows a code; blank values do not', async t => {
  const way = async (env: Record<string, string>, more = {}) => {
    let asked
    const result = await signin.browserSignIn(ctx(env), home(t), {
      ...{ sink: 'save', conn: null, forceBrowser: false, forceCode: false, inChat: false },
      ...more,
      spawnListener: (_ctx: unknown, config: { way: string }) => ((asked = config.way), 2 ** 30),
    })
    assert.equal(result.kind, 'blocked') // The stand-in for the listener is no process.
    return asked
  }
  assert.equal(await way({ SSH_CONNECTION: '10.0.0.2 5000 10.0.0.3 22' }), 'code')
  assert.equal(await way({ SSH_TTY: '/dev/pts/1' }), 'code')
  assert.equal(await way({ SSH_CONNECTION: '  ' }), 'callback')
  assert.equal(await way({}, { forceCode: true }), 'code')
  assert.equal(await way({ SSH_TTY: '/dev/pts/1' }, { forceBrowser: true }), 'callback')
})

test('the answer with a code link says why, what to do and the second way, and the agent waits for nothing', () => {
  const url = 'https://openrouter.ai/auth?code_challenge=x'
  const result = signin.waitingResult(ctx({ SSH_TTY: '/dev/pts/1' }), { url, way: 'code' }, true)
  assert.match(result.reason, /^Kovo needs access to an AI model to test your app\./)
  for (const said of [
    `Open this link on any device, sign in or sign up, and approve Kovo: ${url} `,
    'The page then shows a code: copy it and paste it here.',
    'The code may go into the chat; a key never may.',
    'type it in your own terminal with `~/.kovo/bin/kovo setup --key-prompt`',
  ])
    assert.ok(result.reason.includes(said), said)
  assert.doesNotMatch(result.reason, /localhost/)
  const outcome = recovery.modelOutcome(result)
  assert.deepEqual(outcome.data, { signInUrl: url })
  assert.equal(outcome.fixes[0].command, 'kovo setup --json --signin-code <code>')
})

test('--browser-signin forces the browser flow over SSH and the link is in message and action', async t => {
  const dir = home(t)
  const url = 'https://openrouter.ai/auth?callback_url=http%3A%2F%2Flocalhost%3A3000'
  const result = await signin.browserSignIn(ctx({ SSH_TTY: '/dev/pts/1' }), dir, {
    sink: 'save',
    conn: null,
    forceBrowser: true,
    forceCode: false,
    inChat: false,
    spawnListener: () => {
      // Publish the waiting state the real listener would write, owned by this (live) process.
      mkdirSync(signin.runDir(dir), { recursive: true })
      writeFileSync(
        join(signin.runDir(dir), 'openrouter-signin.json'),
        JSON.stringify({
          kind: 'waiting',
          pid: process.pid,
          sink: 'save',
          url,
          expiresAt: 10_000_000 /* far past for the real clock: teardown never signals this pid */,
        }),
      )
      return process.pid
    },
  })
  t.after(() => rmSync(join(signin.runDir(dir), 'openrouter-signin.pid'), { force: true }))
  assert.equal(result.kind, 'needs_human')
  assert.ok(result.reason.includes(url))
  assert.ok(result.action.includes(url))
  assert.doesNotMatch(result.reason, /if no browser/i)
})
