/**
 * OpenRouter sign-in over SSH and link visibility: a remote session skips the localhost-bound browser sign-in and
 * leads with the hidden `kovo setup --key-prompt` line; local sign-in envelopes carry the link in both `message` and `action`.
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

test('SSH_CONNECTION or SSH_TTY marks a remote session; blank values do not', async t => {
  const kind = async (env: Record<string, string>) =>
    (
      await signin.browserSignIn(ctx(env), home(t), {
        sink: 'save',
        conn: null,
        forceBrowser: false,
        inChat: false,
        spawnListener: () => 2 ** 30,
      })
    ).kind
  assert.equal(await kind({ SSH_CONNECTION: '10.0.0.2 5000 10.0.0.3 22' }), 'remote')
  assert.equal(await kind({ SSH_TTY: '/dev/pts/1' }), 'remote')
  assert.equal(await kind({ SSH_CONNECTION: '  ' }), 'blocked') // local: the (dead) listener path runs
})

test('a remote session starts no listener and leads with the key route in a remote envelope', async t => {
  let spawned = 0
  const result = await signin.browserSignIn(ctx({ SSH_TTY: '/dev/pts/1' }), home(t), {
    sink: 'save',
    conn: null,
    forceBrowser: false,
    inChat: false,
    spawnListener: () => (spawned++, 1),
  })
  assert.equal(spawned, 0)
  assert.equal(result.kind, 'remote')
  assert.match(result.reason, /https:\/\/openrouter\.ai\/settings\/keys/)
  assert.ok(
    result.reason.includes(
      'then run this in your own terminal (not through the agent):\n  ~/.kovo/bin/kovo setup --key-prompt\nIt asks',
    ),
  )
  assert.match(result.reason, /Your agent notices when it is done\./)
  assert.match(result.reason, /Fallback: add export OPENROUTER_API_KEY=<key>/)
  assert.doesNotMatch(result.reason, /localhost/)
  assert.match(result.action, /kovo setup --json --browser-signin/)
  const outcome = recovery.modelOutcome(result)
  assert.equal(outcome.kind, 'needs_human')
  const { next, ...data } = outcome.data
  assert.deepEqual(data, { signInUrl: null, remote: true })
  assert.equal(next.command, 'kovo wait --json')
  assert.equal(outcome.fixes[1].command, next.command)
  assert.equal(outcome.fixes[0].command, '~/.kovo/bin/kovo setup --key-prompt')
  assert.match(outcome.fixes[0].text, /^The user \(not the agent\) runs this in their own terminal/)
  assert.ok(
    outcome.fixes.some(
      (f: { command: string }) => f.command === 'kovo setup --json --browser-signin',
    ),
  )
})

test('--browser-signin forces the browser flow over SSH and the link is in message and action', async t => {
  const dir = home(t)
  const url = 'https://openrouter.ai/auth?callback_url=http%3A%2F%2Flocalhost%3A3000'
  const result = await signin.browserSignIn(ctx({ SSH_TTY: '/dev/pts/1' }), dir, {
    sink: 'save',
    conn: null,
    forceBrowser: true,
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
