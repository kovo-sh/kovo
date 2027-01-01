// Signing in to OpenRouter with a link and a code, for a computer that the user's browser cannot reach (SSH, a container): the page shows
// a code, which comes back through the chat or a prompt. The setup harness with a temp home, the real listener code in this process, and a
// stand-in for OpenRouter that keeps its documented rules.
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { EventEmitter } from 'node:events'
import { join } from 'node:path'
import test from 'node:test'
import { readHiddenLine } from '../packages/cli/src/openrouter-auth.mjs'
import {
  giveSignInCode,
  readSignInState,
  runDir,
  signInStatePath,
} from '../packages/cli/src/openrouter-signin.mjs'
import { acquireSetupLock } from '../packages/cli/src/setup-lock.mjs'
import { looksLikeKey } from '../packages/cli/src/signin-code.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { withCodeSignIn } from './helpers/code-sign-in.mjs'

const KEY = 'sk-or-v1-made-for-a-code'
const PASTED = `sk-or-v1-${'0123456789abcdef'.repeat(4)}`
const SSH = { SSH_TTY: '/dev/pts/1' }
const MINUTE = 60_000

/** An agent over SSH. Whatever is printed or stays in a file is searched for `secrets`, apart from the kept key itself. */
function agentOverSsh(t, env = SSH) {
  const h = harness(t)
  const user = withCodeSignIn(t, h, KEY)
  const saved = []
  h.setup.readStagedModel = undefined
  h.setup.saveOpenRouter = async (_ctx, _conn, { key, source, credit }) => {
    saved.push(key)
    return { ...h.model, source, credit }
  }
  const printed = []
  const run = async (args, more = {}) => {
    const out = await h.cli(['setup', ...args], { env, ...more })
    printed.push(out.stdout, out.stderr)
    return out
  }
  const agent = (...args) => run(['--json', '--full', ...args])
  const assertNowhere = (...secrets) => {
    const files = readdirSync(h.home, { recursive: true, withFileTypes: true })
      .filter(entry => entry.isFile())
      .map(entry => readFileSync(join(entry.parentPath, entry.name), 'utf8'))
    for (const secret of secrets)
      assert.ok(![...printed, ...files].some(text => text.includes(secret)), secret)
  }
  const verifiers = () => user.openRouter.seen.sent.map(body => JSON.parse(body).code_verifier)
  return { ...h, ...user, run, agent, saved, assertNowhere, verifiers }
}

test('over SSH: from the link to the saved key, and neither code, verifier nor key stays anywhere', async t => {
  const h = agentOverSsh(t)
  const asked = await h.agent('--app-current')
  const link = new URL(asked.data.signInUrl)
  // Nothing of this computer is in the address.
  assert.equal(link.origin + link.pathname, 'https://openrouter.ai/auth')
  assert.deepEqual([...link.searchParams.keys()].sort(), [
    'code_challenge',
    'code_challenge_method',
    'key_label',
  ])
  assert.equal(link.searchParams.get('code_challenge_method'), 'S256')
  assert.equal(asked.envelope.remediation[0].command, 'kovo setup --json --signin-code <code>')
  assert.equal((await h.agent()).data.signInUrl, link.href, 'the same link while it is open')

  const code = h.openRouter.approve(link.href)
  const done = await h.agent('--signin-code', code)
  assert.equal(done.data.complete, true, done.stdout)
  assert.match(done.data.message, /^That code worked: OpenRouter gave Kovo a key\. /)
  assert.equal(done.data.modelKey.kind, 'saved')
  assert.deepEqual([h.saved, h.openRouter.seen.exchanges], [[KEY], [200]])
  h.assertNowhere(code, KEY, ...h.verifiers())

  // The agent runs the same command once more.
  const again = await h.agent('--signin-code', code)
  assert.match(again.data.message, /^Kovo did not need that code: it has a key already\. /)
  assert.equal(again.data.complete, true)
  assert.deepEqual([h.saved.length, h.openRouter.seen.sent.length], [1, 1])
})

test('a code that is wrong, too old, used or from an earlier link is refused, and the answer has a new link', async t => {
  const h = agentOverSsh(t)
  const stale = h.openRouter.approve((await h.agent('--app-current')).data.signInUrl)
  const refused = async code => {
    const before = readSignInState(h.home).url
    const out = await h.agent('--signin-code', code)
    assert.match(
      out.data.message,
      /^The OpenRouter sign-in failed .*rejected the sign-in code: it has ended, was used already, or is from an earlier link\./,
    )
    assert.notEqual(out.data.signInUrl, before)
    assert.ok(out.data.message.includes(out.data.signInUrl))
    assert.equal(h.openRouter.seen.exchanges.at(-1), 403)
    return out.data.signInUrl
  }
  // A code may start with a dash.
  let link = await refused('-never-given-out')
  link = await refused(stale)
  const old = h.openRouter.approve(link)
  h.wait(10 * MINUTE)
  link = await refused(old)
  const used = h.openRouter.approve(link)
  const good = await h.agent('--signin-code', used)
  assert.equal(good.data.complete, true, good.stdout)
  assert.deepEqual(h.saved, [KEY])
  const redo = await h.agent('--reset', '--signin-code')
  assert.ok(redo.data.signInUrl, redo.stdout)
  await refused(used)
  h.assertNowhere(stale, old, used, KEY)
})

test('a key in place of a code goes nowhere and is not repeated, in the chat and at the prompt', async t => {
  const h = agentOverSsh(t)
  await h.agent('--app-current')
  for (const key of [PASTED, `"${PASTED}"`, PASTED.slice('sk-or-v1-'.length)]) {
    const out = await h.agent('--signin-code', key)
    assert.equal(out.envelope.status, 'needs_human')
    assert.match(
      out.data.message,
      /^That was a key, not a code\. .*sent it nowhere\. Please delete that key at https:\/\/openrouter\.ai\/settings\/keys: others may have read it\./,
    )
    assert.equal(out.envelope.remediation[0].command, 'kovo setup --json')
  }
  assert.deepEqual(h.openRouter.seen.sent, [])
  assert.equal(readSignInState(h.home).kind, 'waiting', 'the link stays')
  h.assertNowhere(PASTED, PASTED.slice('sk-or-v1-'.length))
  assert.equal(looksLikeKey('0b6f8c1e-52d6-4f0e-9a4f-0c9f4f1f7a11'), false)
})

test('a code when no sign-in waits, or its process is gone: the answer says so and has a link', async t => {
  const none = agentOverSsh(t, {})
  const out = await none.agent('--app-current', '--signin-code', 'code-1')
  assert.match(out.data.message, /^Kovo did not use that code: no sign-in waits for one\./)
  assert.match(out.data.message, /shows a code/)
  assert.ok(out.data.signInUrl)

  // The computer slept or restarted: the verifier is gone with its process.
  const h = agentOverSsh(t)
  const first = (await h.agent('--app-current')).data.signInUrl
  const code = h.openRouter.approve(first)
  h.kill()
  const state = readSignInState(h.home)
  writeFileSync(signInStatePath(h.home), JSON.stringify({ ...state, pid: 2 ** 30 }))
  const gone = await h.agent('--signin-code', code)
  assert.match(gone.data.message, /Kovo did not use that code/)
  assert.match(gone.data.message, /This is a fresh link: the earlier one has ended\./)
  assert.notEqual(gone.data.signInUrl, first)
  assert.deepEqual(h.openRouter.seen.sent, [])
})

test('after the key step was skipped a code brings the key all the same', async t => {
  const h = agentOverSsh(t)
  await h.agent('--app-current', '--skip-model-key')
  const asked = await h.agent('--model-key')
  assert.equal(asked.data.next.command, 'kovo setup --json --model-key')
  const wrong = await h.agent('--signin-code', 'never-given-out')
  assert.match(wrong.data.message, /rejected the sign-in code/)
  const code = h.openRouter.approve(wrong.data.signInUrl)
  const done = await h.agent('--signin-code', code)
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual([h.saved, done.data.skipped], [[KEY], []])
})

test('a code comes through while another setup is at work, and two with the same code use it once', async t => {
  const h = agentOverSsh(t)
  const code = h.openRouter.approve((await h.agent('--app-current')).data.signInUrl)
  const lock = acquireSetupLock(h.home, Date.now(), process.ppid)
  const answers = await Promise.all([1, 2].map(() => h.agent('--signin-code', code)))
  for (const out of answers) {
    assert.match(out.data.message, /That code worked/)
    assert.equal(out.data.setupRun.kind, 'already_running')
    assert.equal(out.data.modelKey.kind, 'received')
  }
  assert.deepEqual(h.openRouter.seen.exchanges, [200])
  lock.release()
  assert.equal((await h.agent()).data.complete, true)
  assert.deepEqual(h.saved, [KEY])

  const busy = agentOverSsh(t)
  await busy.agent('--app-current')
  const other = acquireSetupLock(busy.home, Date.now(), process.ppid)
  const refused = await busy.agent('--signin-code', 'never-given-out')
  assert.match(refused.data.message, /rejected the sign-in code/)
  other.release()
  assert.ok((await busy.agent()).data.signInUrl)
})

test('without SSH, --signin-code alone makes such a link, and later calls keep its way; --browser-signin is the other one', async t => {
  const h = agentOverSsh(t, {})
  const way = () => readSignInState(h.home).way
  assert.match((await h.agent('--app-current', '--signin-code')).data.message, /shows a code/)
  const link = (await h.agent()).data.signInUrl
  assert.equal(readSignInState(h.home).url, link)
  // Nobody used it in time.
  h.wait(16 * MINUTE)
  while (readSignInState(h.home).kind === 'waiting') await new Promise(done => setTimeout(done, 1))
  const fresh = await h.agent()
  assert.equal(way(), 'code')
  assert.match(fresh.data.message, /This is a fresh link/)
  for (const more of [['--key-stdin'], ['--browser-signin'], ['--model-provider', 'deepinfra']])
    assert.equal((await h.agent('--signin-code', 'code-1', ...more)).envelope.status, 'usage')
  assert.deepEqual(h.openRouter.seen.sent, [])
})

test('the code is in a file that only its user can read, for one listener', t => {
  const h = harness(t)
  withCodeSignIn(t, h)
  return h.cli(['setup', '--json', '--full'], { env: SSH }).then(() => {
    giveSignInCode(h.home, 2 ** 30, 'code-1')
    const file = join(runDir(h.home), 'openrouter-signin-code')
    if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600)
    assert.equal(existsSync(file), true)
  })
})

test('in a terminal without an agent Kovo asks for the code, and goes on by itself', async t => {
  const h = agentOverSsh(t)
  const typed = ['', PASTED, 'never-given-out']
  const promptCode = async () => {
    const next = typed.shift()
    return { kind: 'line', text: next ?? h.openRouter.approve(readSignInState(h.home).url) }
  }
  const out = await h.run(['--app-current'], { setup: { promptCode } })
  assert.equal(out.code, 0, out.stderr)
  assert.match(out.stderr, /That was a key, not a code/)
  assert.match(out.stderr, /rejected the sign-in code/)
  assert.match(`${out.stdout}${out.stderr}`, /Kovo is ready/)
  assert.doesNotMatch(out.stderr, /the chat; a key never/)
  assert.deepEqual([h.openRouter.seen.exchanges, h.saved], [[403, 200], [KEY]])
  h.assertNowhere(PASTED)

  const left = agentOverSsh(t)
  const ends = await left.run([], { setup: { promptCode: async () => ({ kind: 'cancelled' }) } })
  assert.equal(ends.code, 0)
  assert.equal(readSignInState(left.home).kind, 'waiting', 'the link still works')
})

test('the prompt for the code is taken back once the sign-in is over in another way', async () => {
  const modes = []
  const input = Object.assign(new EventEmitter(), {
    setRawMode: on => void modes.push(on),
    pause: () => {},
    resume: () => {},
  })
  const over = new AbortController()
  const asked = readHiddenLine({
    input,
    output: { write: () => {} },
    prompt: '',
    signal: over.signal,
  })
  over.abort()
  assert.deepEqual(await asked, { kind: 'cancelled' })
  assert.deepEqual([modes, input.listenerCount('data')], [[true, false], 0])
})
