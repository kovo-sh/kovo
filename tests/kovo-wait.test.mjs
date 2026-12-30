// `kovo wait`: a coding agent that gave the user the sign-in link (or the line for the key) waits on one command, which ends as soon
// as it is the agent's turn again. The setup harness with temp homes and the real sign-in code; no network but this computer's loopback.
import assert from 'node:assert/strict'
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { get } from 'node:http'
import { join } from 'node:path'
import test from 'node:test'
import { agentWaits, startWait } from '../packages/cli/src/agent-wait.mjs'
import {
  browserSignIn,
  runDir,
  runSignInListener,
  stageModel,
  stopSignInListener,
} from '../packages/cli/src/openrouter-signin.mjs'
import { acquireSetupLock } from '../packages/cli/src/setup-lock.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness, parkedWindows } from './helpers/cli-setup-harness.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const KEY = 'sk-or-v1-the-key-nobody-may-see'
const SSH = { SSH_CONNECTION: '10.0.0.2 5000 10.0.0.3 22' }
const SETUP = 'kovo setup --json'
const REDO = 'kovo setup --json --model-key'
const GOES_ON =
  'Your coding agent goes on by itself. If it does not, write there: continue the Kovo setup.'
// `--full` where a call shows the real link: it is long, and the harness counts a long text that an envelope has twice.
const TELL_IT = "Go back to your coding agent and tell it you're done."
const signInFile = home => join(runDir(home), 'openrouter-signin.json')
const marks = home => readdirSync(runDir(home)).filter(name => name.startsWith('agent-wait-'))
const turn = () => new Promise(resolve => setImmediate(resolve))

/** OpenRouter: it gives out KEY, and refuses it with `refuses`. */
const openRouter = refuses =>
  createContext({
    ...{ env: {}, platform: 'linux', stdout: () => {}, stderr: () => {} },
    request: async url => {
      if (url.endsWith('/auth/keys'))
        return { status: 200, headers: {}, text: JSON.stringify({ key: KEY }) }
      return { status: refuses ? 401 : 200, headers: {}, text: JSON.stringify({ data: {} }) }
    },
  })

/** `h` with the real sign-in, whose listener is in this process, and `wait`, whose looks run `atLook(n)`. */
function signIn(t, h, { refuses = false } = {}) {
  const seen = { listening: null, url: '' }
  h.setup.stopSignInListener = () => {}
  h.setup.browserSignIn = async (ctx, home, options) => {
    const result = await browserSignIn({ ...ctx, sleep: turn }, home, {
      ...options,
      spawnListener: (_ctx, config) => {
        seen.listening = runSignInListener(
          openRouter(refuses),
          { ...config, sink: 'stage' },
          process.pid,
        )
        return process.pid
      },
    })
    seen.url = result.url ?? seen.url
    return result
  }
  /** What the user does in the browser. @returns {Promise<string>} the page */
  const approve = async (code = 'code-1') => {
    const auth = new URL(seen.url)
    const callback = new URL(auth.searchParams.get('callback_url'))
    callback.hostname = '127.0.0.1'
    if (code !== null) callback.searchParams.set('code', code)
    callback.searchParams.set('state', auth.searchParams.get('state'))
    const page = await new Promise((resolve, reject) => {
      get(callback, res => {
        let text = ''
        res.on('data', chunk => (text += chunk)).on('end', () => resolve(text))
      }).on('error', reject)
    })
    await seen.listening
    return page
  }
  // No listener is left behind.
  t.after(() => approve(null).catch(() => {}))
  return { approve }
}

/** `kovo wait`, whose n-th look ends with `atLook(n)`. No key, token or link may be in what it prints. */
async function wait(
  h,
  atLook = () => assert.fail('it waits for nothing'),
  { args = ['--json'], ...more } = {},
) {
  let looks = 0
  const sleep = async () => {
    assert.ok((looks += 1) < 100, 'it never ends')
    await atLook(looks)
  }
  const out = await h.cli(['wait', ...args], { sleep, ...more })
  assert.equal(out.code, 0, out.stderr)
  assert.doesNotMatch(`${out.stdout}${out.stderr}`, /openrouter\.ai\/auth|code_challenge|sk-or-/)
  if (args.includes('--json')) assert.equal(out.stderr, '')
  return { ...out, looks }
}

const type = (h, more = {}, env = {}) =>
  h.cli(['setup', '--key-prompt'], {
    env,
    setup: { promptKey: async () => ({ kind: 'key', key: KEY }), ...more },
  })
const REFUSED = {
  ...{ kind: 'needs_human', stage: 'key_check', action: 'Retry.', url: null },
  reason: 'OpenRouter rejected that key; sign in again or paste a different key.',
}

test('the answer with the link has it before the wait; two waits end with the approval, and the page says the agent goes on', async t => {
  const h = harness(t)
  const { approve } = signIn(t, h)
  const asked = await h.cli(['setup', '--json', '--full'])
  assert.equal(asked.data.next.command, 'kovo wait --json')
  assert.equal(asked.envelope.remediation[0].command, 'kovo wait --json')
  const { message, signInUrl } = asked.data
  assert.ok(
    message.indexOf(signInUrl) < message.indexOf('Agent: first write all of the text above'),
    message,
  )
  assert.ok(message.indexOf('Agent: first write') < message.indexOf('kovo wait --json'))
  const status = await h.cli(['status', '--json', '--full'])
  assert.equal(status.data.next.command, 'kovo wait --json')

  let page = ''
  const other = wait(h, turn)
  const first = await wait(h, async look => {
    if (look === 1) return assert.equal(marks(h.home).length, 2, 'two at once')
    page = await approve()
  })
  assert.ok(page.includes(GOES_ON), page)
  for (const out of [first, await other]) {
    assert.equal(out.envelope.command, 'wait')
    assert.equal(out.data.modelKey.kind, 'received')
    assert.match(
      out.data.message,
      /^Your OpenRouter key was received; Kovo saves it as soon as it runs\. Next setup step: model_key\.$/,
    )
    assert.equal(out.data.next.command, SETUP)
  }

  // One that comes after the key, before and after setup has saved it.
  assert.equal((await wait(h)).data.modelKey.kind, 'received')
  const next = await h.cli(['setup', '--json', '--full'])
  assert.equal(next.data.modelKey.kind, 'saved')
  const late = await wait(h)
  assert.match(late.data.message, /^There is nothing to wait for: your OpenRouter key is saved\. /)
  assert.equal(late.data.next.step, 'app')
})

test('without a wait the page says what it always said, also with the stale files of earlier ones', async t => {
  const h = harness(t)
  const { approve } = signIn(t, h)
  await h.cli(['setup', '--json', '--full'])
  const gone = {
    pid: 2 ** 30,
    step: null,
    startedAt: new Date().toISOString(),
    identity: null,
    waitsFor: 'model_key',
  }
  // One was killed, one saw a key long ago, one is from before the computer started and its pid is in use again.
  const files = [
    gone,
    { ...gone, cameAt: '2026-01-01T10:00:00.000Z' },
    { ...gone, pid: process.ppid, startedAt: '2001-01-01T10:00:00.000Z' },
  ]
  files.forEach((file, n) =>
    writeFileSync(join(runDir(h.home), `agent-wait-${n}.json`), JSON.stringify(file)),
  )
  assert.equal(agentWaits(h.home, 'model_key'), false)
  const page = await approve()
  assert.match(page, /Kovo is connected to OpenRouter\. You can close this tab\.</)
  startWait(h.home, 'model_key').end()
  assert.deepEqual(marks(h.home), [], 'the next wait clears them away')
})

test('a key that OpenRouter refuses, a cancelled sign-in and a link that ends end the wait', async t => {
  const refused = harness(t)
  const browser = signIn(t, refused, { refuses: true })
  await refused.cli(['setup', '--json', '--full'])
  let page = ''
  const out = await wait(refused, async () => void (page = await browser.approve()))
  assert.match(page, /Sign-in failed/)
  assert.doesNotMatch(page, /goes on by itself/)
  assert.equal(out.data.modelKey.kind, 'refused')
  assert.match(
    out.data.message,
    /failed while checking the new key: OpenRouter did not accept the new key\./,
  )
  assert.equal(out.data.next.command, SETUP)
  assert.deepEqual(marks(refused.home), [])

  const cancelled = harness(t)
  const tab = signIn(t, cancelled)
  await cancelled.cli(['setup', '--json', '--full'])
  const no = await wait(cancelled, async () => void (await tab.approve(null)))
  assert.match(no.data.message, /The OpenRouter sign-in was cancelled\./)

  // Its time is over, or its listener is gone without a word.
  for (const gone of [{ expiresAt: 0 }, { pid: 2 ** 30 }]) {
    const h = harness(t)
    signIn(t, h)
    await h.cli(['setup', '--json', '--full'])
    const open = readFileSync(signInFile(h.home), 'utf8')
    const ended = await wait(h, () =>
      writeFileSync(signInFile(h.home), JSON.stringify({ ...JSON.parse(open), ...gone })),
    )
    assert.match(
      ended.data.message,
      /^The OpenRouter sign-in link ended before it was used\. The next `kovo setup --json` gives a fresh one\.$/,
    )
    assert.equal(ended.data.next.command, SETUP)
  }
})

test('a remote session waits for the typed key, past one that was refused, and the terminal says who goes on', async t => {
  const h = harness(t)
  h.setup.browserSignIn = browserSignIn
  const asked = await h.cli(['setup', '--json', '--full'], { env: SSH })
  assert.equal(asked.data.next.command, 'kovo wait --json')
  assert.ok(
    asked.data.message.indexOf('--key-prompt') < asked.data.message.indexOf('kovo wait --json'),
  )
  const refused = await wait(h, () => type(h, { prepareOpenRouter: async () => REFUSED }, SSH), {
    env: SSH,
  })
  assert.equal(refused.data.modelKey.kind, 'refused')
  assert.match(refused.data.message, /OpenRouter rejected that key/)

  // Setup gives the line again: the refusal is no news any more.
  await h.cli(['setup', '--json', '--full'], { env: SSH })
  let typed
  const out = await wait(h, async look => void (look === 20 && (typed = await type(h, {}, SSH))), {
    env: SSH,
  })
  assert.equal(out.looks, 20, 'no limit of its own')
  assert.equal(out.data.modelKey.kind, 'saved')
  assert.match(out.data.message, /^Your OpenRouter key is saved\. /)
  assert.ok(typed.stdout.includes(`OpenRouter key saved. ${GOES_ON}`), typed.stdout)
  assert.ok(!typed.stdout.includes(TELL_IT))

  const without = harness(t)
  without.setup.browserSignIn = browserSignIn
  await without.cli(['setup', '--json', '--full'], { env: SSH })
  assert.ok((await type(without, {}, SSH)).stdout.includes(`OpenRouter key saved. ${TELL_IT}`))
})

test('the user has the line for a typed key, and the key step does not say so: the wait is there until the key is', async t => {
  const line = /setup --key-prompt/
  // The step has passed, once skipped and once with a key whose account has no credit.
  for (const credit of [null, { kind: 'low', cause: 'balance', amountUsd: 0 }]) {
    const h = harness(t)
    h.setup.browserSignIn = browserSignIn
    if (credit === null) await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
    else {
      Object.assign(h.model, { credit })
      await type(h, {}, SSH)
    }
    assert.match((await wait(h, undefined, { env: SSH })).data.message, /^There is nothing to wait/)
    const asked = await h.cli(['setup', '--json', '--full', '--model-key'], { env: SSH })
    assert.match(asked.data.message, line)
    const out = await wait(h, async look => void (look === 3 && (await type(h, {}, SSH))), {
      env: SSH,
    })
    assert.equal(out.looks, 3)
    assert.match(out.data.message, /^Your OpenRouter key is saved\. /)
    // Once.
    assert.match((await wait(h, undefined, { env: SSH })).data.message, /^There is nothing to wait/)
  }

  // An agent ran the line itself, before setup came to the key.
  const early = harness(t)
  const { data } = await early.cli(['setup', '--json', '--full', '--key-prompt'], {
    setup: { promptKey: async () => ({ kind: 'no_tty' }) },
  })
  assert.match(data.message, line)
  assert.equal((await wait(early, () => type(early))).looks, 1)

  // The user would rather add a key later.
  const later = harness(t)
  later.setup.browserSignIn = browserSignIn
  later.setup.stopSignInListener = stopSignInListener
  await later.cli(['setup', '--json'], { env: SSH })
  const skip = () => later.cli(['setup', '--json', '--skip-model-key'], { env: SSH })
  assert.equal((await wait(later, skip, { env: SSH })).data.modelKey.kind, 'skipped')
})

test('before Kovo runs: the wait for a front-loaded key ends once no other setup is at work', async t => {
  const h = parkedWindows(t)
  signIn(t, h)
  const parked = await h.cli(['setup', '--json', '--full', '--app-current'])
  assert.ok(parked.data.signInUrl)
  let lock
  const out = await wait(h, async look => {
    if (look === 1) {
      lock = acquireSetupLock(h.home, Date.now(), process.ppid)
      await h.setup.stageModel(null, h.home, { key: KEY, source: 'stdin', credit: h.model.credit })
    }
    if (look === 3) lock.release()
  })
  assert.equal(out.looks, 3, 'a setup could not start before')
  assert.equal(out.data.modelKey.kind, 'received')
  assert.match(
    out.data.message,
    /^Your OpenRouter key was received; .*Windows needs to restart to finish Kovo/,
  )
})

test('a new sign-in after the key step has passed: the wait names the call that takes it up', async t => {
  const h = harness(t)
  signIn(t, h)
  await h.cli(['setup', '--json', '--full', '--skip-model-key', '--app-current'])
  const asked = await h.cli(['setup', '--json', '--full', '--model-key'])
  assert.equal(asked.data.next.command, 'kovo wait --json')
  const { kind: _, ...profile } = h.model
  const saved = { kind: 'saved', pid: process.pid, sink: 'save', profile }
  const out = await wait(h, () => writeFileSync(signInFile(h.home), JSON.stringify(saved)))
  assert.match(out.data.message, /^Your OpenRouter key is saved\. /)
  assert.equal(out.data.next.command, REDO)
  assert.equal(out.envelope.remediation[0].command, REDO)
})

test('with nothing to wait for it says so at once; a person reads one line at the start and one at the end', async t => {
  const h = harness(t)
  const none = await wait(h)
  assert.match(
    none.data.message,
    /^There is nothing to wait for: no OpenRouter key is asked for now\. /,
  )
  assert.equal(none.data.next.command, SETUP)
  const byHand = await wait(h, undefined, { args: [] })
  assert.deepEqual([byHand.stdout.split('\n').length, byHand.stderr], [2, ''])

  signIn(t, h)
  await h.cli(['setup', '--json', '--full'])
  const staged = () =>
    stageModel({ platform: 'linux' }, h.home, { key: KEY, source: 'stdin', credit: h.model.credit })
  const waited = await wait(h, staged, { args: [] })
  assert.equal(waited.stderr, 'Kovo waits for your OpenRouter key. Ctrl+C ends only this wait.\n')
  assert.equal(
    waited.stdout,
    'Your OpenRouter key was received; Kovo saves it as soon as it runs. Next: kovo setup\n',
  )
})

test('a wait that is killed harms nothing, and no longer counts', async t => {
  const h = harness(t)
  mkdirSync(runDir(h.home), { recursive: true })
  const open = {
    kind: 'waiting',
    sink: 'save',
    pid: process.pid,
    url: 'https://openrouter.ai/auth?x=1',
    expiresAt: Date.now() + 600_000,
  }
  writeFileSync(signInFile(h.home), JSON.stringify(open))
  const bin = join(import.meta.dirname, '../packages/cli/bin/kovo.mjs')
  const env = { ...process.env, KOVO_HOME: h.home, HOME: join(h.home, '..') }
  const { child } = spawnDisposable(t, process.execPath, [bin, 'wait', '--json'], {
    env,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  let printed = ''
  child.stdout.on('data', chunk => (printed += chunk))
  const over = new Promise(resolve => child.on('close', resolve))
  while (marks(h.home).length === 0 && child.exitCode === null)
    await new Promise(resolve => setTimeout(resolve, 10))
  assert.equal(agentWaits(h.home, 'model_key'), true)
  child.kill('SIGKILL')
  await over
  assert.equal(printed, '')
  assert.equal(agentWaits(h.home, 'model_key'), false)
  assert.deepEqual(JSON.parse(readFileSync(signInFile(h.home), 'utf8')), open)
})
