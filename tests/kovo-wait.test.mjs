// `kovo wait`: a coding agent waits on one command for whatever goes on: the user's sign-in (or the key they type), a job of setup or of a
// lab, what the user does outside the chat, and scans. It ends as soon as it is the agent's turn again, with the answer that `kovo status`
// or `kovo scan` gives. The setup harness with temp homes and the real sign-in code; no network but this computer's loopback.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { get } from 'node:http'
import { join } from 'node:path'
import test from 'node:test'
import { agentWaits, startWait } from '../packages/cli/src/agent-wait.mjs'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import {
  browserSignIn,
  pendingKeyFile,
  runDir,
  runSignInListener,
  stageModel,
} from '../packages/cli/src/openrouter-signin.mjs'
import { acquireSetupLock } from '../packages/cli/src/setup-lock.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { UAC_WAITING } from '../packages/cli/src/runtime/windows-features.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { recordScan } from '../packages/cli/src/scan-record.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { initialSetupState, saveSetupState, SETUP_STEPS } from '../packages/cli/src/setup-state.mjs'
import { personText } from '../packages/cli/src/setup-person.mjs'
import { CHAT_MARKS } from '../packages/cli/src/terminal-progress.mjs'
import { forgetTold, keepTold, nameEnd, toldMark } from '../packages/cli/src/told.mjs'
import { askVendorKey, vendorKeyCame } from '../packages/cli/src/user-steps.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { decodePayload, encodePayload, SERVER_FNS, serverFnId } from '../packages/cli/src/wire.mjs'
import { RunNotFoundError } from '../src/server/core/ports/oob-drain.ts'
import { withCodeSignIn } from './helpers/code-sign-in.mjs'
import { harness, parkedWindows } from './helpers/cli-setup-harness.ts'
import { keepStartedFiles } from './helpers/started-files.mjs'
import { spawnDisposable } from './helpers/disposable.ts'

const KEY = 'sk-or-v1-the-key-nobody-may-see'
const SSH = { SSH_CONNECTION: '10.0.0.2 5000 10.0.0.3 22' }
const SETUP = 'kovo setup --json'
const REDO = 'kovo setup --json --model-key'
const GOES_ON =
  'Your agent notices when it is done. If nothing happens in the chat within a minute, write there: continue the Kovo setup.'
const IN_BACKGROUND =
  ', in the background if your tool can do that and tells you when it ends (Claude Code: `run_in_background`)'
const WAIT_AGAIN =
  ' If your tool comes back while it still runs, do not end your turn: wait on it again, until it ends.'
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

/** The user brings a code into the chat, for which the agent needs the link. */
const asksForCode = home =>
  existsSync(signInFile(home)) && JSON.parse(readFileSync(signInFile(home), 'utf8')).way === 'code'

/** `kovo wait`, whose n-th look ends with `atLook(n)`. No key, token or link that calls back may be in what it prints. */
async function wait(
  h,
  atLook = () => assert.fail('it waits for nothing'),
  { args = ['--json'], code = 0, ...more } = {},
) {
  let looks = 0
  const sleep = async () => {
    assert.ok((looks += 1) < 100, 'it never ends')
    await atLook(looks)
  }
  const out = await h.cli(['wait', ...args], { sleep, ...more })
  assert.equal(out.code, code, out.stderr)
  assert.doesNotMatch(`${out.stdout}${out.stderr}`, /sk-or-/)
  if (!asksForCode(h.home))
    assert.doesNotMatch(`${out.stdout}${out.stderr}`, /openrouter\.ai\/auth|code_challenge/)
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
    message.indexOf(signInUrl) < message.indexOf('Agent: the user cannot see the text above'),
    message,
  )
  // Text before a further command shrinks to one line in some tools: there the wait starts first, in the background.
  const order =
    `Run \`${WAIT}\`${IN_BACKGROUND}: then start it first, and write the text last, as the end of your turn. ` +
    'Else write the text first, and only then run'
  assert.ok(message.includes(order), message)
  assert.ok(message.endsWith(` \`${WAIT}\`.${WAIT_AGAIN}`), message)
  const status = await h.cli(['status', '--json', '--full'])
  assert.equal(status.data.next.command, 'kovo wait --json')
  assert.match((await h.cli(['status'])).stdout, /Check again after the browser sign-in/)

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
      // The second one finds that the first has told it.
      /^Your OpenRouter key was received; Kovo saves it as soon as it runs\. (What Kovo waited for is over\. )?Next setup step: model_key\.$/,
    )
    assert.equal(out.data.next.command, SETUP)
  }

  // One that comes after the key, before and after setup has saved it.
  assert.equal((await wait(h)).data.modelKey.kind, 'received')
  const next = await h.cli(['setup', '--json', '--full'])
  assert.equal(next.data.modelKey.kind, 'saved')
  const late = await wait(h)
  assert.match(late.data.message, /^There is nothing to wait for now\. /)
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
  assert.doesNotMatch(page, /notices this by itself/)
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

test('in a remote session a wait also ends with a typed key, past one that was refused, and the terminal says who goes on', async t => {
  const h = harness(t)
  withCodeSignIn(t, h)
  const asked = await h.cli(['setup', '--json', '--full'], { env: SSH })
  // The user answers with the code in the chat, so the agent is not sent to a wait.
  assert.equal(asked.data.next.command, SETUP)
  assert.match(asked.data.message, /setup --key-prompt/)
  const looks = (await h.cli(['status'], { env: SSH })).stdout
  assert.match(
    looks,
    /Give Kovo the code from another terminal \(kovo setup .*--signin-code <code>\)/,
  )
  assert.doesNotMatch(looks, /Check again after the browser/)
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
  withCodeSignIn(t, without)
  await without.cli(['setup', '--json', '--full'], { env: SSH })
  assert.ok((await type(without, {}, SSH)).stdout.includes(`OpenRouter key saved. ${TELL_IT}`))
})

test('the user has the line for a typed key, and the key step does not say so: the wait is there until the key is', async t => {
  const line = /setup --key-prompt/
  // The step has passed, once skipped and once with a key whose account has no credit.
  for (const credit of [null, { kind: 'low', cause: 'balance', amountUsd: 0 }]) {
    const h = harness(t)
    withCodeSignIn(t, h)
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
  withCodeSignIn(t, later)
  await later.cli(['setup', '--json', '--full'], { env: SSH })
  const skip = () => later.cli(['setup', '--json', '--skip-model-key'], { env: SSH })
  assert.equal((await wait(later, skip, { env: SSH })).data.modelKey.kind, 'skipped')
})

const DEEPINFRA = ['--model-provider', 'deepinfra']

/** The key step is skipped, and the user has the line for a typed key. */
async function lineAfterSkip(t, ...provider) {
  const h = harness(t)
  withCodeSignIn(t, h)
  h.setup.listSavedModels = async () => []
  await h.cli([...SETUP.split(' ').slice(1), '--skip-model-key', '--app-current'])
  await h.cli([...REDO.split(' ').slice(1), ...provider], { env: SSH })
  return h
}

test('a typed key that is refused after a skipped step, or beside another setup, ends the wait and is told once', async t => {
  const beforeKey = harness(t)
  withCodeSignIn(t, beforeKey)
  await beforeKey.cli(['setup', '--json', ...DEEPINFRA], { env: SSH })
  for (const [h, isBeside] of [
    [await lineAfterSkip(t, ...DEEPINFRA), false],
    [await lineAfterSkip(t, ...DEEPINFRA), true],
    [beforeKey, true],
  ]) {
    const lock = isBeside ? acquireSetupLock(h.home, Date.now(), process.ppid) : null
    const refuse = () => type(h, { prepareOpenRouter: async () => REFUSED }, SSH)
    const out = await wait(h, look => look === 2 && refuse(), { env: SSH })
    assert.equal(out.looks, 2)
    assert.equal(out.data.message.split(REFUSED.reason).length, 2, out.data.message)
    lock?.release()
    const again = await wait(h, undefined, { env: SSH })
    assert.ok(!again.data.message.includes(REFUSED.reason), again.data.message)
    // The next one is another end.
    await refuse()
    assert.ok((await wait(h, undefined, { env: SSH })).data.message.includes(REFUSED.reason))
    // Setup gives the line again, and the user a good key.
    await h.cli(['setup', '--json', '--model-key'], { env: SSH })
    const good = await wait(h, look => look === 2 && type(h, {}, SSH), { env: SSH })
    assert.match(good.data.message, /^Your \w+ key is saved\. /)
  }
})

test('a typed key is refused while the code of a sign-in is awaited: the line with the code is the first next step', async t => {
  for (const [args, isBeside] of [
    [[], false],
    [[], true],
    [['--skip-model-key', '--app-current'], false],
  ]) {
    const h = harness(t)
    withCodeSignIn(t, h)
    if (args.length > 0) await h.cli(['setup', '--json', ...args])
    await h.cli(['setup', '--json', '--model-key'], { env: SSH })
    const lock = isBeside ? acquireSetupLock(h.home, Date.now(), process.ppid) : null
    const refuse = () => type(h, { prepareOpenRouter: async () => REFUSED }, SSH)
    const { data, envelope } = await wait(h, refuse, { env: SSH })
    lock?.release()
    const again = args.length > 0 ? REDO : SETUP
    assert.equal(data.next.command, again)
    const commands = envelope.remediation.map(({ command }) => command)
    assert.deepEqual(commands.slice(0, 2), [`${SETUP} --signin-code <code>`, again])
  }
})

test('a refused key of another provider ends the wait, also when only the Kovo server refuses it', async t => {
  const reason = 'This key may not run models.'
  const refused = { kind: 'blocked', reason, remediation: [] }
  for (const more of [
    { prepareOpenRouter: async () => ({ ...refused, stage: 'key_check' }) },
    { saveOpenRouter: async () => ({ ...refused, stage: 'key_save', answered: true }) },
  ]) {
    const h = await lineAfterSkip(t, ...DEEPINFRA)
    const out = await wait(h, () => type(h, more, SSH), { env: SSH })
    assert.equal(out.looks, 1)
    assert.ok(out.data.message.startsWith(`The DeepInfra key is not in Kovo: ${reason}`))
    assert.equal(out.data.next.command, REDO)
    assert.ok(!(await wait(h, undefined, { env: SSH })).data.message.includes(reason))
  }
})

test('after a refused key the wait goes on for a sign-in link that is still open', async t => {
  const h = harness(t)
  signIn(t, h)
  await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  await h.cli(['setup', '--json', '--full', '--model-key'])
  const refuse = () => type(h, { prepareOpenRouter: async () => REFUSED })
  assert.ok((await wait(h, refuse)).data.message.includes(REFUSED.reason))
  const { kind: _, ...profile } = h.model
  const saved = JSON.stringify({ kind: 'saved', pid: process.pid, sink: 'save', profile })
  const out = await wait(h, look => look === 3 && writeFileSync(signInFile(h.home), saved))
  assert.equal(out.looks, 3)
  assert.match(out.data.message, /^Your OpenRouter key is saved\. /)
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

test('a link given while Kovo starts: the wait ends with the key or with the start, whichever is first, and misses neither', async t => {
  const started = { result: { kind: 'ready', origin: URL_, note: null } }
  const RECEIVED = /^Your OpenRouter key was received; Kovo saves it as soon as it runs\. /
  const given = async () => {
    const h = harness(t)
    const user = signIn(t, h)
    stateAt(h, 'start')
    job(h, 'start', { kind: 'start' })
    let now = Date.now()
    const clock = { now: () => now, sleep: async ms => void (now += ms) }
    const asked = await h.cli(['setup', '--json', '--full'], clock)
    assert.ok(asked.data.signInUrl, asked.stdout)
    return { h, user }
  }

  const keyFirst = await given()
  const key = await wait(keyFirst.h, look => look === 2 && keyFirst.user.approve())
  assert.match(key.data.message, RECEIVED)
  assert.match(key.data.message, /Kovo setup is running \(step: start\)/)
  assert.equal(key.data.next.command, WAIT, 'the start goes on')
  const start = await wait(
    keyFirst.h,
    look => look === 3 && job(keyFirst.h, 'start', { kind: 'start' }, started),
  )
  assert.equal(start.looks, 3, 'the key is no news any more')
  assert.match(start.data.message, /^Starting Kovo is done\. /)
  assert.equal(start.data.next.command, SETUP)

  const startFirst = await given()
  const done = await wait(startFirst.h, () =>
    job(startFirst.h, 'start', { kind: 'start' }, started),
  )
  assert.match(
    done.data.message,
    /^Starting Kovo is done\. .*Not over yet: the user's OpenRouter key\./,
  )
  assert.equal(done.data.next.command, SETUP)
  const then = await wait(startFirst.h, () => startFirst.user.approve())
  assert.match(then.data.message, RECEIVED)

  const both = await given()
  const at = await wait(both.h, async () => {
    await both.user.approve()
    job(both.h, 'start', { kind: 'start' }, started)
  })
  assert.match(at.data.message, RECEIVED)
  assert.match(at.data.message, /Starting Kovo is done\./)
  assert.match((await wait(both.h)).data.message, /^There is nothing to wait for now\. /)

  // The user has to do it again: setup gives the link, and the wait would only wait for the start.
  for (const [ends, said] of [
    [user => user.approve(null), /sign-in was cancelled/],
    [
      (_user, h) => {
        const open = JSON.parse(readFileSync(signInFile(h.home), 'utf8'))
        writeFileSync(signInFile(h.home), JSON.stringify({ ...open, expiresAt: 0 }))
      },
      /link ended before it was used/,
    ],
  ]) {
    const { h, user } = await given()
    const over = await wait(h, () => ends(user, h))
    assert.match(over.data.message, said)
    assert.match(over.data.message, /Kovo setup is running \(step: start\)/)
    assert.doesNotMatch(over.data.message, /Run `kovo wait/)
    assert.equal(over.data.next.command, SETUP)
    assert.equal(over.envelope.remediation[0].command, SETUP)
    job(h, 'start', { kind: 'start' }, started)
    assert.match((await wait(h)).data.message, /^Starting Kovo is done\. /)
  }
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
  assert.match(none.data.message, /^There is nothing to wait for now\. /)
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

// --- Work of Kovo's, what the user does outside the chat, and scans ---

const WAIT = 'kovo wait --json'
const { pid: GONE } = spawnSync(process.execPath, ['-e', ''])
const PROJECT = '11111111-1111-4111-8111-111111111111'
const RUN = '22222222-2222-4222-8222-222222222222'
const OTHER_RUN = '33333333-3333-4333-8333-333333333333'
const TOKEN = 'a'.repeat(64)
const URL_ = 'http://127.0.0.1:8000'
/** What an answer about RUN ends with. */
const LINK = `${URL_}/runs/${RUN}?bootstrap=${TOKEN}`
const ENDS_WITH_LINK = ` ${LINK} (this link works once).`
const PROGRESS = { label: 'loading images', step: 2, total: 3 }

/** Setup has passed every step before `open` (null: all); `more` changes the record of the open step or the state. */
function stateAt(h, open, record = { status: 'pending' }, more = {}) {
  const state = initialSetupState(Date.now())
  const done = { status: 'done', at: new Date().toISOString(), details: {} }
  const to = open === null ? SETUP_STEPS.length : SETUP_STEPS.indexOf(open)
  SETUP_STEPS.slice(0, to).forEach(step => (state.steps[step] = done))
  if (open !== null) state.steps[open] = record
  const app = to > SETUP_STEPS.indexOf('app') ? { kind: 'repo', path: h.repo } : null
  mkdirSync(h.home, { recursive: true })
  saveSetupState(h.home, { ...state, app, driver: { kind: 'agent', since: done.at }, ...more })
}

/** The record of a job: at work, or with its `result`. */
const job = (h, name, task, more = {}) =>
  publishJob(h.home, name, {
    ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, startedAt: Date.now(), task },
    ...('result' in more ? { kind: 'finished' } : { kind: 'running', progress: PROGRESS }),
    ...more,
  })

/** What `kovo wait` and the `kovo status` after it have in common. */
async function sameAsStatus(h, out, more = {}) {
  const status = await h.cli(['status', '--json'], more)
  assert.equal(out.envelope.status, status.envelope.status)
  assert.deepEqual(out.data.next, status.data.next)
  assert.ok(out.data.message.endsWith(status.data.message), out.data.message)
}

/** Kovo's server, with these runs; `world.gone`: it does not answer. */
function server(runs) {
  const names = new Map(Object.keys(SERVER_FNS).map(name => [serverFnId(name), name]))
  /** `failing`: the server functions that answer with an error now. */
  const world = { runs, gone: false, asked: [], failing: new Set() }
  const answers = {
    workspaceData: () => ({
      ...{ projects: [], recentRuns: [] },
      openRuns: Object.values(world.runs)
        .filter(({ run }) => !['complete', 'failed', 'stopped'].includes(run.status))
        .map(({ run }) => ({ id: run.id, status: run.status })),
    }),
    runData: ({ runId }) => {
      if (world.runs[runId] === undefined) throw new RunNotFoundError()
      return world.runs[runId]
    },
    exportSarifAction: () => ({ filename: 'a.sarif', content: '{"version":"2.1.0","runs":[]}' }),
    listVerificationLeadsAction: () => ({
      judgedAssessments: [],
      tierCounts: { tier3SourceEvidenced: 0 },
    }),
    findingReproductionsAction: () => [],
    projectData: () => ({ assets: [{ origin: 'http://web:3000', thirdParty: false }] }),
    createRun: () => ({ id: RUN }),
    commandRun: ({ action }) => {
      if (action === 'scope') world.runs[RUN] = runOf('running')
      return { id: RUN }
    },
  }
  world.request = async (url, { method, body }) => {
    if (world.gone) throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    const { pathname, searchParams } = new URL(url)
    if (pathname === '/_kovo/auth/pairing-link') {
      const link = { url: `${URL_}/?bootstrap=${TOKEN}`, expiresAt: null }
      return { status: 200, headers: {}, text: JSON.stringify(link) }
    }
    const name = names.get(pathname.split('/').at(-1))
    world.asked.push(name)
    const { data } = decodePayload(
      JSON.parse(method === 'GET' ? searchParams.get('payload') : body),
    )
    let answer
    try {
      if (world.failing.has(name)) throw new Error('The database is busy.')
      answer = { result: answers[name](data) }
    } catch (error) {
      answer = { error: { message: error.message } }
    }
    const text = JSON.stringify(encodePayload(answer).t)
    return { status: 200, headers: { 'content-type': 'application/json' }, text }
  }
  return world
}
const runOf = (status, more = {}, id = RUN) => ({
  run: {
    ...{ id, projectId: PROJECT, status, budgetUsd: 25, spentUsd: 3 },
    ...{ phase: status === 'complete' ? 'complete' : 'investigation', ...more },
  },
  ...{ approvals: [], findings: [], reports: [] },
})
/** A signed-in CLI. */
const online = world => ({ env: { KOVO_TOKEN: TOKEN }, request: world.request, pollMs: 1 })
/** `kovo scan` was asked this, and its process is gone. */
function cutOff(h, asked = {}) {
  recordScan(h.home, RUN, URL_, {
    ...{ failOn: 'low', projectId: PROJECT, budget: { kind: 'preset', preset: 'quick', usd: 10 } },
    ...{ target: { kind: 'local_lab' }, personas: null, sarif: null, markdown: null, ...asked },
  })
  const file = join(h.home, 'scans', `${RUN}.json`)
  const record = JSON.parse(readFileSync(file, 'utf8'))
  writeFileSync(file, JSON.stringify({ ...record, pid: GONE, identity: null }))
}

const BLOCKED = {
  ...{ kind: 'failed', stage: 'build', fixBy: 'compose_file', services: [], blockedHosts: [] },
  ...{ hint: 'The build of web failed.', fixes: [], baseImageRegistries: [], credentialChecks: [] },
  buildHosts: { kind: 'not_built' },
}
const ENDS = [
  {
    ...{ step: 'start', platform: 'linux', nameOf: () => 'start', task: { kind: 'start' } },
    ends: [
      [{ result: { kind: 'ready', origin: URL_, note: null } }, /^Starting Kovo is done\. /],
      [
        { result: { kind: 'error', reason: 'The disk is full.', fixes: [] } },
        /^Starting Kovo failed: The disk is full\. /,
      ],
      [{ pid: GONE }, /^The background job stopped before it finished/],
    ],
  },
  {
    ...{ step: 'runtime', platform: 'win32', nameOf: () => 'runtime', task: { kind: 'runtime' } },
    ends: [
      [
        { result: { kind: 'ready', engine: 'wsl-kovo', restarted: false } },
        /^Preparing the sandbox is done\. /,
      ],
      [{ result: { kind: 'restart_required' } }, /^Preparing the sandbox has stopped: the next/],
    ],
  },
  {
    ...{ step: 'lab_boot', platform: 'linux', nameOf: h => labJobName(h.repo) },
    task: { kind: 'lab_boot', source: { kind: 'not_copied' } },
    ends: [
      [{ result: { kind: 'ready' } }, /^Starting the app in the lab is done\. /],
      [{ result: BLOCKED }, /^Starting the app in the lab failed: The build of web failed\. /],
      [
        { result: { kind: 'vendor_choice', reason: 'Which Stripe?', questions: [] } },
        /^Starting the app in the lab has stopped: the next command says what it needs\. /,
      ],
    ],
  },
]
for (const { step, platform, nameOf, task, ends } of ENDS)
  test(`the job of ${step}: the wait ends with it, however it ends, and leaves its end for the next command`, async t => {
    for (const [end, said] of ends)
      for (const isOver of [false, true]) {
        const h = harness(t, platform)
        stateAt(h, step)
        const name = nameOf(h)
        const at = { ...task, ...(step === 'lab_boot' ? { repo: h.repo } : {}) }
        job(h, name, at, isOver ? end : {})
        const status = await h.cli(['status', '--json'])
        if (!isOver) assert.equal(status.data.next.command, WAIT)
        if ('pid' in end && isOver) continue
        const out = await wait(h, look => look === 3 && job(h, name, at, end))
        assert.equal(out.looks, isOver ? 0 : 3)
        assert.match(out.data.message, said)
        assert.notEqual(out.data.next.command, WAIT)
        if (end.result?.kind === 'ready') {
          // One answer: the step is over in its first sentence, in the drawing and in the step it names next.
          const title = said.source.slice(1, said.source.indexOf(' is done'))
          assert.match(out.data.overview, new RegExp(`✓ ${title} `))
          const next = SETUP_STEPS[SETUP_STEPS.indexOf(step) + 1]
          assert.equal(out.data.next.step, next)
          assert.ok(out.data.message.endsWith(`Next setup step: ${next}.`), out.data.message)
        }
        assert.deepEqual(out.data.stillGoingOn, [])
        assert.notEqual(readJob(h.home, name), null)
        if (!('pid' in end)) await sameAsStatus(h, out)
      }
  })

test('a job of another version is waited for, and how it ended is not told', async t => {
  for (const [step, nameOf, taskOf] of [
    ['start', () => 'start', () => ({ kind: 'start' })],
    ['lab_boot', h => labJobName(h.repo), h => ({ kind: 'lab_boot', repo: h.repo })],
  ]) {
    const h = harness(t)
    stateAt(h, step)
    /** As v0.0.7-rc.1 wrote it, without a version. */
    const leave = more => {
      const owner = {
        schema: JOB_SCHEMA,
        pid: process.pid,
        identity: null,
        task: taskOf(h),
        startedAt: 1,
      }
      mkdirSync(runDir(h.home), { recursive: true })
      writeFileSync(
        join(runDir(h.home), `${nameOf(h)}.json`),
        JSON.stringify({ ...owner, ...more }),
        { mode: 0o600 },
      )
    }
    const failed = {
      kind: 'finished',
      result: { kind: 'error', reason: 'Not healthy.', fixes: [] },
    }
    leave({ kind: 'running', progress: PROGRESS })
    const during = await wait(h, look => look === 2 && leave(failed))
    assert.equal(during.looks, 2)
    assert.match(during.data.message, /^What Kovo waited for is over\. /)
    const after = await wait(h)
    assert.equal(after.looks, 0)
    assert.match(after.data.message, NOTHING)
    for (const { stdout, data } of [during, after]) {
      assert.doesNotMatch(stdout, /Not healthy/)
      assert.notEqual(data.next.command, WAIT)
    }
  }
})

/** What a boot that ended ready stores. */
const LAB_READY = {
  ...{ kind: 'ready', origin: 'http://web:3000', projectId: 'project-1', vendors: [] },
  ...{ services: [{ name: 'web', healthy: true }], blockedHosts: [], baseImageRegistries: [] },
  ...{ buildHosts: { kind: 'not_built' }, hostPorts: { kind: 'ports', ports: [] } },
}

for (const isTold of [true, false])
  test(`a boot that worked after one that failed: every command tells the one that worked (the failure was ${isTold ? '' : 'never '}told)`, async t => {
    const h = harness(t)
    const name = labJobName(h.repo)
    const task = { kind: 'lab_boot', repo: h.repo, source: { kind: 'not_copied' } }
    if (isTold) {
      stateAt(h, 'lab_boot')
      job(h, name, task, { result: BLOCKED })
      assert.match((await wait(h)).data.message, /^Starting the app in the lab failed: /)
      const failed = await h.cli(['lab', 'boot', '--json'])
      assert.equal(failed.envelope.status, 'lab_boot_failed')
      assert.match((await h.cli(['status', '--json'])).data.overview, /✗ Starting the app/)
    } else {
      const at = new Date().toISOString()
      stateAt(h, 'lab_boot', { status: 'failed', at, reason: BLOCKED.hint, remediation: [] })
    }
    const startedAt = Date.now() + 1
    job(h, name, task, { startedAt })
    const during = await h.cli(['status', '--json', '--full'])
    assert.doesNotMatch(during.stdout, /build of web failed/, 'a new boot is at work')

    keepStartedFiles(h.home, h.repo, LAB_READY)
    const out = await wait(h, () => job(h, name, task, { startedAt, result: LAB_READY }))
    const status = await h.cli(['status', '--json', '--full'])
    for (const { data, stdout } of [out, status]) {
      assert.match(data.message, /^Starting the app in the lab is done\. Next setup step: ready\.$/)
      assert.match(data.overview, /✓ Starting the app in the lab/)
      assert.doesNotMatch(stdout, /✗|build of web failed/)
      assert.equal(data.next.command, 'kovo lab boot --json')
    }
    const watchScreen = { kind: 'console', columns: () => 80, rows: () => 30, marks: CHAT_MARKS }
    const oneLook = async () => assert.fail('enough')
    const watch = await h.cli(['status', '--watch'], { setup: { watchScreen }, sleep: oneLook })
    assert.match(watch.stdout, /✓ Starting the app in the lab/)
    assert.doesNotMatch(watch.stdout, /✗/)
    const boot = await h.cli(['lab', 'boot', '--json'])
    assert.match(
      boot.data.message,
      /^The lab is healthy and Kovo reaches it at http:\/\/web:3000\./,
    )
    assert.deepEqual(h.calls, [], 'nothing was started again')
    assert.equal((await h.cli(['status', '--json'])).data.next.command, SETUP)

    // After a restore setup goes on itself, and the failure before it is just as old.
    stateAt(h, 'lab_boot', { status: 'failed', at: '2026-01-01', reason: 'Old.', remediation: [] })
    job(h, name, { kind: 'lab_restore', repo: h.repo }, { startedAt, result: LAB_READY })
    const restored = await h.cli(['status', '--json', '--full'])
    assert.doesNotMatch(restored.stdout, /✗|Old\./)
    assert.equal(restored.data.next.step, 'ready')
    assert.match(restored.data.overview, /✓ Starting the app in the lab/)

    // The other way round: a failure is the last one's, not the one before it.
    stateAt(h, 'lab_boot', { status: 'failed', at: '2026-01-01', reason: 'Old.', remediation: [] })
    job(h, name, task, { startedAt: startedAt + 1, result: BLOCKED })
    const again = await wait(h)
    assert.match(
      again.data.message,
      /Starting the app in the lab failed: The build of web failed\. /,
    )
    assert.doesNotMatch(again.data.message, /Old\./)
  })

test('a question of a job is asked by the wait as status asks it', async t => {
  const h = harness(t)
  stateAt(h, 'start')
  job(h, 'start', { kind: 'start' })
  const reason = 'Is the folder still the app?'
  const result = { kind: 'error', status: 'needs_human', reason, fixes: [] }
  const out = await wait(h, () => job(h, 'start', { kind: 'start' }, { result }))
  assert.equal(out.envelope.status, 'needs_human')
  assert.equal(out.data.message, reason)
})

test('the Windows permission: the answer is told to the user first, and the wait goes on until the job is over', async t => {
  const h = harness(t, 'win32')
  stateAt(h, 'runtime')
  const uac = { label: UAC_WAITING, step: 1, total: 2 }
  job(h, 'runtime', { kind: 'runtime' }, { progress: uac })
  const asked = await h.cli(['setup', '--json'], { sleep: turn })
  assert.equal(asked.envelope.status, 'needs_human')
  assert.equal(asked.data.next.command, WAIT)
  assert.match(asked.data.message, /permission prompt.*Agent: the user cannot see the text above/s)
  const out = await wait(h, look => {
    if (look === 2) job(h, 'runtime', { kind: 'runtime' })
    const result = { kind: 'blocked', reason: 'The permission was not given.', remediation: [] }
    if (look === 4) job(h, 'runtime', { kind: 'runtime' }, { result })
  })
  assert.equal(out.looks, 4)
  assert.match(out.data.message, /^Preparing the sandbox failed: The permission was not given\. /)
  assert.equal(out.data.next.command, SETUP)
})

test('a setup at work is waited for, also between its jobs; the lab of another app goes on by a command of its own', async t => {
  const h = harness(t)
  stateAt(h, 'start')
  const lock = acquireSetupLock(h.home, Date.now(), process.ppid)
  lock.setStep('start')
  const busy = await h.cli(['setup', '--json'])
  assert.equal(busy.data.setupRun.kind, 'already_running')
  assert.equal(busy.envelope.remediation[0].command, WAIT)
  const out = await wait(h, look => {
    if (look === 2) job(h, 'start', { kind: 'start' })
    // That setup reads how its job ended.
    if (look === 4) rmSync(join(runDir(h.home), 'start.json'))
    if (look === 6) lock.release()
  })
  assert.equal(out.looks, 6)
  assert.match(out.data.message, /^What Kovo waited for is over\. /)

  const other = join(h.home, '..', 'other')
  const task = { kind: 'lab_boot', repo: other, source: { kind: 'not_copied' } }
  job(h, labJobName(other), task)
  const lab = await wait(h, () => job(h, labJobName(other), task, { result: BLOCKED }))
  assert.match(lab.data.message, /The build of web failed\. That is the lab of /)
  assert.equal(lab.data.next.command, `kovo lab boot --repo ${other} --json`)
})

test('a restart of Windows that the user does later: the wait ends once it is no longer open, or has happened', async t => {
  const h = parkedWindows(t)
  await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal((await wait(h)).looks, 0, 'now or later: they say so in the chat')
  await h.cli(['setup', '--json', '--restart-later'])
  const parked = JSON.parse(readFileSync(h.stateFile, 'utf8'))
  const out = await wait(h, look => {
    if (look === 3) writeFileSync(h.stateFile, JSON.stringify({ ...parked, restartPending: false }))
  })
  assert.equal(out.looks, 3)

  writeFileSync(h.stateFile, JSON.stringify(parked))
  h.state.rebooted = true
  const after = await wait(h)
  assert.equal(after.data.message, 'Windows has restarted. Go on with setup.')
  assert.equal(after.data.next.command, SETUP)
  await sameAsStatus(h, after)
})

test('the admin script in the terminal of the user: done, or ended with an error', async t => {
  for (const [code, said] of [
    ['0', 'The admin script is done. Go on with setup.'],
    [
      '100',
      'The admin script ended with an error, which stands in the terminal it ran in. Go on with setup.',
    ],
  ]) {
    const h = harness(t)
    const { enableScript, enableEnded } = linuxPaths(join(h.home, '..'))
    const action = `Run \`sudo sh ${enableScript}\`.`
    const at = new Date().toISOString()
    stateAt(h, 'runtime', { status: 'needs_human', at, reason: 'One change is needed.', action })
    mkdirSync(runDir(h.home), { recursive: true })
    writeFileSync(enableScript, '')
    assert.equal((await wait(h)).looks, 0, 'a script of an older Kovo does not say when it ends')
    writeFileSync(enableEnded, '')
    const out = await wait(h, look => look === 2 && writeFileSync(enableEnded, `${code}\n`))
    assert.equal(out.looks, 2)
    assert.equal(out.data.message, said)
    assert.equal(out.data.next.command, SETUP)
    await sameAsStatus(h, out)
    const nothing = 'There is nothing to wait for now.'
    assert.equal((await wait(h)).data.message, `${nothing} ${said}`, 'told')
    writeFileSync(enableEnded, '')
    const byHand = await wait(h, () => writeFileSync(enableEnded, `${code}\n`), { args: [] })
    const line = 'Kovo waits for the admin script that you run. Ctrl+C ends only this wait.\n'
    assert.equal(byHand.stderr, line)
  }
})

test('a test key for a vendor in the terminal of the user: they read that the agent goes on, and it boots the lab', async t => {
  const h = harness(t)
  stateAt(h, 'lab_boot')
  mkdirSync(join(h.repo, '.kovo'))
  const vendors = { stripe: { uses: ['checkout_sessions'] } }
  writeFileSync(join(h.repo, '.kovo', 'lab.json'), JSON.stringify({ vendors }))
  const use = ['lab', 'vendor', 'stripe', '--use', 'test', '--repo', h.repo]
  const runner = async () => ({ code: 0, stdout: '', stderr: '' })
  const agent = { promptVendorKey: async () => ({ kind: 'no_tty' }) }
  const asked = await h.cli([...use, '--json'], { runner, setup: agent })
  assert.equal(asked.envelope.status, 'needs_human')
  assert.equal(asked.envelope.remediation[1].command, WAIT)
  assert.match(asked.data.message, /--use test[^\n]*\n\nAgent: the user cannot see/)
  const secret = 'sk_test_nobodymayseethis123'
  let typed
  const out = await wait(h, async look => {
    if (look !== 2) return
    const user = { promptVendorKey: async () => ({ kind: 'line', text: secret }) }
    typed = await h.cli(use, { runner, setup: user })
  })
  assert.ok(typed.stdout.includes(GOES_ON), `${typed.stdout}${typed.stderr}`)
  assert.equal(out.looks, 2)
  assert.match(out.data.message, /^Stripe: recorded "test"\. /)
  assert.ok(!out.stdout.includes(secret))
  assert.equal(out.data.next.command, `kovo lab boot --repo ${h.repo} --json`)
  writeFileSync(join(h.repo, '.kovo', 'lab.compose.yml'), 'services: {}\n')
  const booted = await h.cli(['lab', 'boot', '--json'], { runner })
  assert.equal(booted.envelope.status, 'ok', booted.stdout)
  assert.match((await wait(h)).data.message, /^There is nothing to wait for now\. /)
})

/** One scan with this end, as `kovo scan` and as `kovo wait` tell it. */
async function toldTwice(t, end, code) {
  const h = harness(t)
  stateAt(h, null)
  mkdirSync(join(h.home, 'labs'), { recursive: true })
  const world = server({ [RUN]: runOf('waiting', { phase: 'review', candidates: [] }) })
  world.runs[RUN].run.candidates = [{ id: PROJECT, origin: 'http://web:3000' }]
  const lab = JSON.stringify({ projectId: PROJECT, origin: 'http://web:3000' })
  writeFileSync(join(h.home, 'labs', `${labProjectName(h.repo)}.json`), lab)
  const sleep = async () => void (world.runs[RUN] = end)
  const args = ['--project', PROJECT, '--fail-on', 'low', '--budget', 'quick', '--json']
  const scan = await h.cli(['scan', ...args], { ...online(world), sleep })
  const again = await wait(h, undefined, { ...online(world), args: [RUN, '--json'], code })
  return { scan, again }
}

test('a scan whose command was cut off: `kovo wait <run-id>` gives the answer the scan gives', async t => {
  const paused = runOf('budget_paused', { spentUsd: 10, budgetUsd: 10 })
  for (const [end, status, code] of [
    [runOf('complete'), 'ok', 0],
    [runOf('failed'), 'error', 1],
    // Only `kovo scan` stops a build then.
    [paused, 'needs_human', 0],
  ]) {
    const { scan, again } = await toldTwice(t, end, code)
    assert.equal(scan.envelope.status, status, scan.stdout)
    assert.equal(again.envelope.status, status)
    const { modelKey, ...told } = again.data
    // The scan has shown its end: the second answer has nothing new to show.
    assert.deepEqual([scan.data.overviewChanged, told.overviewChanged], [true, false])
    assert.match(scan.data.overviewNote, /^Agent: copy data\.overview into your reply now\.$/)
    const own = { export: null, overviewChanged: null, overviewNote: null }
    assert.deepEqual({ ...told, ...own }, { ...scan.data, ...own })
    assert.deepEqual(again.envelope.remediation, scan.envelope.remediation)
    assert.deepEqual(told.dashboardLink, { url: LINK, expiresAt: null })
    assert.ok(told.message.endsWith(ENDS_WITH_LINK), told.message)
    assert.equal(told.url, undefined)
  }
})

test('the wait without a run id ends with a scan that is over, pauses at its budget, or was over before', async t => {
  const h = harness(t)
  stateAt(h, null)
  const world = server({ [RUN]: runOf('running') })
  const at = online(world)
  const over = await wait(h, look => look === 3 && (world.runs[RUN] = runOf('complete')), at)
  assert.equal(over.looks, 3)
  assert.match(over.data.message, new RegExp(`^Run ${RUN} passed`))
  assert.equal(over.data.failOn, 'high', 'nobody asked for another level')

  world.runs[RUN] = runOf('running')
  const paused = runOf('budget_paused', { spentUsd: 25 })
  const held = await wait(h, look => look === 2 && (world.runs[RUN] = paused), at)
  assert.equal(held.data.hold.kind, 'budget_paused')
  assert.match(held.envelope.remediation[0].command, /^kovo runs budget .* --resume --json$/)
  assert.equal((await wait(h, undefined, at)).data.hold, undefined, 'the user has been asked')

  // The scan was cut off, and what it had to say has not been said. Once.
  cutOff(h)
  world.runs[RUN] = runOf('complete')
  const late = await wait(h, undefined, at)
  assert.equal(late.data.failOn, 'low')
  assert.deepEqual(late.data.budget, { kind: 'preset', preset: 'quick', usd: 10 })
  assert.match((await wait(h, undefined, at)).data.message, /^There is nothing to wait for now\. /)
})

test('a scan that was cut off before it began, and a run that somebody made in the dashboard', async t => {
  const h = harness(t)
  stateAt(h, null)
  const world = server({ [RUN]: runOf('waiting', { phase: 'review' }) })
  const at = online(world)
  assert.match((await wait(h, undefined, at)).data.message, /^There is nothing to wait for now/)
  cutOff(h)
  const looksAt = async args => h.cli(['wait', ...args, '--json'], at)
  for (const args of [[], [RUN]]) {
    const out = await looksAt(args)
    assert.equal(out.envelope.status, 'error', out.stdout)
    assert.match(out.data.message, /has not begun: the `kovo scan` that made it was cut off/)
    assert.equal(out.envelope.remediation[0].command, `kovo runs stop ${RUN} --json`)
  }
})

test('a scan is over while a code is awaited: the answer has the link of the sign-in', async t => {
  const h = harness(t)
  withCodeSignIn(t, h)
  const { signInUrl: link } = (await h.cli(['setup', '--json', '--full'], { env: SSH })).data
  const world = server({ [RUN]: runOf('running') })
  const end = look => look === 2 && (world.runs[RUN] = runOf('complete'))
  const { data, envelope } = await wait(h, end, online(world))
  assert.match(data.message, /^Run \S+ passed.* Not over yet: the code of the OpenRouter sign-in/)
  assert.equal(data.message.split(link).length, 2, data.message)
  assert.equal(data.signInUrl, link)
  assert.match(envelope.remediation.at(-1).command, /--signin-code <code>$/)
})

test('two at once: it ends at the first that needs the agent, and says what goes on', async t => {
  const h = harness(t)
  stateAt(h, 'start')
  job(h, 'start', { kind: 'start' })
  const world = server({ [RUN]: runOf('running'), [OTHER_RUN]: runOf('running', {}, OTHER_RUN) })
  const at = online(world)
  const scan = await wait(h, look => look === 2 && (world.runs[RUN] = runOf('complete')), at)
  assert.match(scan.data.message, new RegExp(`^Run ${RUN} passed.* Not over yet: Starting Kovo:`))
  assert.ok(
    scan.data.message.includes(
      `and the scan ${OTHER_RUN}. Run \`${WAIT}\`${IN_BACKGROUND}: it ends as soon as there is something for you to do.${WAIT_AGAIN}`,
    ),
  )
  assert.ok(scan.data.message.endsWith(ENDS_WITH_LINK), 'the link is last, also after the rest')
  assert.doesNotMatch(personText(scan.data.message), /your tool|your turn|background/)
  assert.deepEqual(scan.data.stillGoingOn, [
    { kind: 'setup', onUser: false, step: 'start' },
    { kind: 'scan', onUser: false, runId: OTHER_RUN },
  ])
  assert.equal(scan.envelope.remediation.at(-1).command, WAIT)

  const result = { kind: 'error', reason: 'The disk is full.', fixes: [] }
  const setup = await wait(h, () => job(h, 'start', { kind: 'start' }, { result }), at)
  assert.match(
    setup.data.message,
    /^Starting Kovo failed: The disk is full\. .*Not over yet: the scan/,
  )
  assert.equal(setup.data.next.command, SETUP)
  assert.equal(setup.envelope.remediation.at(-1).command, WAIT)
})

test("Kovo's server goes away, or the run does: the wait ends and says so", async t => {
  const h = harness(t)
  stateAt(h, null)
  h.setup.checkHealth = async () => ({ ok: !world.gone, status: world.gone ? 0 : 200 })
  const world = server({ [RUN]: runOf('running') })
  const at = online(world)
  const goes = async look => void (look === 2 && (world.gone = true))
  const out = await wait(h, goes, at)
  assert.equal(out.looks, 2)
  const said = new RegExp(`^Kovo's server went away while run ${RUN} was at work.*ECONNREFUSED`)
  assert.match(out.data.message, said)
  assert.deepEqual(out.data.live, { kind: 'down' })
  assert.equal(out.data.next.command, SETUP)

  world.gone = false
  let looks = 0
  const sleep = async () => void goes((looks += 1))
  const one = await h.cli(['wait', RUN, '--json'], { ...at, sleep })
  assert.equal(one.envelope.status, 'error')
  assert.match(one.data.message, said)
  assert.equal(one.envelope.remediation[0].command, SETUP)

  world.gone = false
  const deleted = await wait(h, () => void delete world.runs[RUN], at)
  assert.match(deleted.data.message, /^Kovo has nothing more on run .*: Run not found/)
})

test('a person sees the lines that setup and a scan have', async t => {
  const h = harness(t)
  stateAt(h, 'start')
  job(h, 'start', { kind: 'start' })
  const world = server({ [RUN]: runOf('running') })
  const verify = () => (world.runs[RUN] = runOf('running', { phase: 'verification' }))
  const ready = { kind: 'ready', origin: URL_, note: null }
  const out = await wait(
    h,
    look => {
      if (look === 2) verify()
      if (look === 4) job(h, 'start', { kind: 'start' }, { result: ready })
    },
    { ...online(world), args: [] },
  )
  assert.deepEqual(out.stderr.trim().split('\n'), [
    `[kovo] ${RUN.slice(0, 8)} investigation/running`,
    '[kovo] Starting Kovo (about 5 minutes the first time, mostly loading the images; faster later)',
    '   loading images',
    `[kovo] ${RUN.slice(0, 8)} verification/running`,
    'ok [3/7] Starting Kovo - 0 s',
  ])
  assert.match(out.stdout, /^Starting Kovo is done\. Not over yet: the scan .* Next: kovo setup\n$/)
})

// --- Each end is told once ---

// Every answer of these commands says first that a key was received, until it is saved.
const NOTHING =
  /^(Your OpenRouter key was received; .* runs\. )?There is nothing to wait for now\. /
const DISK_FULL = { result: { kind: 'error', reason: 'The disk is full.', fixes: [] } }
/** The lab of another app, at work or over: what goes on beside the thing that a test is about. */
function beside(h, more = {}) {
  const repo = join(h.home, '..', 'beside')
  job(h, labJobName(repo), { kind: 'lab_boot', repo, source: { kind: 'not_copied' } }, more)
}
const BESIDE_ENDS =
  /^(Your OpenRouter key was received; .* runs\. )?Starting the app in the lab is done\. That is the lab of \S+beside\. /
/** A wait that goes on until the job beside it ends, at its third look. */
async function waitsForBeside(h, at) {
  const out = await wait(h, look => look === 3 && beside(h, { result: { kind: 'ready' } }), at)
  assert.equal(out.looks, 3)
  assert.match(out.data.message, BESIDE_ENDS)
}
const adminScript = (h, code, second) => {
  const { enableScript, enableEnded } = linuxPaths(join(h.home, '..'))
  mkdirSync(runDir(h.home), { recursive: true })
  writeFileSync(enableScript, '')
  writeFileSync(enableEnded, code)
  utimesSync(enableEnded, second, second)
  const action = `Run \`sudo sh ${enableScript}\`.`
  stateAt(h, 'runtime', {
    status: 'needs_human',
    at: new Date().toISOString(),
    reason: 'One.',
    action,
  })
}

/** Each thing: at work (or with the user), and its n-th end. */
const THINGS = {
  'a job of setup': {
    said: /^Starting Kovo failed: The disk is full\./,
    going: h => (stateAt(h, 'start'), job(h, 'start', { kind: 'start' })),
    ends: (h, n) => job(h, 'start', { kind: 'start' }, { ...DISK_FULL, startedAt: n }),
  },
  'the lab of another app': {
    said: /^Starting the app in the lab failed: The build of web failed\. That is the lab of \S+other\./,
    going: h => {
      const repo = join(h.home, '..', 'other')
      stateAt(h, null)
      job(h, labJobName(repo), { kind: 'lab_boot', repo, source: { kind: 'not_copied' } })
    },
    ends: (h, n) => {
      const name = labJobName(join(h.home, '..', 'other'))
      job(h, name, readJob(h.home, name).task, { result: BLOCKED, startedAt: n })
    },
  },
  'the admin script': {
    said: /^The admin script is done\./,
    going: h => adminScript(h, '', 1),
    ends: (h, n) => adminScript(h, '0\n', n),
  },
  'the restart of Windows': {
    platform: 'win32',
    said: /^Windows has restarted\./,
    going: h => {
      h.setup.bootId = async () => 'now'
      const restart = { bootId: 'now', choice: 'later' }
      stateAt(h, 'runtime', undefined, { restartPending: true, restart })
    },
    // The boot in which Kovo asked for it.
    ends: (h, n) => {
      const restart = { bootId: `boot ${n}`, choice: 'later' }
      stateAt(h, 'runtime', undefined, { restartPending: true, restart })
    },
    // One look at the boot id is enough for a wait, which a restart would end.
    endsDuring: false,
  },
  'the key of a vendor': {
    said: /^Stripe: recorded "test"\./,
    going: h => (
      stateAt(h, 'lab_boot'),
      askVendorKey(h.home, { repo: h.repo, vendor: 'stripe', label: 'Stripe' })
    ),
    ends: (h, n) => {
      vendorKeyCame(h.home, h.repo, 'stripe', 'Stripe: recorded "test".')
      const file = readdirSync(runDir(h.home)).find(name => name.startsWith('vendor-key-'))
      utimesSync(join(runDir(h.home), file), n, n)
    },
  },
  'the OpenRouter key': {
    said: /^Your OpenRouter key was received;/,
    going: h => {
      stateAt(h, 'start')
      const open = {
        kind: 'waiting',
        sink: 'stage',
        pid: process.pid,
        url: 'x',
        expiresAt: Date.now() + 600_000,
      }
      mkdirSync(runDir(h.home), { recursive: true })
      writeFileSync(signInFile(h.home), JSON.stringify(open))
    },
    ends: async (h, n) => {
      await stageModel({ platform: 'linux' }, h.home, {
        key: KEY,
        source: 'stdin',
        credit: h.model.credit,
      })
      utimesSync(pendingKeyFile(h.home), n, n)
      rmSync(signInFile(h.home), { force: true })
    },
  },
  'a scan': {
    said: new RegExp(`^Run ${RUN} spent its`),
    going: (h, world) => (stateAt(h, null), void (world.runs[RUN] = runOf('running'))),
    ends: (_h, n, world) => void (world.runs[RUN] = runOf('budget_paused', { budgetUsd: 10 * n })),
  },
}

for (const [thing, { platform, said, going, ends, endsDuring = true }] of Object.entries(THINGS))
  test(`${thing}: each end is told once, alone and beside a job that goes on`, async t => {
    const h = harness(t, platform)
    const world = server({})
    const at = online(world)
    going(h, world)
    beside(h)
    if (!endsDuring) await ends(h, 1, world)
    const during = await wait(h, look => look === 2 && ends(h, 1, world), at)
    assert.equal(during.looks, endsDuring ? 2 : 0)
    assert.match(during.data.message, said)
    assert.match(during.data.message, /Not over yet: the lab of \S+beside\./)

    await waitsForBeside(h, at)
    const told = await wait(h, undefined, at)
    assert.match(told.data.message, NOTHING, 'told, and nothing goes on')

    await ends(h, 2, world)
    assert.match((await wait(h, undefined, at)).data.message, said, 'the second end is another one')
    assert.match((await wait(h, undefined, at)).data.message, NOTHING)

    beside(h)
    await ends(h, 3, world)
    assert.match((await wait(h, undefined, at)).data.message, said, 'over before, beside a job')
    await waitsForBeside(h, at)
  })

test('a fault that was told is still named when nothing goes on, and a person reads the same', async t => {
  const h = harness(t)
  stateAt(h, 'start')
  job(h, 'start', { kind: 'start' }, DISK_FULL)
  const byHand = await wait(h, undefined, { args: [] })
  assert.equal(byHand.stdout, 'Starting Kovo failed: The disk is full. Next: kovo setup\n')
  const fault = /^There is nothing to wait for now\. Starting Kovo failed: The disk is full\. /
  for (const args of [['--json'], []])
    assert.match((await wait(h, undefined, { args })).stdout, new RegExp(fault.source.slice(1)))
})

test('what `kovo setup` or `kovo status` told, or went on after, is no news for the wait', async t => {
  // The user says in the chat that the script is done, and the agent runs setup: the sandbox is prepared then.
  for (const command of ['setup', 'status']) {
    const h = harness(t)
    adminScript(h, '0\n', 1)
    if (command === 'setup') job(h, 'runtime', { kind: 'runtime' })
    else beside(h)
    let now = Date.now()
    const clock = { now: () => now, sleep: async ms => void (now += ms) }
    const out = await h.cli([command, '--json'], clock)
    assert.match(
      out.data.message,
      command === 'setup' ? /^Setup in progress: Preparing/ : /^The admin script is done\./,
    )
    if (command === 'status') await waitsForBeside(h)
    else {
      const result = { kind: 'blocked', reason: 'No KVM.', remediation: [] }
      const over = await wait(
        h,
        look => look === 3 && job(h, 'runtime', { kind: 'runtime' }, { result }),
      )
      assert.equal(over.looks, 3)
      assert.match(over.data.message, /^Preparing the sandbox failed: No KVM\./)
    }
  }

  // `kovo status` finds a job that was killed; `kovo status` asks what a job has left to ask.
  const reason = 'Is the folder still the app?'
  const question = { result: { kind: 'error', status: 'needs_human', reason, fixes: [] } }
  for (const [end, said] of [
    [{ pid: GONE }, /stopped before it finished/],
    [question, /still the app/],
  ]) {
    const h = harness(t)
    stateAt(h, 'start')
    job(h, 'start', { kind: 'start' }, end)
    beside(h)
    assert.match((await h.cli(['status', '--json'])).data.message, said)
    await waitsForBeside(h)
  }

  // Setup says in its own answer that the key is saved.
  const h = harness(t)
  await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.notEqual(toldMark(h.home, 'model_key'), null)
})

test('an agent that knew the key as open hears that the user typed it, also when no wait was there', async t => {
  const h = harness(t)
  withCodeSignIn(t, h)
  await h.cli(['setup', '--json', '--full'], { env: SSH })
  await type(h, {}, SSH)
  beside(h)
  assert.match(
    (await wait(h, undefined, { env: SSH })).data.message,
    /^Your OpenRouter key is saved\. /,
  )
  await waitsForBeside(h, { env: SSH })
})

test('two waits at once: what one has told, the other does not tell again, and goes on with the rest', async t => {
  const h = harness(t)
  stateAt(h, 'start')
  job(h, 'start', { kind: 'start' })
  beside(h)
  let release
  const isTold = new Promise(resolve => (release = resolve))
  const slow = wait(h, async look => {
    if (look === 1) await isTold
    if (look === 3) beside(h, { result: { kind: 'ready' } })
  })
  const quick = await wait(h, look => look === 2 && job(h, 'start', { kind: 'start' }, DISK_FULL))
  assert.match(quick.data.message, /^Starting Kovo failed: The disk is full\./)
  release()
  const { looks, data } = await slow
  assert.equal(looks, 3)
  assert.match(data.message, BESIDE_ENDS)
})

test('an answer that cannot be printed has told nothing, and a damaged file costs one answer', async t => {
  const h = harness(t)
  stateAt(h, 'start')
  job(h, 'start', { kind: 'start' }, DISK_FULL)
  const said = /^Starting Kovo failed: The disk is full\. /
  // Only the answer is lost, or whatever the command prints.
  for (const isOnce of [true, false]) {
    let lost = 0
    const stdout = () => {
      lost += 1
      if (lost === 1 || !isOnce) throw new Error('EPIPE')
    }
    await assert.rejects(h.cli(['wait', '--json'], { stdout }))
  }
  const closed = { namedEnds: [], printed: async () => false }
  nameEnd(closed, h.home, { thing: 'job:start', mark: 'x' })
  await keepTold(closed)
  assert.equal(toldMark(h.home, 'job:start'), null)
  assert.match((await wait(h)).data.message, said)
  assert.match((await wait(h)).data.message, NOTHING)
  const told = join(runDir(h.home), 'told')
  for (const name of readdirSync(told)) writeFileSync(join(told, name), '\0')
  assert.match((await wait(h)).data.message, said)
  assert.match((await wait(h)).data.message, NOTHING)
})

test('a scan that was cut off: a failed export, an error of the server and a wait that breaks off leave its result to tell', async t => {
  const h = harness(t)
  stateAt(h, null)
  cutOff(h)
  const world = server({ [RUN]: runOf('complete') })
  const at = online(world)
  world.failing.add('exportSarifAction')
  const failed = await wait(h, undefined, { ...at, code: 1 })
  assert.match(failed.data.message, /The database is busy/)
  world.failing.clear()

  // It stays so: the wait says it, and the scan is not told by that.
  world.failing.add('runData')
  const unknown = await wait(h, () => {}, at)
  assert.equal(unknown.looks, 1, 'it looked again')
  assert.match(
    unknown.data.message,
    new RegExp(`^Kovo's server does not say how run ${RUN} is: The database is busy\\. `),
  )
  const one = await h.cli(['wait', RUN, '--json'], { ...at, sleep: turn })
  assert.match(one.data.message, /^The database is busy\.$/)
  // Beside a job the wait goes on, and says it at the end.
  beside(h)
  const late = await wait(h, look => look === 3 && beside(h, { result: { kind: 'ready' } }), at)
  assert.equal(late.looks, 3)
  assert.match(late.data.message, /does not say how run/)

  // One error, then a good answer; for the list of the scans, too.
  for (const name of ['runData', 'workspaceData']) {
    world.failing.add(name)
    forgetTold(h.home, `scan:${RUN}`)
    const out = await wait(h, () => world.failing.clear(), at)
    assert.match(out.data.message, new RegExp(`^Run ${RUN} passed`))
    assert.equal(out.looks, name === 'runData' ? 1 : 0)
    world.failing.clear()
  }
  assert.match((await wait(h, undefined, at)).data.message, NOTHING)
  world.failing.add('runData')
  const again = await h.cli(['wait', RUN, '--json'], {
    ...at,
    sleep: async () => world.failing.clear(),
  })
  assert.match(again.data.message, new RegExp(`^Run ${RUN} passed`))
})

test('a scan that an earlier Kovo has answered is no news, and an answer that repeats an old end writes no file', async t => {
  const h = harness(t)
  stateAt(h, null)
  const labs = join(h.home, 'labs')
  mkdirSync(labs, { recursive: true })
  const lab = JSON.stringify({ projectId: PROJECT, origin: 'http://web:3000' })
  writeFileSync(join(labs, `${labProjectName(h.repo)}.json`), lab)
  const sarif = join(h.repo, 'out.sarif')
  const report = join(h.repo, '.kovo', 'runs', RUN, 'report.md')
  cutOff(h, { sarif })
  // That Kovo kept no told marks: it noted the answer in the record.
  const file = join(h.home, 'scans', `${RUN}.json`)
  const record = JSON.parse(readFileSync(file, 'utf8'))
  writeFileSync(file, JSON.stringify({ ...record, answered: true }))
  const endedAt = createdAt => ({
    ...runOf('complete'),
    reports: [{ id: PROJECT, version: 1, createdAt }],
  })
  const world = server({ [RUN]: endedAt(Date.parse('2001-01-01T10:00:00.000Z')) })
  const at = online(world)
  assert.match((await wait(h, undefined, at)).data.message, NOTHING)
  // Asked for by its id it is answered, and says how to get the report.
  const old = await wait(h, undefined, { ...at, args: [RUN, '--json'] })
  assert.match(old.data.message, new RegExp(`^Run ${RUN} passed`))
  assert.equal(old.data.export.kind, 'skipped')
  assert.ok(old.data.export.reason.includes(`kovo runs export ${RUN}`), old.data.export.reason)
  assert.deepEqual(old.data.reports, {})
  assert.deepEqual([existsSync(sarif), existsSync(report)], [false, false])

  // One that nobody has told is news, with its files. They are the user's from then on.
  forgetTold(h.home, `scan:${RUN}`)
  cutOff(h, { sarif })
  world.runs[RUN] = endedAt(Date.now())
  const first = await wait(h, undefined, at)
  assert.deepEqual([first.data.export.report, first.data.reports], [report, { sarif }])
  for (const file of [sarif, report]) writeFileSync(file, 'changed by the user')
  const again = await wait(h, undefined, { ...at, args: [RUN, '--json'] })
  assert.deepEqual([again.data.export, again.data.reports], [first.data.export, { sarif }])
  for (const file of [sarif, report])
    assert.equal(readFileSync(file, 'utf8'), 'changed by the user')
})

test('a scan whose project is gone is told once, and one that ran on after `--no-wait` too', async t => {
  // In the terminal the error itself is the answer.
  for (const args of [['--json'], [RUN, '--json'], [RUN]]) {
    const h = harness(t)
    stateAt(h, null)
    cutOff(h)
    const at = online(server({}))
    const gone = await h.cli(['wait', ...args], at)
    assert.match(gone.data?.message ?? gone.stderr, /Run not found\./)
    assert.match((await wait(h, undefined, at)).data.message, NOTHING)
  }

  const h = harness(t)
  stateAt(h, null)
  cutOff(h)
  const world = server({ [RUN]: runOf('paused') })
  const at = online(world)
  assert.equal((await wait(h, undefined, at)).data.hold.kind, 'paused')
  assert.match((await wait(h, undefined, at)).data.message, NOTHING)
  // It went on, and pauses again: no other mark, but another end.
  world.runs[RUN] = runOf('running')
  const paused = await wait(h, look => look === 2 && (world.runs[RUN] = runOf('paused')), at)
  assert.equal(paused.data.hold.kind, 'paused')
  // It ended while nobody looked.
  world.runs[RUN] = runOf('complete')
  assert.match((await wait(h, undefined, at)).data.message, new RegExp(`^Run ${RUN} passed`))
  world.asked.length = 0
  assert.match((await wait(h, undefined, at)).data.message, NOTHING)
  assert.ok(!world.asked.includes('runData'), 'nobody asks for a scan that was told')
})
