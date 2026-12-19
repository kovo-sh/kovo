/**
 * A failed OpenRouter browser sign-in is visible at once and durable: the listener records which step failed and
 * shows the reason on the callback tab; `kovo status --json` reports it without starting a listener; the next
 * `kovo setup --json` leads with it, then the fresh sign-in URL; it is cleared only by a saved or skipped key.
 * Hermetic: loopback fakes for OpenRouter and Kovo, in-process listener, temp homes, no spawned processes.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const signin = await load('src/openrouter-signin.mjs')
const state = await load('src/setup-state.mjs')
const util = await load('src/util.mjs')
const rpc = await load('src/rpc.mjs')

const KEY = 'orkey-Fl4Wp3Lm9Xc2Vb8Nt4'
const TOKEN = 'd'.repeat(64)
const DEAD_PID = 2 ** 30
const AT = '2026-12-17T10:00:00.000Z'

async function listen(
  t: TestContext,
  handler: (req: IncomingMessage, res: ServerResponse) => void,
) {
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => handler(req, res))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (server.closeAllConnections(), server.close(() => r()))))
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

const json = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function tempHome(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-signin-failure-'))
  t.after(() => rmSync(dir, { force: true, recursive: true }))
  return dir
}

const listenerFile = (home: string) => join(home, 'run', 'openrouter-signin.json')

function writeListener(home: string, value: Record<string, unknown>) {
  mkdirSync(join(home, 'run'), { recursive: true })
  writeFileSync(listenerFile(home), JSON.stringify(value))
}

/** Run the listener in-process, approve in the "browser", and return the callback page and the published state. */
async function approveAndFinish(t: TestContext, openRouter: string, kovo: string) {
  const home = tempHome(t)
  rpc.writeSession(home, { url: kovo, origin: kovo, token: TOKEN })
  const ctx = util.createContext({
    env: {},
    homedir: '/nonexistent-home',
    stdout: () => {},
    stderr: () => {},
  })
  const done = signin.runSignInListener(
    ctx,
    {
      sink: 'save',
      home,
      conn: { url: kovo, origin: kovo },
      openRouterOrigin: openRouter,
      timeoutMs: 10_000,
    },
    DEAD_PID,
  )
  let waiting = signin.readSignInState(home)
  for (const deadline = Date.now() + 5_000; waiting?.kind !== 'waiting' && Date.now() < deadline;)
    (await new Promise(r => setTimeout(r, 10)), (waiting = signin.readSignInState(home)))
  assert.equal(waiting?.kind, 'waiting')
  const auth = new URL(waiting.url)
  const callback = new URL(auth.searchParams.get('callback_url')!)
  callback.hostname = '127.0.0.1'
  callback.searchParams.set('code', 'code-1')
  callback.searchParams.set('state', auth.searchParams.get('state')!)
  const page = await (await fetch(callback)).text()
  await done
  return {
    page,
    published: signin.readSignInState(home),
    raw: readFileSync(listenerFile(home), 'utf8'),
  }
}

test('listener: a rejected sign-in code is shown on the callback tab and published with its step', async t => {
  const openRouter = await listen(t, (_req, res) => json(res, 403, {}))
  const { page, published, raw } = await approveAndFinish(t, openRouter, 'http://127.0.0.1:1')
  assert.match(page, /<h1>Sign-in failed<\/h1>/)
  assert.match(page, /OpenRouter rejected the sign-in code \(expired or already used\)\./)
  assert.match(page, /run kovo setup --json to try again/)
  assert.equal(published.kind, 'needs_human')
  assert.equal(published.stage, 'code_exchange')
  assert.ok(!Number.isNaN(Date.parse(published.at)))
  assert.ok(
    !raw.includes('code-1') && !raw.includes('code_verifier'),
    'no auth code or verifier on disk',
  )
})

test('listener: a key Kovo could not save is shown on the tab (never the key) and published as key_save', async t => {
  const openRouter = await listen(t, (req, res) => {
    const path = new URL(req.url ?? '/', 'http://x').pathname
    if (path === '/api/v1/auth/keys') return json(res, 200, { key: KEY })
    if (path === '/api/v1/key')
      return json(res, 200, { data: { limit_remaining: null, is_free_tier: false } })
    return json(res, 200, { data: { total_credits: 10, total_usage: 1 } })
  })
  const kovo = await listen(t, (_req, res) => json(res, 500, { error: `boom ${KEY}` }))
  const { page, published, raw } = await approveAndFinish(t, openRouter, kovo)
  assert.match(page, /Sign-in failed/)
  assert.match(page, /Kovo could not save the OpenRouter profile/)
  assert.equal(published.kind, 'blocked')
  assert.equal(published.stage, 'key_save')
  assert.ok(
    !page.includes(KEY) && !raw.includes(KEY),
    'the key never reaches the page or the progress file',
  )
})

test('status reports a failed sign-in; setup leads with it, then a new URL that supersedes it; a saved key clears it', async t => {
  const { cli, home, stateFile } = harness(t)
  const freshUrl = 'https://openrouter.ai/auth?fresh=2'
  const waiting = async () => ({
    kind: 'needs_human',
    reason: 'Waiting.',
    action: 'Sign in.',
    url: 'https://x',
  })
  const signIn: { setup: Record<string, unknown> } = {
    setup: { openBrowser: async () => {}, browserSignIn: waiting },
  }
  assert.equal((await cli(['setup', '--json'], signIn)).code, 3)

  // The detached listener finished with a failure while nobody was looking.
  writeListener(home, {
    kind: 'needs_human',
    pid: DEAD_PID,
    sink: 'save',
    stage: 'callback',
    at: AT,
    reason: 'The OpenRouter sign-in was cancelled.',
    action: 'x',
    url: null,
  })
  const reason =
    'The OpenRouter sign-in failed while waiting for the browser: The OpenRouter sign-in was cancelled.'
  for (let i = 0; i < 2; i++) {
    const status = await cli(['status', '--json'])
    assert.equal(status.code, 0)
    assert.equal(status.data.message, reason)
    assert.deepEqual(status.data.next, {
      kind: 'failed',
      step: 'model_key',
      reason,
      command: 'kovo setup --json',
      remediation: [
        { text: 'Retry the OpenRouter sign-in', command: 'kovo setup --json' },
        {
          text: 'Pipe an existing OpenRouter key instead',
          command: 'kovo setup --json --key-stdin',
        },
        {
          text: 'Skip for now and add the OpenRouter key later in the dashboard',
          command: 'kovo setup --json --skip-model-key',
        },
      ],
    })
    assert.equal(status.envelope?.remediation[0]?.command, 'kovo setup --json')
    assert.deepEqual(status.data.signInFailure, {
      stage: 'callback',
      reason: 'The OpenRouter sign-in was cancelled.',
      at: AT,
    })
  }
  assert.ok(existsSync(listenerFile(home)), 'status never consumes or replaces the listener')
  const log = readFileSync(join(home, 'logs', 'setup.log'), 'utf8')
  assert.equal(log.match(/step=model_key signin=failed stage=callback/g)?.length, 1, 'logged once')

  // The next setup: a fresh listener (injected, no process), and an envelope that leads with the failure.
  signIn.setup.browserSignIn = (ctx: unknown, h: string, options: object) =>
    signin.browserSignIn(ctx, h, {
      ...options,
      spawnListener: () => {
        writeListener(h, {
          kind: 'waiting',
          pid: process.pid,
          sink: 'save',
          url: freshUrl,
          expiresAt: Date.now() + 60_000,
        })
        return process.pid
      },
    })
  const retry = await cli(['setup', '--json'], signIn)
  assert.equal(retry.code, 3)
  assert.equal(retry.envelope?.status, 'needs_human')
  assert.equal(
    retry.data.message,
    `${reason} Sign in again at ${freshUrl} (a browser window may already be open).`,
  )
  assert.equal(retry.data.signInUrl, freshUrl)
  assert.deepEqual(retry.data.signIn, {
    kind: 'retry',
    failure: { stage: 'callback', reason: 'The OpenRouter sign-in was cancelled.', at: AT },
  })
  assert.equal(
    JSON.parse(readFileSync(stateFile, 'utf8')).signInFailure,
    undefined,
    'the newer pending sign-in supersedes the recorded failure',
  )
  const pending = await cli(['status', '--json'])
  assert.equal(pending.data.signInFailure, null)
  // The key step reports the waiting sign-in (its fresh URL), not a failed step with retry fixes.
  assert.equal(pending.data.next.step, 'model_key')
  assert.equal(pending.data.next.kind, 'needs_human')
  assert.ok(pending.data.message.includes(freshUrl), pending.data.message)
  assert.match(
    readFileSync(join(home, 'logs', 'setup.log'), 'utf8'),
    /step=model_key signin=superseded/,
  )

  writeListener(home, {
    kind: 'saved',
    pid: DEAD_PID,
    sink: 'save',
    profile: {
      source: 'oauth',
      profileId: 'p',
      profileName: 'OpenRouter',
      model: 'm',
      credit: { kind: 'ok', balanceUsd: 3 },
    },
  })
  const done = await cli(['setup', '--json', '--app-current'], signIn)
  assert.equal(done.code, 0, done.stderr)
  assert.equal(done.data.signInFailure, null)
  assert.equal(JSON.parse(readFileSync(stateFile, 'utf8')).signInFailure, undefined)
})

test('state: skipping the key clears a recorded failure; a malformed record fails closed', () => {
  const failure = { stage: 'key_check', reason: 'OpenRouter did not accept the new key.', at: AT }
  let s = state.initialSetupState(0)
  for (const step of ['preflight', 'runtime', 'start'])
    s = state.applyOutcome(s, step, { kind: 'done' }, 0)
  s = { ...s, signInFailure: failure }
  assert.equal(state.validateSetupState(s), null)
  assert.deepEqual(
    state.applyOutcome(s, 'model_key', { kind: 'needs_human', reason: 'r', action: 'a' }, 0)
      .signInFailure,
    failure,
  )
  assert.equal(
    'signInFailure' in state.applyOutcome(s, 'model_key', { kind: 'skipped', reason: 'later' }, 0),
    false,
  )
  assert.equal(
    state.validateSetupState({ ...s, signInFailure: { ...failure, stage: 'elsewhere' } }),
    'invalid signInFailure',
  )
  assert.equal(
    state.validateSetupState({ ...s, signInFailure: { ...failure, key: KEY } }),
    'invalid signInFailure',
  )
})
