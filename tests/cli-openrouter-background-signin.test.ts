/**
 * Background OpenRouter sign-in (packages/cli/src/openrouter-signin.mjs): `kovo setup --json` returns at once with a
 * live sign-in URL while a detached listener waits for the browser. Hermetic: OpenRouter and Kovo are loopback fakes,
 * the "browser" follows the callback with fetch, and every Kovo home is a temp dir.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const signin = await load('src/openrouter-signin.mjs')
const wire = await load('src/wire.mjs')
const util = await load('src/util.mjs')
const rpc = await load('src/rpc.mjs')

const TOKEN = 'c'.repeat(64)
const KEY = 'orkey-Bg7Wp3Lm9Xc2Vb8Nt4'
const PROFILE_ID = '66666666-6666-4666-8666-666666666666'
const DEAD_PID = 2 ** 30

async function listen(
  t: TestContext,
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
) {
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => handler(req, Buffer.concat(chunks).toString('utf8'), res))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (server.closeAllConnections(), server.close(() => r()))))
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

const json = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function home(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-bg-signin-'))
  t.after(() => {
    signin.stopSignInListener(dir) // never leave a listener behind
    rmSync(dir, { force: true, recursive: true })
  })
  return dir
}

function ctx() {
  return util.createContext({
    env: {},
    homedir: '/nonexistent-home',
    stdout: () => {},
    stderr: () => {},
  })
}

/** A live, disposable process standing in for a listener pid (cleanup may signal it). */
function sleeper(t: TestContext) {
  const { child } = spawnDisposable(t, process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], {
    stdio: 'ignore',
  })
  return child.pid!
}

function writeState(dir: string, state: Record<string, unknown>) {
  mkdirSync(join(dir, 'run'), { recursive: true })
  writeFileSync(join(dir, 'run', 'openrouter-signin.json'), JSON.stringify(state))
}

test('background sign-in: a detached listener returns a live URL at once, then saves the key after the browser approves', async t => {
  const challenges = new Map<string, string>()
  const openRouter = await listen(t, (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    if (req.method === 'POST' && url.pathname === '/api/v1/auth/keys') {
      const parsed = JSON.parse(body)
      const challenge = challenges.get(parsed.code)
      const ok =
        challenge &&
        createHash('sha256').update(parsed.code_verifier).digest('base64url') === challenge
      return ok ? json(res, 200, { key: KEY }) : json(res, 403, {})
    }
    if (req.headers.authorization !== `Bearer ${KEY}`) return json(res, 401, {})
    if (url.pathname === '/api/v1/key')
      return json(res, 200, { data: { limit_remaining: null, is_free_tier: false } })
    if (url.pathname === '/api/v1/credits')
      return json(res, 200, { data: { total_credits: 10, total_usage: 1 } })
    json(res, 404, {})
  })
  const saved: unknown[] = []
  const kovo = await listen(t, (req, body, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://x')
    const isList = pathname === `/_serverFn/${wire.serverFnId('listModels')}`
    if (!isList && pathname !== `/_serverFn/${wire.serverFnId('saveModel')}`)
      return json(res, 404, {})
    if (req.headers.cookie !== `kovo_local=${TOKEN}`) return json(res, 401, {})
    if (isList) return json(res, 200, wire.encodePayload({ result: [] }).t)
    saved.push(wire.decodePayload(JSON.parse(body)).data)
    json(res, 200, wire.encodePayload({ result: { ok: true, id: PROFILE_ID } }).t)
  })
  const dir = home(t)
  rpc.writeSession(dir, { url: kovo, origin: kovo, token: TOKEN })
  const options = {
    sink: 'save',
    conn: { url: kovo, origin: kovo },
    openRouterOrigin: openRouter,
    forceBrowser: false,
    inChat: false,
  }
  const started = Date.now()
  const first = await signin.browserSignIn(ctx(), dir, options)
  // Setup never waits on the user: the first call returns needs_human (asserted below) without blocking on approval.
  checkPerfBudget({
    file: import.meta.filename,
    name: 'first-call-returns',
    ms: Date.now() - started,
    budgetMs: 10_000,
  })
  assert.equal(first.kind, 'needs_human')
  assert.ok(first.url.startsWith(`${openRouter}/auth?`))
  assert.ok(first.reason.includes(first.url), 'the message carries the live URL')

  const again = await signin.browserSignIn(ctx(), dir, options)
  assert.equal(again.kind, 'needs_human')
  assert.equal(again.url, first.url, 'a re-run reports the same live listener')
  assert.match(again.reason, /Waiting for the OpenRouter sign-in/)

  // The user approves in the browser: the callback reaches the detached process, not this one.
  const auth = new URL(first.url)
  challenges.set('code-1', auth.searchParams.get('code_challenge')!)
  const callback = new URL(auth.searchParams.get('callback_url')!)
  callback.hostname = '127.0.0.1'
  callback.searchParams.set('code', 'code-1')
  callback.searchParams.set('state', auth.searchParams.get('state')!)
  assert.match(await (await fetch(callback)).text(), /Connected/)

  let result = again
  for (
    const deadline = Date.now() + 10_000;
    result.kind === 'needs_human' && Date.now() < deadline;
  ) {
    await new Promise(r => setTimeout(r, 50))
    result = await signin.browserSignIn(ctx(), dir, options)
  }
  assert.equal(result.kind, 'ready')
  assert.equal(result.profileId, PROFILE_ID)
  assert.equal(result.source, 'oauth')
  assert.equal((saved[0] as { key: string }).key, KEY)
  assert.equal(
    existsSync(join(dir, 'run', 'openrouter-signin.json')),
    false,
    'a consumed result is cleared',
  )
})

test('background sign-in: the progress file never holds the key, and a prior failure starts a fresh listener', async t => {
  const dir = home(t)
  const pid = sleeper(t)
  writeState(dir, {
    kind: 'needs_human',
    pid: DEAD_PID,
    sink: 'save',
    stage: 'callback',
    at: '2026-12-17T10:00:00.000Z',
    reason: 'The OpenRouter sign-in was cancelled.',
    action: 'x',
    url: null,
  })
  const spawned: unknown[] = []
  const result = await signin.browserSignIn(ctx(), dir, {
    sink: 'save',
    conn: { url: 'http://127.0.0.1:1', origin: 'http://127.0.0.1:1' },
    forceBrowser: false,
    inChat: false,
    spawnListener: (_ctx: unknown, config: { sink: string; timeoutMs: number }) => {
      spawned.push(config)
      writeState(dir, {
        kind: 'waiting',
        pid,
        sink: 'save',
        url: 'https://openrouter.ai/auth?fresh=1',
        expiresAt: Date.now() + 60_000,
      })
      return pid
    },
  })
  assert.equal(spawned.length, 1)
  assert.equal(
    (spawned[0] as { timeoutMs: number }).timeoutMs,
    15 * 60_000,
    'the listener lives 15 minutes',
  )
  assert.equal(result.kind, 'retry', 'the failure leads, with a fresh URL')
  assert.deepEqual(result.failure, {
    stage: 'callback',
    reason: 'The OpenRouter sign-in was cancelled.',
    at: '2026-12-17T10:00:00.000Z',
  })
  assert.equal(result.url, 'https://openrouter.ai/auth?fresh=1')
  assert.equal(readFileSync(join(dir, 'run', 'openrouter-signin.pid'), 'utf8').trim(), String(pid))
})

test('background sign-in: a listener that dies before publishing a URL fails fast with a key-paste fallback', async t => {
  const dir = home(t)
  const started = Date.now()
  const result = await signin.browserSignIn(ctx(), dir, {
    sink: 'save',
    conn: null,
    forceBrowser: false,
    inChat: false,
    spawnListener: () => DEAD_PID,
  })
  checkPerfBudget({
    file: import.meta.filename,
    name: 'dead-listener-fails-fast',
    ms: Date.now() - started,
    budgetMs: 2_000,
  })
  assert.equal(result.kind, 'blocked')
  assert.equal(result.remediation[0].command, 'kovo setup --json --key-stdin')
})

test('background sign-in: an expired waiting record is replaced, and a staged Windows sign-in completes once', async t => {
  const dir = home(t)
  const pid = sleeper(t)
  writeState(dir, { kind: 'waiting', pid, sink: 'stage', url: 'https://old', expiresAt: 0 })
  let spawns = 0
  const options = {
    sink: 'stage',
    conn: null,
    forceBrowser: false,
    inChat: false,
    spawnListener: () => {
      spawns++
      writeState(dir, { kind: 'staged', pid, sink: 'stage' })
      return pid
    },
  }
  // A listener that already finished before setup polled reports `staged` on the next look.
  const first = await signin.browserSignIn(ctx(), dir, {
    ...options,
    spawnListener: () => (spawns++, DEAD_PID),
  })
  assert.equal(first.kind, 'blocked')
  await signin.stageModel({ ...ctx(), platform: 'linux' }, dir, {
    key: KEY,
    source: 'openrouter',
    credit: null,
  })
  writeState(dir, { kind: 'staged', pid: DEAD_PID, sink: 'stage' })
  assert.deepEqual(await signin.browserSignIn(ctx(), dir, options), { kind: 'staged' })
  assert.equal(spawns, 1)
})
