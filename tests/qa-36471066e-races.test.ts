/**
 * QA bug hunt 36471066e (merge-ops P2s), real-process regressions:
 *   1. gate-daemon-server `retire` is a compare-and-swap on the socket file the daemon bound (the shared
 *      gate-daemon-socket.mts identity primitive the client's wedged-socket release uses): a successor that rebound
 *      the path before the retire keeps its socket.
 *   2. dispatch-worker: an abort during the opencode auto-fallback is inconclusive (exit 130 `aborted`, handoff
 *      annotated `interrupted`), never the terminal exit-42 `failed` handoff, so the job is re-dispatched and retried.
 *   3. ci-auto-heal resolves its state dir and main-red.lock through the callers' one resolver (kovo-state-dir.mts):
 *      with KOVO_STATE_DIR and KOVO_GATE_STATE_DIR set apart it reads the caller's files, never `$HOME/.config/kovo`.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { createConnection } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { observeSocket, releaseObservedSocket } from '../scripts/lib/gate-daemon-socket.mts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { fromTest, spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SERVER = join(ROOT, 'scripts', 'lib', 'gate-daemon-server.mts')
const DISPATCH = join(ROOT, 'scripts', 'dispatch-worker.mjs')
const CI_HEAL = join(ROOT, 'scripts', 'ci-auto-heal.mjs')
const STAMP_CLI = join(ROOT, 'scripts', 'lib', 'main-red-lock-ownership.mts')

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Env without the runner's KOVO_* / CLAUDE_CODE_* pins (each case sets exactly what it tests). */
function cleanEnv(extra: Record<string, string>): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('KOVO_') && !k.startsWith('CLAUDE_CODE_')) env[k] = v
  return { ...env, ...extra }
}

async function waitFor(cond: () => boolean, what: () => string, ms = 4_000): Promise<void> {
  const until = Date.now() + ms
  while (!cond()) {
    if (Date.now() > until) throw new Error(`timed out waiting for ${what()}`)
    await new Promise(r => setTimeout(r, 10))
  }
}

/** A listener on `path`, closed after the test (its close unlinks whatever `path` names by then). */
const listenOn = (t: TestContext, path: string) =>
  listenDisposable(fromTest(t), (_req, res) => res.end(), { socketPath: path })

const connects = (path: string): Promise<boolean> =>
  new Promise(done => {
    const c = createConnection(path)
    c.once('connect', () => (c.destroy(), done(true)))
    c.once('error', () => done(false))
  })

/** Rebind `path` to a fresh successor socket (what a re-forked daemon does after the old file is gone). */
async function rebind(t: TestContext, path: string): Promise<number> {
  unlinkSync(path)
  await listenOn(t, path)
  return lstatSync(path).ino
}

// ---------- 1. gate-daemon retire CAS ----------

test('the shared socket CAS keeps a successor rebound after the observation', async t => {
  const path = join(tmp(t, 'kovo-qa-36471066e-cas-'), 'gd.sock')
  await listenOn(t, path)
  const observed = observeSocket(path)
  const successorIno = await rebind(t, path)
  assert.equal(releaseObservedSocket(path, observed), 'successor_kept')
  assert.equal(lstatSync(path).ino, successorIno, 'the path still names the successor')
  assert.equal(await connects(path), true)
  // Clean twin: the observed file itself is released.
  assert.equal(releaseObservedSocket(path, observeSocket(path)), 'released')
  assert.equal(existsSync(path), false)
})

function spawnDaemon(t: TestContext, socketPath: string) {
  const { child } = spawnDisposable(t, process.execPath, [SERVER, '--socket', socketPath], {
    stdio: ['ignore', 'ignore', 'pipe'],
    env: cleanEnv({}),
  })
  let err = ''
  child.stderr?.on('data', (b: Buffer) => (err += b.toString()))
  const exited = new Promise<number | null>(done => child.once('exit', code => done(code)))
  return { child, exited, stderr: () => err }
}

test('a socket rebound between the check and the retire survives the daemon retire', async t => {
  const sockDir = tmp(t, 'kovo-qa-36471066e-gd-')
  chmodSync(sockDir, 0o700)
  const socketPath = join(sockDir, 'gd.sock')
  const d = spawnDaemon(t, socketPath)
  await waitFor(
    () => d.stderr().includes('gate_daemon.ready'),
    () => `daemon ready: ${d.stderr()}`,
  )
  const successorIno = await rebind(t, socketPath)
  d.child.kill('SIGTERM') // retire before the 2s socket watch notices the rebind
  await d.exited
  assert.match(d.stderr(), /"event":"gate_daemon.retire"[^\n]*"why":"sigterm"/)
  assert.ok(existsSync(socketPath), 'the retiring daemon removed its successor socket')
  assert.equal(lstatSync(socketPath).ino, successorIno)
  assert.equal(await connects(socketPath), true)
})

test('clean twin: a retiring daemon still removes its own socket', async t => {
  const sockDir = tmp(t, 'kovo-qa-36471066e-gd-twin-')
  chmodSync(sockDir, 0o700)
  const socketPath = join(sockDir, 'gd.sock')
  const d = spawnDaemon(t, socketPath)
  await waitFor(
    () => d.stderr().includes('gate_daemon.ready'),
    () => `daemon ready: ${d.stderr()}`,
  )
  d.child.kill('SIGTERM')
  await d.exited
  assert.equal(existsSync(socketPath), false, d.stderr())
})

// ---------- 2. dispatch-worker aborted auto-fallback ----------

const EXPECTED = 'claude-opus-5-5'
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}

function dispatchFixture(t: TestContext) {
  const dir = tmp(t, 'kovo-qa-36471066e-dw-')
  const wt = join(dir, 'wt')
  mkdirSync(wt)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', wt, ...a], { encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
  git('init', '-q', '-b', 'agents/qa-abort')
  writeFileSync(join(wt, 'README.md'), 'base\n')
  git('add', 'README.md')
  git('commit', '-q', '-m', 'base')
  const log = join(dir, 'calls.jsonl')
  const claude = join(dir, 'mock-claude.mjs')
  // One genuine safety stop by the expected model (exit-42 stop class `safety-stop`).
  writeFileSync(
    claude,
    `#!/usr/bin/env node
const out = (f) => process.stdout.write(JSON.stringify(f) + '\\n')
out({ type: 'system', subtype: 'init', model: '${EXPECTED}', session_id: 's' })
out({ type: 'assistant', message: { model: '${EXPECTED}', role: 'assistant', content: [{ type: 'text', text: 'ok' }] } })
out({ type: 'result', subtype: 'success', is_error: false, safety_stops: 1, result: 'stopped',
      usage: { input_tokens: 1, output_tokens: 1, fallback_credit: null }, modelUsage: { '${EXPECTED}': { inputTokens: 1, outputTokens: 1 } } })
`,
    { mode: 0o755 },
  )
  const opencode = join(dir, 'mock-opencode.mjs')
  // hang: log, then wait to be killed; commit: finish the task with one clean commit.
  writeFileSync(
    opencode,
    `#!/usr/bin/env node
import { appendFileSync, writeFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
appendFileSync(process.env.MOCK_LOG, 'opencode\\n')
if (process.env.MOCK_OPENCODE_MODE === 'hang') setInterval(() => {}, 1000)
else {
  writeFileSync('feature.ts', 'export const feature = 1\\n')
  execFileSync('git', ['add', '-A', '--', '.', ':(exclude).kovo-handoff.json'])
  execFileSync('git', ['commit', '-q', '-m', 'feat: finish'])
  console.log('opencode finished the task')
}
`,
    { mode: 0o755 },
  )
  const env = (mode: string) =>
    cleanEnv({
      ...GIT_ENV,
      KOVO_STATE_DIR: join(dir, 'state'),
      KOVO_DISPATCH_CLAUDE_BIN: claude,
      KOVO_DISPATCH_OPENCODE_BIN: opencode,
      KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
      KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
      KOVO_WORKER_MEM_CAP: '0',
      KOVO_WORKER_REGISTRY: '0',
      MOCK_LOG: log,
      MOCK_OPENCODE_MODE: mode,
    })
  const args = [
    '--worktree',
    wt,
    '--prompt',
    'Implement the widget stream.',
    '--auto-fallback',
    'opencode',
  ]
  const handoff = () =>
    JSON.parse(readFileSync(join(wt, '.kovo-handoff.json'), 'utf8')) as {
      autoFallback?: { outcome?: string; detail?: string }
    }
  const opencodeRuns = () =>
    existsSync(log) ? readFileSync(log, 'utf8').split('\n').filter(Boolean).length : 0
  return { wt, git, env, args, handoff, opencodeRuns }
}

test('an aborted auto-fallback is inconclusive (exit 130) and the re-dispatched job is retried', async t => {
  const f = dispatchFixture(t)
  const { child } = spawnDisposable(t, process.execPath, [DISPATCH, ...f.args], {
    env: f.env('hang'),
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  child.stdout?.on('data', (b: Buffer) => (out += b.toString()))
  child.stderr?.on('data', (b: Buffer) => (out += b.toString()))
  const exited = new Promise<number | null>(done => child.once('exit', code => done(code)))
  await waitFor(
    () => f.opencodeRuns() === 1,
    () => `opencode spawn:\n${out}`,
  )
  child.kill('SIGTERM') // operator stop / consumer shutdown mid-fallback
  assert.equal(await exited, 130, out)
  assert.doesNotMatch(out, /DONE status=handoff exit=42/)
  assert.match(out, /fallback=opencode-interrupted/)
  assert.equal(
    f.handoff().autoFallback?.outcome,
    'interrupted',
    'never a terminal `failed` fallback record',
  )

  // The retry: re-dispatching the same job runs the fallback again and it lands.
  const retry = spawnSync(process.execPath, [DISPATCH, ...f.args], {
    env: f.env('commit'),
    encoding: 'utf8',
    timeout: 4_000,
  })
  assert.equal(retry.status, 0, `${retry.stdout}\n${retry.stderr}`)
  assert.match(retry.stdout, /DONE status=clean-fallback exit=0 fallback=opencode /)
  assert.equal(f.opencodeRuns(), 2)
  assert.equal(f.git('log', '-1', '--format=%s').trim(), 'feat: finish')
})

// ---------- 3. ci-auto-heal state dir from the callers' resolver ----------

test('ci-auto-heal with KOVO_STATE_DIR and KOVO_GATE_STATE_DIR set apart reads the caller files', t => {
  const dir = tmp(t, 'kovo-qa-36471066e-heal-')
  const home = join(dir, 'home')
  const stateDir = join(dir, 'state') // KOVO_STATE_DIR: the ciHeal location (ci-heal-state.json, log, pid)
  const gateDir = join(dir, 'gate') // KOVO_GATE_STATE_DIR: main-red.lock (merge-stream / merge-batch writers)
  const root = join(dir, 'repo')
  for (const d of [home, stateDir, gateDir]) mkdirSync(d, { recursive: true })
  execFileSync('git', ['init', '-q', '-b', 'main', root])
  const green = 'a'.repeat(40)
  writeFileSync(
    join(stateDir, 'ci-heal-state.json'),
    JSON.stringify({ version: 1, consecutive: 2, runs: {}, lastGreen: null }),
  )
  execFileSync(
    process.execPath,
    [STAMP_CLI, 'stamp', '--file', join(gateDir, 'main-red.lock'), '--mode', 'replace'],
    {
      input: `locked_at=t0\nbase=main\nsha=${green}\nreason=CI verify.yml failed on main\nsource=ci_check\n`,
      encoding: 'utf8',
    },
  )
  const gh = join(dir, 'fake-gh')
  const run = {
    databaseId: 77,
    headSha: green,
    status: 'completed',
    conclusion: 'success',
    createdAt: '2026-12-15T00:00:00Z',
  }
  writeFileSync(
    gh,
    `#!${process.execPath}\nprocess.stdout.write(${JSON.stringify(JSON.stringify([run]))})\n`,
    { mode: 0o755 },
  )
  const res = spawnSync(process.execPath, [CI_HEAL, '--root', root, '--check', '--json'], {
    env: cleanEnv({
      HOME: home,
      KOVO_STATE_DIR: stateDir,
      KOVO_GATE_STATE_DIR: gateDir,
      KOVO_GH_BIN: gh,
    }),
    encoding: 'utf8',
    timeout: 4_000,
  })
  assert.equal(res.status, 0, res.stderr)
  const result = JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>
  assert.equal(result.status, 'GREEN')
  assert.equal(result.staleLock, true, 'the CI lock in KOVO_GATE_STATE_DIR was read')
  const state = JSON.parse(readFileSync(join(stateDir, 'ci-heal-state.json'), 'utf8')) as Record<
    string,
    unknown
  >
  assert.equal(state.consecutive, 0, 'the heal streak in KOVO_STATE_DIR was read and reset')
  assert.match(readFileSync(join(stateDir, 'ci-heal-log.jsonl'), 'utf8'), /"healAttemptsReset":2/)
  assert.equal(
    existsSync(join(home, '.config', 'kovo')),
    false,
    'nothing re-derived under $HOME/.config/kovo',
  )
})
