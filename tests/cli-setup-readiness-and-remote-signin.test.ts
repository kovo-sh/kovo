/**
 * `kovo setup` readiness and remote sign-in (hermetic: recorded fakes, jobs inline, temp homes, fake env):
 * - an engine switch never reports ready before the lab is probed again after the new server started;
 * - the ready envelope carries a fresh sign-in link when the browser did not open; over SSH it opens nothing and
 *   points at the first scan, keeping the port forward in data.forwardCommand;
 * - a rejected OPENROUTER_API_KEY over SSH leads with the new-key/key-prompt route and never a localhost link;
 * - `--app-url` is checked from this computer, registered as a project, and another one later changes the app.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness, pairing } from './helpers/cli-setup-harness.ts'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const auth = await load('src/openrouter-auth.mjs')
const recovery = await load('src/setup-recovery.mjs')
const util = await load('src/util.mjs')
const SSH = { SSH_CONNECTION: '10.0.0.2 5000 10.0.0.3 22' }

test('an engine switch probes the lab again after the new server started, before reporting ready', async t => {
  const h = harness(t)
  Object.assign(h.setup, {
    labLive: async () => {
      h.calls.push('lab_live')
      return { kind: 'live' }
    },
  })
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.code, 0, JSON.stringify(done.data))

  h.calls.length = 0
  const switched = await h.cli(['setup', '--json', '--runtime', 'native'])
  assert.equal(switched.code, 0, JSON.stringify(switched.data))
  // The runtime and start steps ran again, then the lab: the lab is probed after them, before the ready envelope.
  assert.ok(h.calls.includes('runtime') && h.calls.includes('lab_boot'), h.calls.join(','))
  assert.equal(h.calls.at(-1), 'lab_live', h.calls.join(','))
})

test('an engine switch whose lab does not come back reports the lab boot, not ready', async t => {
  const h = harness(t)
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.code, 0, JSON.stringify(done.data))
  // The new engine has no record of the lab: setup boots it again, and that boot fails.
  Object.assign(h.setup, {
    labLive: async () => ({ kind: 'unrecorded' }),
    labBoot: async () => {
      h.calls.push('lab_boot')
      return h.calls.filter(c => c === 'lab_boot').length === 1
        ? {
            kind: 'ready',
            origin: 'http://web:3000',
            projectId: 'project-1',
            services: [],
            blockedHosts: [],
            buildHosts: { kind: 'not_built' },
            baseImageRegistries: [],
          }
        : { kind: 'error', reason: 'the web container exited' }
    },
  })
  h.calls.length = 0
  const switched = await h.cli(['setup', '--json', '--runtime', 'native'])
  assert.equal(switched.envelope?.status, 'lab_boot_failed', JSON.stringify(switched.data))
  assert.doesNotMatch(switched.data.message, /Kovo is ready/)
})

test('the local ready envelope spends no sign-in link and offers kovo login --json only on request', async t => {
  const { cli, setup } = harness(t)
  setup.mintPairingLink = async () => assert.fail('no sign-in link spent at ready')
  const result = await cli(['setup', '--json', '--app-current'])
  assert.equal(result.code, 0, result.stderr)
  assert.equal(result.data.signInUrl, null)
  assert.equal(result.data.remote, false)
  assert.ok(result.data.message.includes('kovo login --json'))
  assert.doesNotMatch(result.data.message, /ssh -L/)
})

test('over SSH setup never opens a browser, spends no sign-in link and leads with the first scan', async t => {
  const { cli, setup } = harness(t)
  setup.mintPairingLink = async () => assert.fail('no sign-in link spent over SSH')
  const result = await cli(['setup', '--json', '--app-current'], { env: SSH })
  assert.equal(result.code, 0, result.stderr)
  assert.equal(result.data.remote, true)
  assert.equal(result.data.signInUrl, null)
  assert.match(result.data.forwardCommand, /^ssh -N -L 8000:127\.0\.0\.1:8000 \S+@10\.0\.0\.3$/)
  assert.match(
    result.data.message,
    /^Kovo is ready\. Next, set up the test accounts and run the first scan/,
  )
  assert.equal(result.envelope?.remediation[0]?.command, 'kovo persona list --json')
  assert.ok(!result.data.message.includes(pairing))
})

function signInHome(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-readiness-'))
  t.after(() => rmSync(dir, { force: true, recursive: true }))
  return dir
}

test('a rejected OPENROUTER_API_KEY over SSH leads with the new key and the key-prompt line', async () => {
  const ctx = util.createContext({
    env: { ...SSH, OPENROUTER_API_KEY: 'sk-or-v1-rejected-key' },
    homedir: '/nonexistent',
    platform: 'linux',
    request: async () => ({ status: 401, headers: {}, text: '{}' }),
  })
  const result = await auth.prepareOpenRouter(ctx, {})
  assert.equal(result.kind, 'remote')
  assert.match(result.reason, /rejected the key in OPENROUTER_API_KEY/)
  assert.ok(result.reason.includes(auth.OPENROUTER_KEYS_URL))
  assert.ok(
    result.reason.includes(
      'run this in your own terminal (not through the agent):\n  ~/.kovo/bin/kovo setup --key-prompt\nIt asks',
    ),
  )
  assert.equal(result.command, '~/.kovo/bin/kovo setup --key-prompt')
  assert.ok(!result.reason.includes('sk-or-v1-rejected-key'))
  const outcome = recovery.modelOutcome(result, null)
  const { next, ...data } = outcome.data
  assert.deepEqual(data, { signInUrl: null, remote: true })
  assert.equal(next.command, 'kovo wait --json')
  assert.ok(!outcome.fixes.some((f: { command: string }) => f.command.includes('--key-stdin')))
})

test('a rejected OPENROUTER_API_KEY on the desktop keeps the unset-and-retry route', async () => {
  const ctx = util.createContext({
    env: { OPENROUTER_API_KEY: 'sk-or-v1-rejected-key' },
    homedir: '/nonexistent',
    request: async () => ({ status: 401, headers: {}, text: '{}' }),
  })
  const result = await auth.prepareOpenRouter(ctx, {})
  assert.equal(result.kind, 'needs_human')
  assert.match(result.action, /Unset OPENROUTER_API_KEY/)
})

test('over SSH a still-waiting localhost sign-in link is never offered unless --browser-signin', async t => {
  const home = signInHome(t)
  mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
  const url = 'https://openrouter.ai/auth?callback_url=http%3A%2F%2F127.0.0.1%3A3999'
  const listener = {
    kind: 'waiting',
    pid: process.pid,
    sink: 'save',
    url,
    expiresAt: Date.now() + 600_000,
  }
  writeFileSync(join(home, 'run', 'openrouter-signin.json'), JSON.stringify(listener), {
    mode: 0o600,
  })
  const ctx = (env: Record<string, string>) => util.createContext({ env, homedir: '/nonexistent' })
  assert.equal(recovery.liveSignInUrl(ctx(SSH), home, {}), null)
  assert.equal(recovery.liveSignInUrl(ctx(SSH), home, { 'browser-signin': true }), url)
  assert.equal(recovery.liveSignInUrl(ctx({}), home, {}), url)
})

test('--app-url that does not answer from this computer is not recorded', async t => {
  const h = harness(t)
  Object.assign(h.setup, {
    probeRunningApp: async () => ({
      kind: 'unreachable',
      reason: 'connect ECONNREFUSED 127.0.0.1:4000',
    }),
    registerRunningApp: async () => assert.fail('an unreachable app is not registered'),
  })
  const result = await h.cli([
    'setup',
    '--json',
    '--skip-model-key',
    '--app-url',
    'http://127.0.0.1:4000',
  ])
  assert.equal(result.envelope?.status, 'needs_human')
  assert.match(result.data.message, /could not reach http:\/\/127\.0\.0\.1:4000/)
  assert.match(result.data.message, /ECONNREFUSED/)
})

test('--app-url registers a project, and a different --app-url after setup changes the app', async t => {
  const h = harness(t)
  const registered: string[] = []
  Object.assign(h.setup, {
    probeRunningApp: async () => ({ kind: 'reachable', status: 200 }),
    registerRunningApp: async (_ctx: unknown, _conn: unknown, origin: string) => {
      registered.push(origin)
      return { kind: 'registered', projectId: 'project-url' }
    },
  })
  const done = await h.cli([
    'setup',
    '--json',
    '--full',
    '--skip-model-key',
    '--app-url',
    'http://127.0.0.1:4000',
  ])
  assert.equal(done.code, 0, JSON.stringify(done.data))
  assert.deepEqual(registered, ['http://127.0.0.1:4000'])
  const labBoot = done.data.steps.find((s: { step: string }) => s.step === 'lab_boot')
  assert.equal(labBoot.details.projectId, 'project-url')

  const same = await h.cli(['setup', '--json', '--app-url', 'http://127.0.0.1:4000'])
  assert.equal(same.code, 0, JSON.stringify(same.data))
  const other = await h.cli(['setup', '--json', '--app-url', 'http://127.0.0.1:5000'])
  assert.equal(other.code, 0, JSON.stringify(other.data))
  assert.match(
    other.data.message,
    /now tests http:\/\/127\.0\.0\.1:5000 instead of http:\/\/127\.0\.0\.1:4000/,
  )
  assert.deepEqual(registered, ['http://127.0.0.1:4000', 'http://127.0.0.1:5000'])
})
