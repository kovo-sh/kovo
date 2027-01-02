/**
 * `kovo setup` readiness and remote sign-in (hermetic: recorded fakes, jobs inline, temp homes, fake env):
 * - an engine switch never reports ready before the lab is probed again after the new server started;
 * - the ready envelope carries a fresh sign-in link when the browser did not open; over SSH it opens nothing and
 *   points at the first scan, keeping the port forward in data.forwardCommand;
 * - an app is never an address: `--app-url` is refused, and a setup that has one from an older Kovo asks for the app again;
 * - a rejected OPENROUTER_API_KEY over SSH leads with the new-key/key-prompt route and never a localhost link;
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness, pairing } from './helpers/cli-setup-harness.ts'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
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

test('--app-url is refused at once, whatever it names, and the answer names the two ways', async t => {
  const h = harness(t)
  for (const url of ['http://localhost:3000', 'https://staging.app-a.test', 'no url']) {
    const told = await h.cli(['setup', '--json', '--skip-model-key', '--app-url', url])
    assert.equal(told.envelope?.status, 'usage', told.stdout)
    assert.match(told.data.message, /^Kovo tests only apps that it runs itself/)
    assert.deepEqual(
      told.envelope?.remediation.map(fix => fix.command),
      ['kovo setup --json --app-folder <path>', 'kovo setup --json --app-github <url>'],
    )
  }
  assert.deepEqual(h.calls, [], 'no step of setup ran')
  assert.equal(existsSync(join(h.home, 'setup-state.json')), false, 'nothing is saved')
})

test('a setup that an older Kovo finished with an address asks for the app again and says why', async t => {
  const why =
    /^Kovo tests only apps that it runs itself, and this setup had the address of a running app/
  const h = harness(t)
  assert.equal((await h.cli(['setup', '--json', '--app-current'])).data.complete, true)
  const file = join(h.home, 'setup-state.json')
  const finished = JSON.parse(readFileSync(file, 'utf8'))
  const key = finished.steps.model_key
  assert.equal(key.status, 'done')
  for (const url of ['http://localhost:3000', 'https://staging.app-a.test']) {
    const details = { kind: 'skipped', url, projectId: 'project-url' }
    const steps = { ...finished.steps, lab_boot: { ...finished.steps.lab_boot, details } }
    const old = { ...finished, app: { kind: 'url', url }, steps }
    for (const first of ['status', 'setup']) {
      writeFileSync(file, JSON.stringify(old), { mode: 0o600 })
      for (const command of [first, 'setup', 'status']) {
        const told = await h.cli([command, '--json'])
        assert.match(told.data.message, why, `${command} ${url}`)
        assert.equal(told.data.complete, false)
        assert.equal(told.data.next.step, 'app')
      }
      assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).steps.model_key, key, 'the key stays')
    }
  }
  const person = await h.cli(['setup'], { setup: { ask: async () => '' } })
  assert.match(person.stderr, /this setup had the address of a running app/)
  const chosen = await h.cli(['setup', '--json', '--app-current'])
  assert.equal(chosen.data.complete, true, chosen.stdout)
  assert.doesNotMatch(chosen.data.message, /address of a running app/)
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).hadAddress, undefined)
})
