/**
 * An install that skipped newer commits (`behind` in install.json) says so in the first `kovo setup` or `kovo status`
 * envelope only, while `data.install` stays on every one. Hermetic: the install directory and the home are temp dirs.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { repeatedFacts } from './helpers/envelope-repeats.ts'

const ROOT = resolve(import.meta.dirname, '..')
const load = name => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', name)).href)
const { cmdSetup } = await load('setup.mjs')
const { cmdSetupStatus } = await load('setup-status.mjs')
const { withInstallBehind } = await load('install-behind.mjs')
const { createContext } = await load('util.mjs')

const COMMIT = 'a'.repeat(40)
const behind = { newestCommit: 'b'.repeat(40), skipped: 2 }
const record = {
  ref: 'main',
  commit: COMMIT,
  server: { kind: 'exact', imageTag: `sha-${COMMIT.slice(0, 7)}` },
}

/** A temp install; `install(json)` replaces the CLI directory like the installers do (`null`: a package install). */
function machine(t, platform = 'linux') {
  const root = mkdtempSync(join(tmpdir(), 'kovo-behind-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const installDir = join(root, 'cli')
  const home = join(root, 'home')
  mkdirSync(home)
  let stdout = ''
  let stderr = ''
  const base = createContext({
    env: { KOVO_HOME: home },
    homedir: home,
    cwd: home,
    platform,
    stdout: text => (stdout += text),
    stderr: text => (stderr += text),
  })
  const ctx = { ...base, installDir }
  const call = async run => {
    stdout = ''
    await run()
    return JSON.parse(stdout)
  }
  return {
    ctx,
    home,
    installDir,
    stderr: () => stderr,
    install: json => {
      rmSync(installDir, { recursive: true, force: true })
      mkdirSync(installDir)
      if (json !== null) writeFileSync(join(installDir, 'install.json'), JSON.stringify(json))
    },
    status: () => call(() => cmdSetupStatus(ctx, { dir: home, json: true })),
    // The faked key prompt gives no key, so `cmdSetup` returns before the lock and before any step touches the host.
    setup: () =>
      call(() =>
        cmdSetup(
          ctx,
          { json: true, 'key-prompt': true },
          { interactive: false, promptKey: async () => ({ kind: 'no_tty' }) },
        ),
      ),
  }
}

const shown = env => env.warnings.filter(w => w.code === 'install_behind').length

test('the warning is shown once and the install record stays on every envelope', async t => {
  const m = machine(t)
  m.install({ ...record, behind })
  const first = await m.status()
  const warning = first.warnings.find(w => w.code === 'install_behind')
  assert.match(warning.message, /^Safe to continue: this install is 2 commit\(s\) behind main/)
  assert.doesNotMatch(warning.message, /curl|irm/)
  assert.deepEqual(repeatedFacts(first), [])
  const { updateCommand, ...install } = first.data.install
  assert.deepEqual(install, { ref: 'main', commit: COMMIT, ...behind })
  assert.match(updateCommand, /install\.sh \| KOVO_INSTALL_REF=main sh -s -- --no-setup$/)

  const second = await m.status()
  assert.equal(shown(second), 0)
  assert.deepEqual(second.data.install, first.data.install)
})

test('kovo setup and kovo status share the one showing', async t => {
  const m = machine(t)
  m.install({ ...record, behind })
  const setup = await m.setup()
  assert.equal(setup.status, 'needs_human')
  assert.equal(shown(setup), 1)
  const again = await m.setup()
  assert.equal(shown(again), 0)
  assert.deepEqual(again.data.install, setup.data.install)
  assert.equal(shown(await m.status()), 0)
})

test('a reinstall that is behind shows the warning once more', async t => {
  const m = machine(t)
  m.install({ ...record, behind })
  assert.deepEqual([shown(await m.status()), shown(await m.status())], [1, 0])
  m.install({ ...record, behind: { newestCommit: 'c'.repeat(40), skipped: 5 } })
  const env = await m.status()
  assert.equal(shown(env), 1)
  assert.equal(env.data.install.skipped, 5)
  assert.equal(shown(await m.status()), 0)
})

test('package and up-to-date installs never warn and record nothing', async t => {
  const m = machine(t)
  for (const json of [null, record]) {
    m.install(json)
    const env = await m.status()
    assert.deepEqual([env.data.install, env.warnings], [undefined, []])
    assert.deepEqual(readdirSync(m.installDir), json === null ? [] : ['install.json'])
  }
})

test('Windows gets the PowerShell update command', async t => {
  const m = machine(t, 'win32')
  m.install({ ...record, behind })
  const seen = []
  withInstallBehind((...args) => seen.push(args), m.ctx)('ok', 'hi')
  assert.match(seen[0][2].install.updateCommand, /install\.ps1 \| iex$/)
})

test('a showing that cannot be recorded still warns and says so on stderr', async t => {
  const m = machine(t)
  m.install({ ...record, behind })
  const seen = []
  const emit = withInstallBehind((...args) => seen.push(args), m.ctx)
  rmSync(m.installDir, { recursive: true })
  emit('ok', 'hi')
  assert.equal(seen[0][4].length, 1)
  assert.match(m.stderr(), /Could not record.*ENOENT/)
  assert.equal(existsSync(m.installDir), false)
})
