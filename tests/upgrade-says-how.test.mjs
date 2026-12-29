/**
 * `kovo upgrade` moves the server to the version of the CLI that runs it. When the server has that version already, it does not
 * say "upgraded": it says which version runs, and names the one command that gets a newer Kovo for the way this one was installed.
 *
 * Each case runs a copy of the CLI, stamped with a version, from the folder where that way of installing puts it. Docker is a
 * fake, homes are temp dirs, and a request to anything but the local server fails the test.
 */
import assert from 'node:assert/strict'
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'

const CLI = join(import.meta.dirname, '..', 'packages', 'cli')
const RAW = 'https://raw.githubusercontent.com/kovo-sh/kovo'
const [RELEASE, RC] = ['0.0.7', '0.0.7-rc.1']
const URL_HERE = 'http://127.0.0.1:8000'
const PLACED = '.kovo/cli'
const GLOBAL = 'lib/node_modules/@kovo-sh/cli'
const NPX = '_npx/0a1b/node_modules/@kovo-sh/cli'

/** A computer with Kovo `version` in `folder`; `installRef`: from an installer older than the server pin, at that git ref. */
async function computer(t, { folder, version, platform = 'linux', installRef = null }) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-upgrade-says-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const cli = join(homedir, folder)
  cpSync(CLI, cli, { recursive: true })
  const manifest = join(cli, 'package.json')
  const stamped = { ...JSON.parse(readFileSync(manifest, 'utf8')), version }
  writeFileSync(manifest, JSON.stringify(stamped))
  if (installRef !== null) writeFileSync(join(cli, 'install.json'), `{"ref":"${installRef}"}`)
  const load = name => import(pathToFileURL(join(cli, 'src', name)).href)
  const { cmdUpgrade } = await load('stack-upgrade.mjs')
  const { materializeStack, writeState } = await load('stack.mjs')
  const { createContext } = await load('util.mjs')
  const home = join(homedir, 'stack')
  materializeStack(home)

  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const docker = { upFails: false, serverUp: false }
  const runner = async (_command, args) => {
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.52' } }))
    if (args[0] === 'compose' && args.includes('version')) return ok('v2.40.0\n')
    if (args.includes('ps')) return ok('kovoid\n')
    if (args[0] === 'inspect')
      return ok(JSON.stringify({ 'org.opencontainers.image.version': `v${version}` }))
    if (args.includes('up')) {
      if (docker.upFails) return { code: 1, stdout: '', stderr: 'no space' }
      docker.serverUp = true
    }
    return ok()
  }
  const upgrade = async (flags = {}) => {
    let stdout = ''
    docker.serverUp = false
    const ctx = createContext({
      ...{ homedir, platform, env: {}, runner, sleep: async () => {} },
      request: async url => {
        assert.ok(String(url).startsWith(URL_HERE), `asked ${url}`)
        if (!docker.serverUp) throw new TypeError('fetch failed')
        return { status: 200, headers: {}, text: 'ok' }
      },
      readTextFile: path => {
        throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
      },
      stdout: text => (stdout += text),
      stderr: () => {},
    })
    const argv = prefix => args => [...prefix, ...args]
    ctx.stackRuntime = {
      ...{ kind: 'ready', engine: 'docker', dockerHost: null },
      ...{ dockerArgv: argv(['docker']), composeArgv: argv(['docker', 'compose']) },
    }
    const code = await cmdUpgrade(ctx, { dir: home, ...flags })
    return { code, stdout }
  }
  /** The server as an earlier start with Kovo `from` left it. */
  const ran = from =>
    writeState(home, {
      tag: `v${from}`,
      kovoImage: `ghcr.io/kovo-sh/kovo:v${from}`,
      workerImage: `ghcr.io/kovo-sh/kovo-worker:v${from}`,
      server: {
        pinned: { kind: 'release', tag: `v${from}` },
        running: { kind: 'labeled', revision: null, version: `v${from}` },
      },
    })
  return { home, docker, upgrade, ran }
}

const installer = {
  linux: `curl -fsSL ${RAW}/main/install/install.sh | sh -s -- --no-setup`,
  win32: `$env:KOVO_INSTALL_NO_SETUP='1'; irm ${RAW}/main/install/install.ps1 | iex`,
}
const both = line => ({ linux: line, win32: line.replace(/^np[mx]/, '$&.cmd') })
/** `finish`: the command that ends the move; null when the line itself does it. DIR: `--dir` with the Kovo home of the call. */
const WAYS = {
  'the installer': {
    folder: PLACED,
    version: RELEASE,
    line: installer,
    finish: 'kovo setup --json',
  },
  'npx setup, a prerelease': {
    ...{ folder: PLACED, version: RC, finish: 'kovo setup --json' },
    line: both('npx @kovo-sh/cli@next setup'),
  },
  'npm, globally': {
    ...{ folder: GLOBAL, version: RELEASE, finish: 'kovo upgrade DIR' },
    line: both('npm install -g @kovo-sh/cli@latest'),
  },
  'npm, globally, a prerelease': {
    ...{ folder: GLOBAL, version: RC, finish: 'kovo upgrade DIR' },
    line: both('npm install -g @kovo-sh/cli@next'),
  },
  'npx, each time': {
    ...{ folder: NPX, version: RELEASE, finish: null },
    line: both('npx @kovo-sh/cli@latest upgrade DIR'),
  },
  'npx, each time, a prerelease': {
    ...{ folder: NPX, version: RC, finish: null },
    line: both('npx @kovo-sh/cli@next upgrade DIR'),
  },
}

for (const [name, { folder, version, line, finish }] of Object.entries(WAYS))
  for (const platform of ['linux', 'win32'])
    test(`installed with ${name} (${platform}): nothing newer names the command for a newer Kovo`, async t => {
      const pc = await computer(t, { folder, version, platform })
      pc.ran(version)
      const here = text => text.replace('DIR', `--dir ${pc.home}`)
      const command = here(line[platform])

      const { code, stdout } = await pc.upgrade({ json: true })
      const out = JSON.parse(stdout)
      assert.deepEqual([code, out.status, out.data.kind], [0, 'ok', 'unchanged'], stdout)
      assert.match(out.data.message, new RegExp(`Kovo runs v${version}, as before\\.`))
      assert.match(out.data.message, /server follows the version of this CLI/)
      assert.deepEqual(
        out.remediation.map(fix => fix.command),
        [command],
      )
      const [{ message }] = out.remediation
      assert.ok(message.startsWith(`To get a newer Kovo, if there is one, run \`${command}\``))
      assert.ok(out.data.message.endsWith(message))
      const named = [...message.matchAll(/`([^`]+)`/g)].map(m => m[1])
      assert.deepEqual(named, finish === null ? [command] : [command, here(finish)])

      const text = await pc.upgrade()
      assert.equal(text.code, 0)
      assert.ok(text.stdout.includes(message), text.stdout)
      assert.doesNotMatch(stdout + text.stdout, /upgraded|upgrading/i)
    })

test('an upgrade that moves the server says "upgraded" and names no other command', async t => {
  const pc = await computer(t, { folder: PLACED, version: RELEASE })
  pc.ran('0.0.6')
  const { stdout } = await pc.upgrade({ json: true })
  const { data, remediation } = JSON.parse(stdout)
  assert.deepEqual([data.kind, data.from, data.tag], ['upgraded', 'v0.0.6', 'v0.0.7'])
  assert.equal(data.message, 'Kovo upgraded to v0.0.7.')
  assert.deepEqual(remediation, [])

  // The same call once more finds the server where it left it, and says so without a wait for its health.
  const again = JSON.parse((await pc.upgrade({ json: true, wait: false })).stdout).data
  assert.equal(again.kind, 'unchanged')
  assert.match(again.message, /Kovo is starting at v0\.0\.7, as before/)

  pc.ran('0.0.6')
  assert.match((await pc.upgrade()).stdout, /Upgraded Kovo to v0\.0\.7 \(from v0\.0\.6\)/)
})

test('an upgrade that finishes one that failed half way says "upgraded"', async t => {
  const pc = await computer(t, { folder: PLACED, version: RELEASE })
  pc.ran('0.0.6')
  pc.docker.upFails = true
  assert.equal(JSON.parse((await pc.upgrade({ json: true })).stdout).status, 'error')
  pc.docker.upFails = false
  assert.equal(JSON.parse((await pc.upgrade({ json: true })).stdout).data.kind, 'upgraded')
})

test('an install of one release says so and offers no command', async t => {
  const pc = await computer(t, { folder: PLACED, version: RELEASE, installRef: 'v0.0.7' })
  pc.ran(RELEASE)
  const { data, remediation } = JSON.parse((await pc.upgrade({ json: true })).stdout)
  assert.equal(data.kind, 'unchanged')
  assert.match(data.message, /this Kovo is pinned to release v0\.0\.7/)
  assert.deepEqual(remediation, [])
})
