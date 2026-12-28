// What Kovo says about a Linux host stays true after the host changes: a user bus that stopped but left its socket file
// is missing, a Docker error is shown instead of the usage hint after it, uninstall names only what Kovo's script or its
// kvm group request really changed, and setup says when the engine runs without container limits.
// Commands are stubs over a temp home, except the root script, which runs in a real shell with a fake package manager.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const { linuxPaths, systemdUnit } = await load('runtime/linux.mjs')
const { hostFixes, needsHuman } = await load('runtime/linux-root-fixes.mjs')
const { recordKvmGroupAsk } = await load('runtime/linux-kvm.mjs')
const { cgroupDriverArgs, userBus } = await load('runtime/linux-session.mjs')
const { planLabSubnets } = await load('lab-dns.mjs')
const { defaultRunner } = await load('util.mjs')
const { runCli } = await load('cli.mjs')

const CGROUPFS = ['--exec-opt', 'native.cgroupdriver=cgroupfs']
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-loose-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A runtime dir whose `bus` is a real socket file with nobody listening: its server was killed, so it never unlinked it. */
function deadBus(t) {
  const dir = tempDir(t)
  const serve =
    "require('net').createServer().listen(process.argv[1], () => process.kill(process.pid, 'SIGKILL'))"
  spawnSync(process.execPath, ['-e', serve, join(dir, 'bus')])
  assert.ok(existsSync(join(dir, 'bus')), 'the socket file stays')
  return dir
}

/** The container-limits row of `kovo doctor`; `busctl` answers the question whether the bus does. */
async function doctorRow(t, dir, busctl) {
  const home = tempDir(t)
  let stdout = ''
  await runCli(['doctor', '--dir', home, '--json'], {
    env: { PATH: process.env.PATH, DOCKER_HOST: `unix://${dir}/docker.sock`, XDG_RUNTIME_DIR: dir },
    homedir: home,
    nodeVersion: '24.1.0',
    platform: 'linux',
    runner: async (cmd, args, options) => {
      if (cmd === 'busctl') return busctl(cmd, args, options)
      if (args.some(arg => arg.includes('.CgroupDriver')))
        return ok(JSON.stringify({ driver: 'systemd', security: ['name=rootless'] }))
      return cmd === 'id' ? ok('1000\n') : ok('29.0.0\n')
    },
    request: async () => ({ status: 200, headers: {}, text: 'ok' }),
    stdout: line => (stdout += line),
    stderr: () => {},
  })
  return JSON.parse(stdout).data.checks.find(check => check.id === 'container-limits')
}

test('doctor fails when the user bus left its socket file but nobody listens, and passes when the bus answers', async t => {
  const dir = deadBus(t)
  // The real busctl on the real dead socket (a machine without busctl gives the same answer).
  const dead = await doctorRow(t, dir, defaultRunner)
  assert.equal(dead.status, 'FAIL', JSON.stringify(dead))
  assert.equal(dead.required, true)
  assert.match(dead.hint, /systemctl --user start dbus\.socket/)

  const asked = []
  const live = await doctorRow(t, dir, async (_cmd, args) => {
    asked.push(args)
    return ok('s "0123abcd"\n')
  })
  assert.equal(live.status, 'PASS', JSON.stringify(live))
  assert.equal(asked.length, 1)
  assert.equal(asked[0][0], `--address=unix:path=${dir}/bus`)
})

test('an engine start treats a dead bus socket as no bus: it starts the bus, else drops container limits', async t => {
  const dir = deadBus(t)
  for (const starts of [true, false]) {
    let answers = false
    const ctx = {
      env: {},
      log: () => {},
      fs: { access: async path => (path.startsWith('/sys/') ? undefined : fsp.access(path)) },
      exec: async (cmd, args) => {
        if (cmd === 'busctl') return answers ? ok() : failed('Connection refused')
        if (args.includes('start')) answers = starts
        return ok('loaded\n')
      },
    }
    assert.deepEqual(await userBus(ctx, dir), { kind: starts ? 'running' : 'not_started' })
    answers = false
    assert.deepEqual([...(await cgroupDriverArgs(ctx, '1000', dir))], starts ? [] : CGROUPFS)
  }
})

test('a Docker error with a usage hint last shows the line that states the error', async t => {
  const cause =
    'docker: Error response from daemon: failed to create task: Interactive authentication required.'
  const stderr = `${cause}\n\nRun 'docker run --help' for more information\n`
  const engine = {
    docker: async args => (args[0] === 'run' ? { code: 125, stdout: '', stderr } : ok()),
  }
  const where = {
    project: 'lab',
    networks: ['default'],
    hostRoutes: () => assert.fail('not reached'),
  }
  const plan = await planLabSubnets(engine, { home: tempDir(t), ...where })
  assert.equal(plan.kind, 'failed')
  assert.ok(plan.reason.includes(cause), plan.reason)
  assert.match(plan.reason, /could not read the engine host's routes.*kovo doctor --json/)
})

/**
 * A Debian host without newuidmap over a real temp home. `sh` finds only a fake dpkg and apt-get whose database is a
 * directory with one file per installed package.
 */
function debian(t, { aptFails = false } = {}) {
  const homedir = tempDir(t)
  const db = join(homedir, 'db')
  const bin = join(homedir, 'bin')
  mkdirSync(db)
  mkdirSync(bin)
  const tool = (name, body) =>
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  tool('dpkg', `[ -e '${db}'/"$2" ] && echo 'Status: install ok installed'`)
  tool('apt-get', aptFails ? 'exit 100' : `[ "$1" = update ] || : > '${db}'/"$3"`)
  const env = { PATH: `${bin}:/usr/bin:/bin` }
  const groups = ['ana']
  const system = {
    '/etc/subuid': 'ana:1:65536\n',
    '/etc/subgid': 'ana:1:65536\n',
    '/etc/os-release': 'ID=debian\n',
  }
  const missing = path => Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  const own = path => path.startsWith(homedir)
  const exec = async (cmd, args) => {
    if (cmd === 'id')
      return ok(args[0] === '-u' ? '1000\n' : args[0] === '-nG' ? `${groups.join(' ')}\n` : 'ana\n')
    if (cmd === 'sh' && args[1] === 'command -v "$1"')
      return ['apt-get', 'nft', 'sudo'].includes(args.at(-1)) ? ok() : failed()
    if (cmd !== 'sh') return failed()
    const res = spawnSync('/bin/sh', args, { env, encoding: 'utf8' })
    return { code: res.status, stdout: res.stdout, stderr: res.stderr }
  }
  const ctx = {
    homedir,
    env: {},
    log: () => {},
    exec,
    fs: {
      ...fsp,
      access: async path => {
        if (!own(path)) throw missing(path)
        return fsp.access(path)
      },
      readFile: async path => {
        if (own(path)) return fsp.readFile(path, 'utf8')
        if (path in system) return system[path]
        throw missing(path)
      },
      open: async () => {
        throw Object.assign(new Error('denied'), { code: 'EACCES' })
      },
    },
  }
  const p = linuxPaths(homedir, {})
  return {
    ctx,
    groups,
    offer: async () => {
      const fixes = await hostFixes(ctx, { user: 'ana', uid: '1000' })
      assert.equal((await needsHuman(ctx, fixes.reasons, fixes.steps)).kind, 'needs_human')
    },
    runScript: () => spawnSync('/bin/sh', [p.enableScript], { env, encoding: 'utf8' }),
    installByHand: pkg => writeFileSync(join(db, pkg), ''),
    removeByHand: pkg => rmSync(join(db, pkg)),
    record: () => readFileSync(p.rootLedger, 'utf8'),
    uninstall: async () => {
      let stdout = ''
      const options = {
        env: {},
        homedir,
        platform: 'linux',
        runner: exec,
        stdout: text => (stdout += text),
      }
      await runCli(['uninstall', '--purge', '--json'], options)
      return JSON.parse(stdout).data
    },
  }
}

const UIDMAP = {
  name: 'uidmap',
  remove: 'run `sudo apt-get remove uidmap` if nothing else needs it',
}

test('a root script that was offered but never run leaves nothing for uninstall to list', async t => {
  const host = debian(t)
  await host.offer()
  const data = await host.uninstall()
  assert.deepEqual(data.keptPackages, [])
  assert.doesNotMatch(data.message, /Optional/)
})

test('a root script that ran makes uninstall list the package once, unless the user removed it since', async t => {
  const host = debian(t)
  await host.offer()
  const ran = host.runScript()
  assert.equal(ran.status, 0, ran.stderr)
  assert.equal(host.runScript().status, 0)
  assert.equal(host.record(), 'apt-get:uidmap\n')
  const data = await host.uninstall()
  assert.deepEqual(data.keptPackages, [UIDMAP])
  assert.ok(data.message.includes(`uidmap: ${UIDMAP.remove}`), data.message)

  const removed = debian(t)
  await removed.offer()
  removed.runScript()
  removed.removeByHand('uidmap')
  assert.deepEqual((await removed.uninstall()).keptPackages, [])
})

test('a package the user installed by hand is not listed, with or without running the script after', async t => {
  for (const runs of [false, true]) {
    const host = debian(t)
    await host.offer()
    host.installByHand('uidmap')
    if (runs) assert.equal(host.runScript().status, 0)
    assert.deepEqual((await host.uninstall()).keptPackages, [], `script ran: ${runs}`)
  }
  // The script's own install failed, then the user fixed it by hand.
  const host = debian(t, { aptFails: true })
  await host.offer()
  const ran = host.runScript()
  assert.equal(ran.status, 100)
  assert.match(ran.stderr, /could not install package uidmap/)
  host.installByHand('uidmap')
  assert.deepEqual((await host.uninstall()).keptPackages, [])
})

test('uninstall --purge names the kvm group undo only when Kovo asked for the change and it was made', async t => {
  const made = debian(t)
  await recordKvmGroupAsk(made.ctx, 'ana')
  made.groups.push('kvm')
  await recordKvmGroupAsk(made.ctx, 'ana') // asked again before the new login: the first ask still counts
  const data = await made.uninstall()
  assert.match(data.message, /Optional: ana is still in the kvm group.*`sudo gpasswd -d ana kvm`/)

  const ignored = debian(t)
  await recordKvmGroupAsk(ignored.ctx, 'ana')
  assert.doesNotMatch((await ignored.uninstall()).message, /kvm/)

  const already = debian(t)
  already.groups.push('kvm')
  await recordKvmGroupAsk(already.ctx, 'ana')
  assert.doesNotMatch((await already.uninstall()).message, /kvm/)
})

test('setup carries one warning line while the selected engine runs without container limits', async t => {
  const h = harness(t)
  const user = resolve(h.home, '..')
  const p = linuxPaths(user, {})
  mkdirSync(resolve(p.unit, '..'), { recursive: true })
  const warned = async args =>
    (await h.cli(['setup', ...args, '--json'])).envelope.warnings.filter(
      w => w.code === 'container_limits_off',
    )

  writeFileSync(p.unit, systemdUnit(p, CGROUPFS, {}))
  const [warning, ...more] = await warned(['--runtime', 'native'])
  assert.match(warning.message, /limits do not apply.*kovo doctor --json/)
  assert.deepEqual(more, [])

  writeFileSync(p.unit, systemdUnit(p, [], {}))
  assert.deepEqual(await warned([]), [])

  // The Kovo VM has its own engine: the native unit left on disk says nothing about it.
  writeFileSync(p.unit, systemdUnit(p, CGROUPFS, {}))
  assert.deepEqual(await warned(['--runtime', 'vm']), [])
})
