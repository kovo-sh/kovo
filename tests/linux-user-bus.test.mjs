// A stock Debian server image has a systemd user manager but no user D-Bus session bus, so Docker's systemd cgroup driver
// cannot start any container; it often has no sudo either. Kovo's root script installs the bus, setup starts it without a
// new login, an engine that must run without it says so, and every root command works without sudo.
// Commands and files are fakes over a temp home: no Docker, systemd, network, root or real home.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const linux = await load('runtime/linux.mjs')
const { hostFixes, needsHuman } = await load('runtime/linux-root-fixes.mjs')
const { runCli } = await load('cli.mjs')
const { composeUpFailure } = await load('stack.mjs')

/** Deleted afterwards: Kovo's docker client keeps a real config dir under the home it is given. */
const HOME = mkdtempSync(join(tmpdir(), 'kovo-user-bus-home-'))
test.after(() => rmSync(HOME, { recursive: true, force: true }))
const IDENT = { user: 'ana', uid: '1000' }
const RUN_DIR = '/run/user/1000'
const BUS = `${RUN_DIR}/bus`
const SLICE = '/sys/fs/cgroup/user.slice/user-1000.slice'
const CGROUPFS = 'native.cgroupdriver=cgroupfs'
const DEBIAN = 'ID=debian\n'
const READY = ['newuidmap', 'newgidmap', 'nft']
const ROOTLESS = ['name=seccomp,profile=builtin', 'name=rootless', 'name=cgroupns']
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
/** What docker prints for every container on such a host. */
const CGROUP_ERROR =
  'Error response from daemon: failed to create task for container: OCI runtime create failed: runc create failed: unable ' +
  'to start container process: unable to apply cgroup configuration: unable to start unit "docker-0123abcd.scope" ' +
  '(properties [{Name:Description Value:"libcontainer container 0123abcd"}]): Interactive authentication required.'

/**
 * A host whose systemd user manager runs. `unit`: is dbus.socket on disk; the manager sees a new one only after a
 * reload, and starting it opens the bus. The engine answers while its service runs and reports the unit's cgroup driver.
 */
function fakeHost({
  commands = [],
  osRelease = DEBIAN,
  env = {},
  unit = false,
  bus = false,
  home = HOME,
} = {}) {
  const p = linux.linuxPaths(home, {})
  const files = new Map([
    ['/run/systemd/system', ''],
    ['/dev/net/tun', ''],
    ['/etc/subuid', 'ana:100000:65536\n'],
    ['/etc/subgid', 'ana:100000:65536\n'],
    ['/etc/os-release', osRelease],
    [RUN_DIR, ''],
    [SLICE, ''],
  ])
  if (bus) files.set(BUS, '')
  const host = { unit, seen: unit, service: false, containers: '', startsBus: true, calls: [] }
  const read = async path => {
    if (files.has(path)) return files.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const systemctl = args => {
    if (args.includes('daemon-reload')) {
      host.seen = host.unit
      return ok()
    }
    if (args.includes('dbus.socket')) {
      if (args.includes('show')) return ok(host.seen ? 'loaded\n' : 'not-found\n')
      if (!host.seen || !host.startsBus) return failed('Failed to start dbus.socket')
      files.set(BUS, '')
      return ok()
    }
    if (args.includes('is-active')) return host.service ? ok('active\n') : failed()
    if (args.includes('stop')) host.service = false
    else if (args.includes('enable') || args.includes('start')) host.service = true
    return ok()
  }
  const docker = args => {
    if (!host.service) return failed('Cannot connect to the Docker daemon')
    if (args.includes('ps')) return ok(host.containers)
    if (args.some(arg => arg.includes('.CgroupDriver'))) {
      const driver = files.get(p.unit)?.includes(CGROUPFS) ? 'none' : 'systemd'
      return ok(JSON.stringify({ driver, security: ROOTLESS }))
    }
    return ok('29.0.0\n')
  }
  const ctx = {
    homedir: home,
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: RUN_DIR, ...env },
    interactive: false,
    log: () => {},
    sleep: async () => {},
    beforeRestart: async () => () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      readFile: read,
      access: async path => void (await read(path)),
      open: read,
      mkdir: async () => {},
      chmod: async () => {},
      readdir: async () => [],
      writeFile: async (path, text) => void files.set(path, text),
      rename: async (from, to) => {
        files.set(to, files.get(from))
        files.delete(from)
      },
      rm: async path => void files.delete(path),
    },
    exec: async (cmd, args) => {
      host.calls.push([cmd, ...args].join(' '))
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === 'loginctl' && args[0] === 'show-session')
        return ok('Remote=no\nActive=yes\nLockedHint=no\nIdleHint=no\nSeat=seat0\n')
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'systemctl') return systemctl(args)
      // The desktop's password dialog is registered with polkit for this session.
      if (cmd === 'busctl' && args.includes('RegisterAuthenticationAgent'))
        return failed('Call failed: An authentication agent already exists for the given subject')
      if (cmd === 'busctl')
        return files.has(BUS) ? ok('s "0123abcd"\n') : failed('Connection refused')
      if (cmd === 'sh' && args[1] === 'command -v "$1"')
        return commands.includes(args.at(-1)) ? ok() : failed()
      if (args.includes(p.docker) && args.includes('--version'))
        return ok('Docker version 29.0.0\n')
      if ([cmd, ...args].includes(p.docker)) return docker(args)
      return failed()
    },
  }
  /** Kovo's engine is installed (nothing to download); `running`: it was started by an older Kovo, without cgroupfs. */
  const install = ({ running = false } = {}) => {
    files.set(p.manifest, '{}\n')
    for (const program of [
      p.docker,
      p.compose,
      p.buildx,
      p.dockerd,
      p.dockerdRootless,
      p.rootlesskit,
    ])
      files.set(program, '')
    if (running) files.set(p.unit, linux.systemdUnit(p, [], {}, []))
    host.service = running
  }
  return { ctx, files, host, p, install }
}

test('Debian without the user bus: the root script installs dbus-user-session and says why', async () => {
  const { ctx, files, p } = fakeHost({ commands: [...READY, 'apt-get', 'sudo'] })
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'needs_human', JSON.stringify(result))
  assert.equal(result.script.changes.length, 1)
  assert.equal(
    result.script.changes[0].change,
    "installs dbus-user-session with apt-get: lets Kovo's sandbox limit each container's memory and CPU",
  )
  const script = files.get(p.enableScript)
  assert.match(script, /^apt-get install -y -o DPkg::Lock::Timeout=-1 dbus-user-session$/m)
  assert.equal(spawnSync('sh', ['-n'], { input: script }).status, 0, 'the script parses')
  assert.ok(script.includes(`echo apt-get:dbus-user-session >> ${p.rootLedger}`), script)
  assert.equal(files.get(p.rootLedger), '', 'an offer records nothing')
})

test('no package step when the bus is there, when its unit only needs a start, or without a user manager', async () => {
  const commands = [...READY, 'apt-get']
  const none = { kind: 'fixes', reasons: [], steps: [] }
  assert.deepEqual(await hostFixes(fakeHost({ commands, bus: true }).ctx, IDENT), none)

  const stopped = fakeHost({ commands, unit: true })
  assert.deepEqual(await hostFixes(stopped.ctx, IDENT), none)
  assert.ok(stopped.files.has(BUS), 'Kovo started the bus')

  // The unit is installed but does not start: installing its package again would ask for root forever.
  const stuck = fakeHost({ commands, unit: true })
  stuck.host.startsBus = false
  assert.deepEqual(await hostFixes(stuck.ctx, IDENT), none)

  const noManager = fakeHost({ commands })
  const { exec } = noManager.ctx
  noManager.ctx.exec = async (cmd, args) =>
    cmd === 'systemctl' ? failed('Failed to connect to bus') : exec(cmd, args)
  assert.deepEqual(await hostFixes(noManager.ctx, IDENT), none)
})

test('after the script, the next setup starts the bus without a new login and keeps the systemd driver', async () => {
  const { ctx, files, host, p, install } = fakeHost({ commands: [...READY, 'apt-get', 'sudo'] })
  install()
  assert.equal((await linux.install(ctx)).kind, 'needs_human')
  assert.equal(files.has(p.unit), false, 'no engine starts before the script ran')

  host.unit = true // apt-get installed the package; the running user manager has not seen it yet
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.ok(files.has(BUS))
  assert.ok(files.get(p.unit).includes('ExecStart='))
  assert.doesNotMatch(files.get(p.unit), /cgroupdriver/)
})

test('no known package for the bus: the systemd service runs with cgroupfs, first start and restart alike', async () => {
  const { ctx, files, host, p, install } = fakeHost({
    commands: READY,
    osRelease: 'ID=somethingelse\n',
  })
  install()
  assert.equal((await linux.install(ctx)).kind, 'ready')
  assert.ok(files.get(p.unit).includes(`"--exec-opt" "${CGROUPFS}"`), files.get(p.unit))

  // The engine stopped, and the unit is an older Kovo's: the restart writes the same arguments.
  host.service = false
  files.set(p.unit, linux.systemdUnit(p, [], {}, []))
  assert.equal((await linux.ensureRunning(ctx)).kind, 'ready')
  assert.ok(files.get(p.unit).includes(CGROUPFS))

  // Once the bus is there, the next start applies limits again.
  host.service = false
  files.set(BUS, '')
  assert.equal((await linux.ensureRunning(ctx)).kind, 'ready')
  assert.doesNotMatch(files.get(p.unit), /cgroupdriver/)
})

test('an engine an older Kovo left running without the bus is repaired, unless it runs containers', async () => {
  const debian = fakeHost({ commands: [...READY, 'apt-get', 'sudo'] })
  debian.install({ running: true })
  const asked = await linux.install(debian.ctx)
  assert.equal(asked.kind, 'needs_human', JSON.stringify(asked))
  assert.match(asked.script.changes[0].change, /dbus-user-session/)

  // Any other command gets a working engine without waiting for the admin.
  assert.equal((await linux.ensureRunning(debian.ctx)).kind, 'ready')
  assert.ok(debian.files.get(debian.p.unit).includes(CGROUPFS))
  assert.equal(debian.host.service, true)

  const busy = fakeHost({ commands: READY, osRelease: 'ID=somethingelse\n' })
  busy.install({ running: true })
  busy.host.containers = '0123abcd\n'
  assert.equal((await linux.ensureRunning(busy.ctx)).kind, 'ready')
  assert.ok(
    !busy.host.calls.some(call => call.includes('--user stop')),
    'never stops running containers',
  )
  const blocked = await linux.install(busy.ctx)
  assert.equal(blocked.kind, 'blocked')
  assert.match(blocked.reason, /cannot start any container.*D-Bus session bus/)
  assert.match(blocked.remediation[0].title, /dbus-user-session on Debian and Ubuntu/)
})

test('the cgroup error of a container start names the cause and the fix, not a bare retry', async () => {
  const error = await composeUpFailure({}, { code: 1, stdout: '', stderr: CGROUP_ERROR })
  assert.match(error.message, /cannot start any container.*memory and CPU.*D-Bus session bus/)
  assert.doesNotMatch(error.message, /docker-0123abcd/)
  assert.match(error.hint, /administrator.*dbus-user-session/)
  assert.equal(error.remediation[0].message, error.hint)
  const other = await composeUpFailure(
    {},
    {
      code: 1,
      stdout: '',
      stderr: 'unable to start unit "docker-1.scope": No space left',
    },
  )
  assert.match(other.message, /No space left/)
})

/** Enable, undo and uninstall texts of a host with these commands. */
async function rootTexts(options) {
  const { ctx, files } = fakeHost(options)
  const fixes = await hostFixes(ctx, IDENT)
  const asked = await needsHuman(ctx, fixes.reasons, fixes.steps)
  // Packages alone need no uninstall script; a system setting does.
  files.set('/etc/sysctl.d/99-kovo-user-max_user_namespaces.conf', '')
  const { rootFollowUp } = await linux.cleanup(ctx, { purge: true })
  return {
    action: asked.action,
    undo: asked.script.changes[0].undo,
    reason: asked.reason,
    uninstall: rootFollowUp,
  }
}

test('without sudo, the enable, undo and uninstall commands all use su and ask for the root password', async () => {
  const { action, undo, reason, uninstall } = await rootTexts({ commands: [...READY, 'apt-get'] })
  assert.ok(action.startsWith(`Run \`su - -c 'sh ${HOME}/.kovo/run/enable-sandbox.sh'\` (`), action)
  assert.match(action, /asks for the root password/)
  assert.equal(undo, "run `su - -c 'apt-get remove dbus-user-session'` if nothing else needs it")
  assert.equal(uninstall.command, `su - -c 'sh ${HOME}/.kovo-uninstall-root.sh'`)
  assert.match(uninstall.how, /root password/)
  const said = [action, undo, reason, uninstall.command, uninstall.how].join('\n')
  // The random name of the home can spell the word.
  assert.doesNotMatch(said.replaceAll(HOME, '~'), /sudo/)
})

test('a home dir with a space and a quote survives the su quoting', async () => {
  const home = join(HOME, "ana o'neil")
  const { uninstall } = await rootTexts({ commands: [...READY, 'apt-get'], home })
  const script = `su() { shift 2; sh() { printf '%s\\n' "$1"; }; eval "$1"; }\n${uninstall.command}`
  const run = spawnSync('/bin/sh', ['-c', script], { encoding: 'utf8' })
  assert.equal(run.stdout, `${home}/.kovo-uninstall-root.sh\n`, run.stderr)
})

test('with sudo the text also covers a user who may not use it; a desktop keeps the pkexec dialog', async () => {
  const sudo = await rootTexts({ commands: [...READY, 'apt-get', 'sudo', 'pkexec'] })
  assert.match(
    sudo.action,
    /^Run `sudo sh [^`]+enable-sandbox\.sh` \(.*your own password.*administrator of this computer can run it\)/,
  )
  assert.equal(sudo.uninstall.command, `sudo sh ${HOME}/.kovo-uninstall-root.sh`)

  const desktop = await rootTexts({
    commands: [...READY, 'apt-get', 'sudo', 'pkexec'],
    env: { DISPLAY: ':0' },
  })
  assert.match(
    desktop.action,
    /^Run `pkexec sh [^`]+enable-sandbox\.sh` \(with one password dialog, which asks for an administrator's password /,
  )
  assert.equal(desktop.uninstall.command, `pkexec sh ${HOME}/.kovo-uninstall-root.sh`)
})

/** The doctor envelope for an engine that reports `driver` and `security` on a socket beside the (maybe present) bus. */
async function doctorReport(t, { driver, security = ROOTLESS, bus }) {
  // Docker reports every limit as off with the driver `none`.
  const on = driver !== 'none'
  const limits = { cpu: on, memory: on, pids: on }
  const home = mkdtempSync(join(tmpdir(), 'kovo-user-bus-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const dir = join(home, 'runtime-dir')
  mkdirSync(dir)
  if (bus) writeFileSync(join(dir, 'bus'), '')
  let stdout = ''
  await runCli(['doctor', '--dir', home, '--json'], {
    env: { DOCKER_HOST: `unix://${dir}/docker.sock`, XDG_RUNTIME_DIR: dir },
    homedir: home,
    nodeVersion: '24.1.0',
    platform: 'linux',
    runner: async (cmd, args) => {
      if (args.some(arg => arg.includes('.CgroupDriver')))
        return ok(JSON.stringify({ driver, security, limits }))
      return cmd === 'id' ? ok('1000\n') : ok('29.0.0\n')
    },
    request: async () => ({ status: 200, headers: {}, text: 'ok' }),
    stdout: line => (stdout += line),
    stderr: () => {},
  })
  const envelope = JSON.parse(stdout)
  return { envelope, row: envelope.data.checks.find(c => c.id === 'container-limits') }
}

test('doctor fails when the engine needs the user bus and it is missing', async t => {
  const { envelope, row } = await doctorReport(t, { driver: 'systemd', bus: false })
  assert.equal(row.status, 'FAIL')
  assert.equal(row.required, true)
  assert.match(row.detail, /cannot start any container/)
  assert.equal(envelope.status, 'error')
  assert.match(envelope.data.message, /required checks failed:.*container-limits/)
  assert.ok(envelope.remediation.some(r => /dbus-user-session/.test(r.message)))
})

test('doctor fails when container limits do not apply, and passes with the bus or for a rootful engine', async t => {
  const unlimited = (await doctorReport(t, { driver: 'none', bus: false })).row
  assert.equal(unlimited.status, 'FAIL')
  assert.equal(unlimited.required, true)
  assert.match(unlimited.detail, /Scans cannot run.*cannot limit: CPU, memory, number of processes/)
  assert.match(unlimited.hint, /dbus-user-session/)
  assert.doesNotMatch((await doctorReport(t, { driver: 'none', bus: true })).row.hint, /install/)

  assert.equal((await doctorReport(t, { driver: 'systemd', bus: true })).row.status, 'PASS')
  assert.equal(
    (await doctorReport(t, { driver: 'systemd', security: ['name=seccomp'], bus: false })).row
      .status,
    'PASS',
  )
})
