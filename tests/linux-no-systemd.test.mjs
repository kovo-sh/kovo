// Kovo says at once when its sandbox cannot work on a Linux computer, and handles what it can: no systemd and no KVM (the two
// ways out, and no admin script), a missing `tun` module, `doas` instead of `sudo`, programs outside /usr/bin, the reason of a
// background engine, an uninstall without a dead link, a missing git, and a doctor that describes the engine in use.
// Commands and system files are fakes; only temp homes are written: no Docker, systemd, network, root or real home.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const linux = await load('runtime/linux.mjs')
const { rootRunner } = await load('runtime/linux-root-runner.mjs')
const { probeKvm } = await load('runtime/linux-kvm.mjs')
const { restartEngine, startEngine } = await load('runtime/linux-engine.mjs')
const { writeRootUninstall } = await load('runtime/linux-root-fixes.mjs')
const { labBoot } = await load('lab-boot.mjs')
const { runCli } = await load('cli.mjs')

const IDENT = { user: 'ana', uid: '1000' }
const RELEASE = '6.12.0'
const SYSTEMD = { '/run/systemd/system': '' }
const TUN = { '/dev/net/tun': '' }
const IDS = { '/etc/subuid': 'ana:100000:65536\n', '/etc/subgid': 'ana:100000:65536\n' }
const TOOLS = ['newuidmap', 'newgidmap', 'nft', 'sudo']
const SAME_POWER = /docker gives a user the same power as an administrator/
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '', code = 1) => ({ code, stdout: '', stderr })

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-no-systemd-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const under = (dir, names) => Object.fromEntries(names.map(name => [name, `${dir}/${name}`]))

/**
 * A computer without KVM or Docker. The files below its temp home are real, all others are `files`. `commands` maps each
 * installed program to its path; `exec` answers first (undefined: not its command).
 */
function fakeHost(
  t,
  {
    files = {},
    commands = under('/usr/bin', TOOLS),
    kvm = 'ENOENT',
    env = {},
    exec = () => undefined,
  } = {},
) {
  const homedir = tempDir(t)
  const calls = []
  const own = path => path.startsWith(homedir)
  const code = (path, name) => Object.assign(new Error(`${name} ${path}`), { code: name })
  const readFile = async path => {
    if (own(path)) return fsp.readFile(path, 'utf8')
    if (path in files) return files[path]
    throw code(path, 'ENOENT')
  }
  const ctx = {
    homedir,
    env: { PATH: '/usr/bin', ...env },
    interactive: false,
    log: () => {},
    notice: () => {},
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      ...fsp,
      readFile,
      access: async path => (own(path) ? fsp.access(path) : void (await readFile(path))),
      readdir: async path => {
        const names = Object.keys(files).filter(file => file.startsWith(`${path}/`))
        if (names.length === 0) throw code(path, 'ENOENT')
        return [...new Set(names.map(file => file.slice(path.length + 1).split('/')[0]))]
      },
      open: async path => {
        if (kvm === 'usable') return { close: async () => {} }
        throw code(path, kvm)
      },
    },
    exec: async (cmd, args) => {
      calls.push([cmd, ...args].join(' '))
      const answer = exec(cmd, args)
      if (answer !== undefined) return answer
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok(args[0] === '-r' ? `${RELEASE}\n` : 'x86_64\n')
      if (cmd === 'sh' && args[1] === 'command -v "$1"') {
        const path = commands[args.at(-1)]
        return path === undefined ? failed() : ok(`${path}\n`)
      }
      return failed()
    },
  }
  return { ctx, calls, homedir, p: linux.linuxPaths(homedir, {}) }
}

function put(file, text) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

test('no systemd, no KVM and no Docker: both ways out before any admin step, and no script', async t => {
  // Everything else is missing too: none of it is worth an admin step here.
  const { ctx, homedir, p } = fakeHost(t, { commands: { doas: '/usr/bin/doas' } })
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'blocked', JSON.stringify(result))
  assert.match(
    result.reason,
    /^Scans cannot run on this computer as it is: systemd does not run it/,
  )
  assert.match(
    result.reason,
    /\(1\) turn on or allow KVM.*its own VM.*\(2\) install Docker for the whole computer/,
  )
  assert.match(result.reason, SAME_POWER)
  const [kvm, docker, again, ...more] = result.remediation
  assert.deepEqual(more, [])
  assert.match(kvm.title, /^Either turn on or allow KVM.*no \/dev\/kvm/)
  assert.match(
    docker.title,
    /install Docker for the whole computer.*add the user ana to the group docker/,
  )
  assert.match(docker.title, SAME_POWER)
  assert.deepEqual([kvm.command, docker.command, again.command], [null, null, 'kovo setup --json'])
  assert.ok(!('script' in result))
  assert.ok(!existsSync(p.enableScript))

  // The check that writes nothing (`kovo doctor` reads the same one) says the same.
  assert.deepEqual(await linux.detect(ctx), result)
  assert.ok(!existsSync(join(homedir, '.kovo')))
})

test('a user who may not open /dev/kvm is told how an admin allows it', async t => {
  const { ctx } = fakeHost(t, { kvm: 'EACCES', commands: { doas: '/usr/bin/doas' } })
  const [kvm] = (await linux.install(ctx)).remediation
  assert.match(kvm.title, /cannot open \/dev\/kvm.*`doas usermod -aG kvm /)
})

test('setup shows both ways out in its envelope', async t => {
  const h = harness(t)
  const { ctx } = fakeHost(t)
  const setup = {
    probeKvm: () => probeKvm(ctx),
    runtime: () => ({ install: () => linux.install(ctx), detect: () => linux.detect(ctx) }),
  }
  const { envelope } = await h.cli(['setup', '--json'], { setup })
  assert.equal(envelope.status, 'env_missing')
  assert.match(envelope.data.message, SAME_POWER)
  assert.doesNotMatch(envelope.data.message, /\[truncated\]/)
  assert.deepEqual(
    envelope.remediation.map(({ command }) => command),
    [null, null, 'kovo setup --json'],
  )
  assert.equal(envelope.data.sandboxScript ?? null, null)
})

test('no systemd but usable KVM: setup picks the Kovo VM, also for a user who asked for Docker', async t => {
  const { ctx } = fakeHost(t, { kvm: 'usable' })
  const h = harness(t)
  await h.cli(['setup', '--json'], { setup: { probeKvm: () => probeKvm(ctx) } })
  assert.equal(JSON.parse(readFileSync(h.stateFile, 'utf8')).runtime.engine, 'vm')

  const native = await linux.install(ctx)
  assert.equal(native.kind, 'blocked')
  assert.deepEqual(
    native.remediation.map(({ command }) => command),
    ['kovo setup --runtime vm --json'],
  )
})

test('no systemd but a Docker that works for this user: it is used', async t => {
  const limits = { cpu: true, memory: true, pids: true }
  const exec = (cmd, args) => {
    if (cmd !== 'docker') return undefined
    const report = args.some(arg => arg.includes('.CgroupDriver'))
    return ok(report ? JSON.stringify({ driver: 'cgroupfs', security: [], limits }) : '29.0.0\n')
  }
  const { ctx } = fakeHost(t, { exec })
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.equal(result.engine, 'docker')
})

test('no /dev/net/tun: the one root script loads the module now and at every start, and uninstall names its file', async t => {
  const files = { ...SYSTEMD, '/etc/subuid': IDS['/etc/subuid'] }
  const { ctx, p } = fakeHost(t, { files })
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'needs_human', JSON.stringify(result))
  assert.match(result.reason, /no subordinate id range; the kernel module tun is not loaded/)
  assert.equal(result.script.changes.length, 2)
  const { change, undo } = result.script.changes[1]
  assert.match(change, /^loads the kernel module tun at every start/)
  assert.ok(change.length <= 80, change)
  assert.equal(undo, 'delete /etc/modules-load.d/kovo-tun.conf, then restart')
  const script = readFileSync(p.enableScript, 'utf8')
  assert.match(script, /^modprobe tun\necho tun > \/etc\/modules-load\.d\/kovo-tun\.conf$/m)
  assert.equal(spawnSync('sh', ['-n'], { input: script }).status, 0, 'the script parses')

  files['/etc/modules-load.d/kovo-tun.conf'] = 'tun\n' // the script ran
  const left = await writeRootUninstall(ctx)
  assert.deepEqual(left.leftovers, ['/etc/modules-load.d/kovo-tun.conf'])
})

test('no /dev/net/tun after a kernel update: a restart, and no script that cannot work', async t => {
  const { ctx, p } = fakeHost(t, {
    files: { ...SYSTEMD, ...IDS, '/lib/modules/6.13.0/modules.dep': '' },
  })
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'blocked', JSON.stringify(result))
  assert.match(result.reason, /files of the running kernel \(6\.12\.0\) are gone/)
  assert.match(result.remediation[0].title, /^Restart the computer/)
  assert.ok(!existsSync(p.enableScript))
})

test('root commands use doas when there is no sudo, sudo when both are there, and su without either', async t => {
  const line = async names =>
    (await rootRunner(fakeHost(t, { commands: under('/usr/bin', names) }).ctx)).command('sh /x.sh')
  assert.equal(await line(['doas']), 'doas sh /x.sh')
  assert.equal(await line(['doas', 'sudo']), 'sudo sh /x.sh')
  assert.equal(await line([]), "su - -c 'sh /x.sh'")

  const { ctx, p } = fakeHost(t, {
    files: { ...SYSTEMD, ...TUN },
    commands: { ...under('/usr/bin', ['newuidmap', 'newgidmap', 'nft']), doas: '/usr/bin/doas' },
  })
  const { action } = await linux.install(ctx)
  assert.ok(action.includes(`\`doas sh ${p.enableScript}\``), action)
  assert.match(action, /doas asks for your own password/)
})

/** The systemd side of a host whose user lingers; `starts`: does Kovo's service start? */
const systemd = starts => (cmd, args) => {
  if (cmd === 'loginctl') return ok('yes\n')
  if (cmd === 'journalctl') return ok('exec: "newuidmap": executable file not found in $PATH\n')
  if (cmd === 'sh' && args[1].startsWith('nohup ')) return ok('77\n')
  if (cmd !== 'systemctl') return undefined
  const start =
    args.includes(linux.SERVICE_NAME) && (args.includes('enable') || args.includes('start'))
  return start && !starts ? failed('Job for kovo-docker.service failed.') : ok()
}

const setupLog = homedir => readFileSync(join(homedir, '.kovo', 'logs', 'setup.log'), 'utf8')

test('programs outside /usr/bin: the service searches their folders too, the one of newuidmap first', async t => {
  const nixos = '/run/current-system/sw/bin'
  const commands = {
    ...under(nixos, ['nft', 'ip', 'mount', 'mkdir', 'grep']),
    ...under('/run/wrappers/bin', ['newuidmap', 'newgidmap']),
    modprobe: '/usr/sbin/modprobe',
    ps: 'ps', // a shell's own command has no folder
  }
  for (const start of [startEngine, restartEngine]) {
    const { ctx, p } = fakeHost(t, { commands, exec: systemd(true) })
    if (start === restartEngine) put(p.unit, 'old')
    assert.equal((await start(ctx, IDENT)).mode, 'systemd')
    const path = /^Environment="PATH=(.*)"$/m.exec(readFileSync(p.unit, 'utf8'))[1]
    assert.equal(
      path,
      `${p.bin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/run/wrappers/bin:${nixos}`,
    )
  }
})

test('a service that does not start: setup.log has the reason, and the service is off before its file goes', async t => {
  const seen = []
  const host = fakeHost(t, {
    exec: (cmd, args) => {
      if (args.includes('disable')) seen.push(existsSync(host.p.unit))
      return systemd(false)(cmd, args)
    },
  })
  assert.equal((await startEngine(host.ctx, IDENT)).mode, 'background')
  assert.match(
    setupLog(host.homedir),
    /service=failed engine=background reason="Job for kovo-docker\.service failed\..*newuidmap.*not found/,
  )
  assert.deepEqual(seen, [true])
  assert.ok(!existsSync(host.p.unit))
})

test('a user manager that does not answer is said once in setup.log', async t => {
  const exec = (cmd, args) =>
    args.includes('show-environment')
      ? failed('Failed to connect to bus')
      : systemd(true)(cmd, args)
  const { ctx, homedir } = fakeHost(t, { exec })
  for (let i = 0; i < 2; i++) assert.equal((await startEngine(ctx, IDENT)).mode, 'background')
  const lines = setupLog(homedir).trim().split('\n')
  assert.equal(lines.length, 1, lines.join('\n'))
  assert.match(
    lines[0],
    /user_manager=unreachable engine=background reason="Failed to connect to bus"/,
  )
})

test('uninstall turns the service off before it deletes the unit, and leaves no link to it', async t => {
  const linked = path => lstatSync(path, { throwIfNoEntry: false }) !== undefined
  for (const [name, unit, works] of [
    ['the service is there', true, true],
    ['no user manager answers', true, false],
    ['an older Kovo left only the link', false, true],
  ]) {
    const seen = []
    const host = fakeHost(t, {
      exec: (cmd, args) => {
        if (cmd !== 'systemctl') return undefined
        if (args.includes('disable')) seen.push(existsSync(host.p.unit))
        return works ? ok() : failed('Failed to connect to bus')
      },
    })
    const { ctx, p } = host
    if (unit) put(p.unit, '[Unit]\n')
    mkdirSync(dirname(p.unitLink), { recursive: true })
    symlinkSync(p.unit, p.unitLink)
    const result = await linux.cleanup(ctx, { purge: false })
    assert.equal(result.kind, 'cleaned', JSON.stringify(result))
    assert.deepEqual(seen, unit ? [true] : [], name)
    assert.ok(!linked(p.unit) && !linked(p.unitLink), name)
  }
})

test('no git on PATH: the lab boot says to install git, not to change the lab file', async t => {
  const h = harness(t)
  mkdirSync(join(h.repo, '.git'))
  const labFile = join(h.repo, '.kovo', 'lab.compose.yml')
  put(labFile, 'services: {}\n')
  // Clearly older than setup: its start is a whole millisecond, so a file of that same millisecond looks newer.
  utimesSync(labFile, new Date(0), new Date(0))
  const runner = async cmd => (cmd === 'git' ? failed('spawn git ENOENT', 127) : failed())
  const setup = { labBoot }
  const { envelope } = await h.cli(['setup', '--json', '--app-current'], { setup, runner })
  assert.equal(envelope.status, 'lab_boot_failed', JSON.stringify(envelope))
  assert.match(
    envelope.data.message,
    /git is missing on this computer.*Ask the user to install git/,
  )
  assert.equal(envelope.data.fixBy, 'this_computer')
  assert.doesNotMatch(JSON.stringify(envelope), /updating the lab configuration/)
})

test("doctor describes the engine in use: another Docker, or Kovo's own", async t => {
  const row = async (homedir, dataRoot) => {
    let stdout = ''
    await runCli(['doctor', '--json'], {
      env: {},
      homedir,
      cwd: homedir,
      platform: 'linux',
      runner: async (cmd, args) => {
        if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
        if (cmd === 'uname') return ok('x86_64\n')
        if (cmd === 'systemctl') return ok()
        if (cmd !== 'docker') return failed()
        return ok(args.includes('{{.DockerRootDir}}') ? `${dataRoot}\n` : '29.0.0\n')
      },
      request: async () => ({ status: 503, headers: {}, text: '' }),
      stdout: text => (stdout += text),
      stderr: () => {},
    })
    return JSON.parse(stdout).data.checks.find(check => check.id === 'engine-process')
  }
  const homedir = tempDir(t)
  const p = linux.linuxPaths(homedir, {})
  put(p.manifest, '{}\n')
  const other = await row(homedir, '/var/lib/docker')
  assert.equal(other.status, 'PASS')
  assert.match(other.detail, /another Docker engine.*\/var\/lib\/docker.*installed but not used/)
  assert.equal(
    (await row(homedir, p.dataRoot)).detail,
    'systemd user service (kovo-docker.service)',
  )
})
