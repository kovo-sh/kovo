// On Windows only the CLI starts dockerd in the kovo WSL distro, so WSL counts the distro as used and keeps it up.
// A stubbed `wsl` runs the real provision.sh and kovo-dockerd-up.sh under `sh`, with /etc, /run, /var and /proc mapped
// into a temp dir and fake `docker`, `dockerd`, `apk` programs on PATH. A dockerd the CLI started ends up under the
// WSL session's Relay process; one the wsl.conf boot command started ends up under the distro's init (pid 1).
// @linux-only: the real scripts of the WSL distro need `setsid`
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import * as fsp from 'node:fs/promises'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import * as windows from '../packages/cli/src/runtime/windows.mjs'
import { startStack } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { DEFAULT_IMAGE_TAG } from '../packages/cli/src/version.mjs'
import { spawnAsync, startForTest, THE_TEST_RUNS } from './helpers/spawn-async.ts'

const BOOT_COMMAND = 'command = /usr/local/bin/kovo-dockerd-up'
const OLD_WSL_CONF = `[boot]\n${BOOT_COMMAND}\n[interop]\nappendWindowsPath = false\n`
const RELAY = 42

/** Shell test: the fake engine is running (its pidfile names a live process). */
const ENGINE_RUNS = 'pid=$(cat "$ROOT/run/docker.pid" 2>/dev/null) && kill -0 "$pid" 2>/dev/null'

const PROGRAMS = {
  apk: 'exit 0',
  // Never this computer's own firewall (`lab-cannot-reach-host-vm.test.mjs` tests the rules).
  ...{ iptables: 'exit 0', ip6tables: 'exit 0' },
  ...{ 'iptables-restore': 'cat >/dev/null', 'ip6tables-restore': 'cat >/dev/null' },
  sleep: 'command -p sleep 0.05',
  pgrep: ENGINE_RUNS,
  // Containers do not come back by themselves: the fake engine has no restart policies.
  dockerd: `
echo $$ >"$ROOT/run/docker.pid"
mkdir -p "$ROOT/proc/$$"
printf 'Name:\\tdockerd\\nPPid:\\t%s\\n' "\${BOOT_PARENT:-$PPID}" >"$ROOT/proc/$$/status"
echo "\${BOOT_PARENT:+boot}" >>"$ROOT/engine-starts"
stop() {
  for c in "$ROOT"/containers/*; do [ -e "$c" ] && echo exited >"$c/state"; done
  rm -rf "$ROOT/run/docker.pid" "$ROOT/proc/$$"
  exit 0
}
trap stop TERM
while ${THE_TEST_RUNS}; do command -p sleep 0.05; done`,
  docker: `
{ ${ENGINE_RUNS}; } || { echo 'Cannot connect to the Docker daemon' >&2; exit 1; }
case "$1" in
  info) ;;
  ps) for c in $(ls -r "$ROOT/containers"); do grep -qx running "$ROOT/containers/$c/state" && echo "$c"; done; exit 0 ;;
  inspect)
    if [ "$2" != -f ]; then [ -d "$ROOT/containers/$2" ]; exit; fi
    shift 3
    for c in "$@"; do cat "$ROOT/containers/$c/unrestorable"; done ;;
  start) echo running >"$ROOT/containers/$2/state"; echo "$2" >>"$ROOT/container-starts" ;;
  *) exit 64 ;;
esac`,
}

/** A Windows host whose stubbed `wsl` keeps the kovo distro in a temp dir. `distro`: 'absent' | 'stopped' | 'running'. */
function windowsHost(t, { distro, wslConf }) {
  const temp = mkdtempSync(join(tmpdir(), 'kovo-distro-up-'))
  const root = join(temp, 'distro')
  const bin = join(temp, 'bin')
  for (const dir of [
    'etc',
    'run',
    'proc',
    'var/log',
    'var/lib/kovo',
    'usr/local/bin',
    'containers',
  ])
    mkdirSync(join(root, dir), { recursive: true })
  mkdirSync(bin)
  for (const [name, body] of Object.entries(PROGRAMS))
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  if (wslConf) writeFileSync(join(root, 'etc/wsl.conf'), wslConf)
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH}`, ROOT: root }
  const read = path => (existsSync(join(root, path)) ? readFileSync(join(root, path), 'utf8') : '')
  const lines = path => read(path).split('\n').slice(0, -1)
  const enginePid = () => Number(read('run/docker.pid'))
  const world = { distro, wsl: [], logs: [] }

  const killEngine = () => {
    if (enginePid()) process.kill(enginePid(), 'SIGKILL')
    for (const dir of ['run', 'proc']) {
      rmSync(join(root, dir), { recursive: true, force: true })
      mkdirSync(join(root, dir))
    }
  }
  t.after(() => {
    killEngine()
    rmSync(temp, { recursive: true, force: true })
  })
  const setParent = pid => {
    writeFileSync(join(root, `proc/${enginePid()}/status`), `Name:\tdockerd\nPPid:\t${pid}\n`)
  }
  const fakeProcess = (pid, comm) => {
    mkdirSync(join(root, `proc/${pid}`), { recursive: true })
    writeFileSync(join(root, `proc/${pid}/comm`), `${comm}\n`)
  }
  /** Start an engine as the boot command does; `parent` is 1 once the boot command's launcher has exited. */
  const bootEngine = async (parent = 1) => {
    fakeProcess(1, 'init(kovo)')
    if (parent !== 1) fakeProcess(parent, 'kovo-dockerd-up')
    startForTest(t, join(bin, 'dockerd'), [], {
      cwd: root,
      env: { ...env, BOOT_PARENT: String(parent) },
    })
    while (!read('engine-starts').includes('boot')) await new Promise(r => setTimeout(r, 10))
  }
  const startDistro = async () => {
    if (world.distro === 'running') return
    world.distro = 'running'
    fakeProcess(1, 'init(kovo)')
    fakeProcess(RELAY, `Relay(${RELAY + 1})`)
    if (read('etc/wsl.conf').includes(BOOT_COMMAND)) await bootEngine()
  }

  const inDistro = async (argv, input = '') => {
    await startDistro()
    const mapped = argv.map(a =>
      a.replaceAll('/usr/local/', `${root}/usr/local/`).replace(/^\/run\//, `${root}/run/`),
    )
    const script = input.replace(/(?<![\w/])\/(etc|run|var|proc)\//g, `${root}/$1/`)
    const [file, ...args] = mapped
    const ran = await spawnAsync(t, file, args, { cwd: root, env, input: script, signal: t.signal })
    // The command has exited: what it left running now belongs to the session's Relay.
    const parent = Number(/PPid:\t(\d+)/.exec(read(`proc/${enginePid()}/status`))?.[1])
    if (parent && !read(`proc/${parent}/comm`)) setParent(RELAY)
    return { code: ran.status, stdout: ran.stdout, stderr: ran.stderr }
  }
  const exec = async (cmd, args, opts) => {
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
    if (cmd === 'docker') return { code: 1, stdout: '', stderr: 'no Docker Desktop' }
    if (cmd === 'powershell')
      return ok('KOVO_BUILD=22631\r\nKOVO_FEATURE=VirtualMachinePlatform\r\n')
    if (cmd !== 'wsl') return ok()
    world.wsl.push(args)
    if (args.includes('--running')) return ok(world.distro === 'running' ? 'kovo\r\n' : '')
    if (args[0] === '--list') return ok(world.distro === 'absent' ? 'Ubuntu\r\n' : 'kovo\r\n')
    if (args[0] === '--import') world.distro = 'stopped'
    if (args[0] === '--terminate') {
      killEngine()
      world.distro = 'stopped'
    }
    if (args[0] !== '-d') return ok()
    return inDistro(args.slice(args.indexOf('--exec') + 1), opts?.input)
  }
  const ctx = {
    ...{
      exec,
      fs: fsp,
      homedir: () => temp,
      interactive: false,
      arch: 'x64',
      notice: () => {},
      sleep: async () => {},
    },
    fetch: async () => assert.fail('unexpected network request'),
    log: line => world.logs.push(line),
  }
  const addContainer = (id, { unrestorable = false } = {}) => {
    mkdirSync(join(root, 'containers', id))
    writeFileSync(join(root, 'containers', id, 'state'), 'running\n')
    writeFileSync(join(root, 'containers', id, 'unrestorable'), `${unrestorable}\n`)
  }
  const running = () =>
    readdirSync(join(root, 'containers')).filter(
      id => read(`containers/${id}/state`) === 'running\n',
    )
  /** Who owns the engine now: the WSL session that started it, or the distro's init. */
  const owner = () => {
    const parent = Number(/PPid:\t(\d+)/.exec(read(`proc/${enginePid()}/status`))?.[1])
    return { [RELAY]: 'cli', 1: 'init' }[parent] ?? `pid ${parent}`
  }
  return {
    ctx,
    world,
    root,
    read,
    lines,
    enginePid,
    bootEngine,
    startDistro,
    setParent,
    addContainer,
    running,
    owner,
  }
}

const isUp = async host => {
  const got = await windows.ensureRunning(host.ctx)
  assert.equal(got.kind, 'ready', got.reason)
}

test('a new distro has no boot command, and the CLI starts its engine', async t => {
  const host = windowsHost(t, { distro: 'absent' })
  // The rootfs is pinned by hash; only its download is faked here.
  const digest = windows.PINS.alpineRootfs.x64.sha256
  t.after(() => (windows.PINS.alpineRootfs.x64.sha256 = digest))
  windows.PINS.alpineRootfs.x64.sha256 = createHash('sha256').update('rootfs').digest('hex')
  host.ctx.fetch = async () => new Response('rootfs')

  const got = await windows.install(host.ctx)
  assert.equal(got.kind, 'ready', got.reason)
  const conf = host.read('etc/wsl.conf')
  assert.doesNotMatch(conf, /\[boot\]|command/)
  assert.match(conf, /\n\[interop\]\nenabled = false\nappendWindowsPath = false\n$/)
  assert.deepEqual(host.lines('engine-starts'), [''], 'one start, and not by the boot command')
  assert.equal(host.owner(), 'cli')
})

test('an old distro loses its boot command and ends with an engine the CLI started', async t => {
  const host = windowsHost(t, { distro: 'stopped', wslConf: OLD_WSL_CONF })
  await isUp(host)
  assert.ok(!host.read('etc/wsl.conf').includes('command'), host.read('etc/wsl.conf'))
  assert.match(host.read('etc/wsl.conf'), /\[interop\]\nappendWindowsPath = false\n$/)
  assert.deepEqual(host.lines('engine-starts'), ['boot', ''])
  assert.equal(host.owner(), 'cli')

  const engine = host.enginePid()
  await isUp(host)
  assert.equal(host.enginePid(), engine, 'the move happens once')
})

test('an engine whose boot launcher is still waiting is replaced after that launcher has exited', async t => {
  const host = windowsHost(t, { distro: 'running', wslConf: OLD_WSL_CONF })
  await host.bootEngine(7)
  const settled = setTimeout(() => host.setParent(1), 300)
  t.after(() => clearTimeout(settled))
  await isUp(host)
  assert.deepEqual(host.lines('engine-starts'), ['boot', ''])
  assert.equal(host.owner(), 'cli')
})

test('running containers of an old distro are started again, oldest first, and stopped ones stay stopped', async t => {
  const host = windowsHost(t, { distro: 'stopped', wslConf: OLD_WSL_CONF })
  await host.startDistro()
  for (const id of ['c1-proxy', 'c2-server', 'c3-old']) host.addContainer(id)
  writeFileSync(join(host.root, 'containers/c3-old/state'), 'exited\n')
  await isUp(host)
  assert.equal(host.owner(), 'cli')
  assert.deepEqual(host.running(), ['c1-proxy', 'c2-server'])
  assert.deepEqual(host.lines('container-starts'), ['c1-proxy', 'c2-server'])
})

test('containers a cut-short move left stopped are started by the next call', async t => {
  const host = windowsHost(t, {
    distro: 'running',
    wslConf: '[interop]\nappendWindowsPath = false\n',
  })
  host.addContainer('c1-server')
  writeFileSync(join(host.root, 'containers/c1-server/state'), 'exited\n')
  writeFileSync(join(host.root, 'var/lib/kovo/restore-containers'), 'c1-server\nremoved-since\n')
  await host.startDistro()
  await isUp(host)
  assert.deepEqual(host.running(), ['c1-server'])
  assert.ok(!existsSync(join(host.root, 'var/lib/kovo/restore-containers')))
})

test('an engine with a container that a restart would lose is left running, without its boot command', async t => {
  const host = windowsHost(t, { distro: 'stopped', wslConf: OLD_WSL_CONF })
  await host.startDistro()
  host.addContainer('c1-server')
  host.addContainer('c2-one-off', { unrestorable: true })
  await isUp(host)
  assert.deepEqual(host.running(), ['c1-server', 'c2-one-off'])
  assert.deepEqual(host.lines('engine-starts'), ['boot'])
  assert.ok(!host.read('etc/wsl.conf').includes('command'))
  assert.match(host.world.logs.join('\n'), /could not be restored/)

  // The one-off ends; the next call finishes the move.
  rmSync(join(host.root, 'containers/c2-one-off'), { recursive: true })
  await isUp(host)
  assert.equal(host.owner(), 'cli')
  assert.deepEqual(host.running(), ['c1-server'])
})

test('a healthy distro is not restarted', async t => {
  const host = windowsHost(t, {
    distro: 'stopped',
    wslConf: '[interop]\nappendWindowsPath = false\n',
  })
  await isUp(host)
  host.addContainer('c1-server')
  const engine = host.enginePid()
  await isUp(host)
  await isUp(host)
  assert.equal(host.enginePid(), engine)
  assert.deepEqual(host.lines('engine-starts'), [''])
  assert.deepEqual(host.lines('container-starts'), [])
  assert.ok(
    !host.world.wsl.some(args => args.includes('--terminate') || args.includes('--shutdown')),
  )
})

test('a distro that stopped is told apart from a running one, also after a docker command woke it', async t => {
  const host = windowsHost(t, {
    distro: 'stopped',
    wslConf: '[interop]\nappendWindowsPath = false\n',
  })
  await isUp(host)
  assert.equal(await windows.distroStopped(host.ctx), false)
  await host.ctx.exec('wsl', ['--terminate', 'kovo'])
  assert.equal(await windows.distroStopped(host.ctx), true)
  const woken = await host.ctx.exec('wsl', ['-d', 'kovo', '--exec', 'docker', 'info'])
  assert.equal(woken.code, 1)
  assert.equal(host.world.distro, 'running')
  assert.equal(await windows.distroStopped(host.ctx), true)
})

test('Kovo knows before each start of the engine whether the launcher starts one, or leaves the one that runs', async t => {
  const starts = host => windows.startsDockerd(host.ctx)
  const conf = '[interop]\nappendWindowsPath = false\n'
  const host = windowsHost(t, { distro: 'running', wslConf: conf })
  assert.equal(await starts(host), true, 'the distro is on, and no engine runs')
  assert.deepEqual(host.lines('engine-starts'), [], 'the question starts none')
  await isUp(host)
  assert.equal(await starts(host), false)

  // The launcher replaces an engine that the boot command of an older Kovo started.
  const older = windowsHost(t, { distro: 'stopped', wslConf: OLD_WSL_CONF })
  await older.startDistro()
  assert.equal(await starts(older), true)
  await isUp(older)
  assert.deepEqual([await starts(older), older.owner()], [false, 'cli'])
})

/** The real stack start on a kovo distro that is `distro` by the time the start fails: `up` exits with `upCode`. */
async function failedStart(t, { distro, upCode = 0 }) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-distro-health-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const runner = async (command, args) => {
    assert.equal(command, 'wsl')
    if (args.includes('--running')) return ok(distro === 'running' ? 'k\0o\0v\0o\0\r\0\n\0' : '')
    if (args.includes('test')) return ok()
    const docker = args.slice(args.indexOf('docker') + 1)
    if (docker[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }))
    if (docker[0] === 'inspect')
      return ok(JSON.stringify({ 'org.opencontainers.image.version': DEFAULT_IMAGE_TAG }))
    if (docker[0] === 'compose' && docker.includes('version')) return ok('v2.29.1\n')
    if (docker[0] === 'compose' && docker.includes('ps')) return ok('kovoid\n')
    if (docker[0] === 'compose' && docker.includes('up'))
      return { code: upCode, stdout: '', stderr: 'no daemon' }
    return ok()
  }
  let clock = 0
  const dockerArgv = args => ['wsl', '-d', 'kovo', '--exec', 'docker', ...args]
  const ctx = {
    ...createContext({
      runner,
      env: {},
      homedir: home,
      platform: 'win32',
      now: () => clock,
      sleep: async ms => (clock += ms),
    }),
    request: async () => {
      throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' })
    },
    stackRuntime: {
      kind: 'ready',
      engine: 'wsl-kovo',
      dockerArgv,
      composeArgv: windows.wslComposeArgv,
    },
  }
  return startStack(ctx, { dir: home, json: true }).then(
    () => assert.fail('the start must fail'),
    error => error,
  )
}

test('the health failure names a stopped distro and how to start it again', async t => {
  const stopped = await failedStart(t, { distro: 'stopped' })
  assert.equal(
    stopped.message,
    'Kovo did not become healthy within 180s (last: ECONNREFUSED): the `kovo` WSL distro that Kovo runs in has stopped.',
  )
  assert.deepEqual(
    stopped.remediation.map(r => r.command),
    ['kovo setup --json'],
  )

  const running = await failedStart(t, { distro: 'running' })
  assert.equal(running.message, 'Kovo did not become healthy within 180s (last: ECONNREFUSED).')
})

test('a docker compose failure names a stopped distro, and keeps its own cause otherwise', async t => {
  const stopped = await failedStart(t, { distro: 'stopped', upCode: 1 })
  assert.match(
    stopped.message,
    /^`docker compose up -d` failed \(exit 1\): the `kovo` WSL distro .* has stopped\.$/,
  )
  const running = await failedStart(t, { distro: 'running', upCode: 1 })
  assert.match(running.message, /no daemon/)
})
