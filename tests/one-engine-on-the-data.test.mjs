// Two Docker engines on one data folder can damage it. Kovo starts its rootless Docker as a user service or as a process in the
// background, and no way to do that may add a second engine to one that still starts, hangs, or has lost its pidfile.
// Hermetic: fake commands and files; only the lock of a start is a real file, in a temp home. No Docker, systemd or /proc.
import assert from 'node:assert/strict'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  restartEngine,
  startEngine,
  updateUnit,
} from '../packages/cli/src/runtime/linux-engine.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { install } from '../packages/cli/src/runtime/linux.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '', stdout = '') => ({ code: 1, stdout, stderr })
const IDENT = { user: 'ana', uid: '1000' }
const RUN_DIR = '/run/user/1000'
const SLICE = '/sys/fs/cgroup/user.slice/user-1000.slice'
const LIMITS = 'cpuset cpu io memory pids\n'
const SPAWN = 'a second process starts'

/**
 * @param {{ state?: string, sub?: string, stays?: boolean, manager?: boolean, folder?: string }} how the service: what
 *   `is-active` and the SubState say after its start has failed, and does its engine stay, whatever systemd is told; `manager`: is
 *   there a user systemd; `folder`: more of the home's path
 */
function computer(
  t,
  { state = 'failed', sub = 'failed', stays = false, manager = true, folder = '' } = {},
) {
  const temp = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-one-')))
  t.after(() => rmSync(temp, { recursive: true, force: true }))
  const home = join(temp, folder)
  const p = linuxPaths(home, {})
  const did = []
  const files = new Map([
    [RUN_DIR, ''],
    ...[p.docker, p.dockerd, p.dockerdRootless, p.rootlesskit, p.compose, p.buildx].map(f => [
      f,
      '',
    ]),
    [p.manifest, '{}\n'],
    ...['/run/systemd/system', '/dev/net/tun', SLICE, `${RUN_DIR}/bus`].map(f => [f, '']),
    ['/sys/fs/cgroup/cgroup.controllers', LIMITS],
    [`${SLICE}/user@1000.service/cgroup.controllers`, LIMITS],
    ['/etc/subuid', 'ana:100000:65536\n'],
    ['/etc/subgid', 'ana:100000:65536\n'],
  ])
  const read = async path => {
    if (files.has(path)) return files.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  let service = 'inactive'
  const systemctl = args => {
    if (!manager) return failed('no manager')
    if (!args.includes('kovo-docker.service')) return ok()
    if (args.includes('is-active')) return failed('', `${service}\n`)
    if (args.includes('show')) return ok(`${sub}\n`)
    did.push(args.filter(arg => arg !== '--user').join(' '))
    if (args.includes('start') || args.includes('enable')) {
      service = state
      if (stays) engineRuns(50, false)
      return failed('Job failed')
    }
    if (stays) return failed('Access denied')
    service = 'inactive'
    return ok()
  }
  const env = {}
  const ctx = {
    ...{ homedir: home, env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: RUN_DIR }, interactive: false },
    ...{ log: () => {}, notice: () => {}, now: () => 0, sleep: async () => {} },
    sandboxUse: async () => assert.fail('nobody asks for scans'),
    beforeRestart: async () => () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      ...{ readFile: read, open: read, mkdir: async () => {}, chmod: async () => {} },
      readlink: read,
      access: async path => void (await read(path)),
      readdir: async path =>
        path === '/proc'
          ? [...files.keys()].flatMap(f => /^\/proc\/(\d+)\/cmdline$/.exec(f)?.[1] ?? [])
          : [],
      writeFile: async (path, text) => void files.set(path, text),
      rename: async (from, to) => {
        files.set(to, files.get(from))
        files.delete(from)
      },
      rm: async path => void files.delete(path),
    },
    exec: async (cmd, args, options) => {
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok(args[0] === '-r' ? '6.1.0\n' : 'x86_64\n')
      if (cmd === 'loginctl') return manager ? ok('yes\n') : failed('no loginctl')
      if (cmd === 'systemctl') return systemctl(args)
      if (cmd === 'sh' && args[1] === 'command -v "$1"') return ok('/usr/bin/x\n')
      if (cmd === 'sh' && args[1].startsWith('nohup')) {
        did.push(SPAWN)
        Object.assign(env, options.env)
        return ok('77\n')
      }
      if (cmd === 'busctl') return ok()
      return args.includes('--version') || args.includes('version') ? ok('v1\n') : failed()
    },
  }
  /** An engine process on Kovo's data, with a pidfile or without one. */
  const engineRuns = (pid, recorded) => {
    files.set(
      `/proc/${pid}/cmdline`,
      `rootlesskit\0${p.dockerdRootless}\0--data-root\0${p.dataRoot}\0`,
    )
    if (recorded) files.set(p.pidfile, `${pid}\n`).set(p.engineDir, `${RUN_DIR}\n`)
  }
  return { ctx, p, did, files, env, engineRuns }
}

for (const [name, start, begin, end] of [
  [
    'the first start',
    startEngine,
    'enable --now kovo-docker.service',
    'disable --now kovo-docker.service',
  ],
  ['a later start', restartEngine, 'start kovo-docker.service', 'stop kovo-docker.service'],
]) {
  test(`${name}: a service that failed, and that systemd would try again, is stopped before the other engine starts`, async t => {
    const pc = computer(t, { state: 'activating', sub: 'auto-restart' })
    pc.files.set(pc.p.unit, '')
    assert.equal((await start(pc.ctx, IDENT)).mode, 'background')
    assert.deepEqual(pc.did, [begin, end, SPAWN])
  })

  test(`${name}: a service that does not obey is still there, so nothing else starts`, async t => {
    const pc = computer(t, { stays: true })
    pc.files.set(pc.p.unit, '')
    await assert.rejects(start(pc.ctx, IDENT), /process 50\b/)
    assert.deepEqual(pc.did, [begin, end])
  })

  test(`${name}: an engine in the background that does not answer yet is the one Kovo waits for`, async t => {
    for (const manager of [true, false]) {
      const pc = computer(t, { manager })
      pc.engineRuns(50, true)
      assert.deepEqual(await start(pc.ctx, IDENT), { mode: 'background', xdg: RUN_DIR })
      assert.deepEqual(pc.did, [])
    }
  })

  test(`${name}: an engine whose pidfile is lost is named, and nothing starts on its data`, async t => {
    for (const manager of [true, false]) {
      const pc = computer(t, { manager })
      if (manager) pc.files.set(pc.p.unit, '')
      pc.engineRuns(50, false)
      await assert.rejects(start(pc.ctx, IDENT), /still runs on .*\(process 50\).*`kill 50`/)
      assert.deepEqual(pc.did, [])
    }
  })
}

test('setup says so too, instead of starting one', async t => {
  const pc = computer(t)
  pc.engineRuns(50, false)
  const result = await install(pc.ctx)
  assert.equal(result.kind, 'blocked')
  assert.match(result.reason, /process 50\b/, result.reason)
  assert.deepEqual(pc.did, [])
})

test('every start has the same RootlessKit folder, wherever the runtime dir is: its kernel lock lets only one engine run', async t => {
  const LOCK = 'DOCKERD_ROOTLESS_ROOTLESSKIT_STATE_DIR'
  const [background, service] = [
    computer(t, { manager: false }),
    computer(t, { state: 'activating', sub: 'start' }),
  ]
  background.ctx.env.XDG_RUNTIME_DIR = '/run/elsewhere'
  await startEngine(background.ctx, IDENT)
  assert.equal(background.env[LOCK], background.p.rootlesskitState)
  assert.equal((await startEngine(service.ctx, IDENT)).mode, 'systemd')
  const line = `Environment="${LOCK}=${service.p.rootlesskitState}"`
  assert.ok(service.files.get(service.p.unit).includes(line))

  // systemd starts the unit of an older Kovo by itself.
  service.files.set(service.p.unit, service.files.get(service.p.unit).replace(line, ''))
  await updateUnit(service.ctx)
  assert.ok(service.files.get(service.p.unit).includes(line))

  // A socket has no room under a very long home.
  const long = computer(t, { manager: false, folder: 'a'.repeat(90) })
  await startEngine(long.ctx, IDENT)
  assert.ok(!(LOCK in long.env) && long.did.includes(SPAWN))
})
