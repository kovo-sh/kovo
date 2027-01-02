// The service of Kovo's rootless Docker starts the labs again that its last stop ended (`ExecStartPost`). It is `Type=notify`, so
// `systemctl start` returns only after that, while Docker itself already answers. A lab with many containers needs longer than a
// short command may take: that is no failed service, and Kovo must not end it or start a second engine on the same data.
// Hermetic: a fake computer whose clock moves only while Kovo waits. No systemd, Docker, real home or real waiting.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import * as linux from '../packages/cli/src/runtime/linux.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '', stdout = '') => ({ code: 1, stdout, stderr })
/** dockerd answers this long after its start; the labs start after that. */
const DOCKERD_MS = 3_000
const RUN_DIR = '/run/user/1000'
const SLICE = '/sys/fs/cgroup/user.slice/user-1000.slice'
const LIMITS = 'cpuset cpu io memory pids\n'

/**
 * A computer with Kovo's engine as a user service and a lab in it.
 * @param {object} how `{labsMs, running}`. `labsMs`: how long the lab's containers need to start; `running`: the engine
 *   runs, but started before the computer allowed CPU limits. Else it was stopped, and its lab is to start with it.
 */
function computer(t, { labsMs, running }) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-slow-labs-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const p = linux.linuxPaths(homedir, {})
  const programs = [p.docker, p.compose, p.buildx, p.dockerd, p.dockerdRootless, p.rootlesskit]
  const files = new Map([
    ['/run/systemd/system', ''],
    ['/dev/net/tun', ''],
    ['/etc/subuid', 'ana:100000:65536\n'],
    ['/etc/subgid', 'ana:100000:65536\n'],
    ['/sys/fs/cgroup/cgroup.controllers', LIMITS],
    [`${SLICE}/user@1000.service/cgroup.controllers`, LIMITS],
    [RUN_DIR, ''],
    [`${RUN_DIR}/bus`, ''],
    [SLICE, ''],
    ['/proc/stat', 'cpu 1 2 3\nbtime 900\n'],
    ['/proc/sys/kernel/random/boot_id', 'boot\n'],
    [p.manifest, '{}\n'],
    ...programs.map(program => [program, '']),
    [p.unit, linux.systemdUnit(p, [], {}, [])],
  ])
  const pc = {
    ...{
      now: 0,
      state: running ? 'active' : 'inactive',
      cpu: !running,
      lab: running ? 'runs' : 'to start',
    },
    /** What Kovo did to a service that was still starting its lab. */
    harm: [],
    ...{ p, files },
  }
  let startedAt = -DOCKERD_MS
  /** Time passes. */
  const pass = ms => {
    pc.now += ms
    if (pc.state === 'activating' && pc.now >= startedAt + DOCKERD_MS + labsMs)
      Object.assign(pc, { state: 'active', lab: 'runs' })
  }
  const start = (args, timeoutMs) => {
    if (pc.state === 'inactive') {
      startedAt = pc.now
      Object.assign(pc, { state: 'activating', cpu: true })
    }
    if (args.includes('--no-block')) return ok()
    pass(Math.min(Math.max(startedAt + DOCKERD_MS + labsMs - pc.now, 0), timeoutMs ?? Infinity))
    // The command is killed at its time limit and says nothing; what systemd does goes on.
    return pc.state === 'active' ? ok() : failed()
  }
  const stop = args => {
    if (pc.state === 'activating') {
      pc.harm.push(`systemctl ${args.join(' ')}`)
      // The script has deleted its list of containers by now, and a stop during the start does not run `ExecStop`.
      pc.lab = 'lost'
    } else if (pc.state === 'active') pc.lab = 'to start'
    pc.state = 'inactive'
    return ok()
  }
  const systemctl = (args, timeoutMs) => {
    if (args.includes('is-active'))
      return pc.state === 'active' ? ok('active\n') : failed('', `${pc.state}\n`)
    if (args.includes('--property=SubState'))
      return ok({ active: 'running\n', activating: 'start-post\n', inactive: 'dead\n' }[pc.state])
    if (args[0] === 'show') return ok('FragmentPath=/usr/lib/systemd/system/user@.service\n')
    if (args.includes('stop') || args.includes('disable')) return stop(args)
    if (args.includes('start') || (args.includes('enable') && args.includes('--now')))
      return start(args, timeoutMs)
    return ok()
  }
  const docker = args => {
    if (args.includes('--version')) return ok('Docker version 29.0.0\n')
    if (pc.state === 'inactive' || pc.now < startedAt + DOCKERD_MS)
      return failed('Cannot connect to the Docker daemon')
    if (args.includes('ps')) return ok(pc.lab === 'runs' ? 'c1|kovo-lab-shop-1a2b|\n' : '')
    if (!args.some(arg => arg.includes('.CgroupDriver'))) return ok('29.0.0\n')
    const limits = { cpu: pc.cpu, memory: true, pids: true }
    return ok(JSON.stringify({ driver: 'systemd', security: ['name=rootless'], limits }))
  }
  const read = async path => {
    if (files.has(path)) return files.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  pc.ctx = {
    homedir,
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: RUN_DIR },
    interactive: false,
    log: () => {},
    notice: () => {},
    sandboxUse: async () => ({ project: 'kovo', scans: { kind: 'none' } }),
    beforeRestart: async () => () => {},
    sleep: async ms => pass(ms),
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      readFile: read,
      readdir: async () => [],
      access: async path => void (await read(path)),
      stat: async path => {
        await read(path)
        return { ctimeMs: 1_000_000 }
      },
      open: read,
      mkdir: async () => {},
      chmod: async () => {},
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
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'systemctl') return systemctl(args, options?.timeoutMs)
      if (cmd === 'busctl') return ok('s "0123abcd"\n')
      if (cmd === 'sh' && args[1]?.startsWith('nohup')) {
        pc.harm.push(`a second engine starts (the service: ${pc.state})`)
        return ok('77\n')
      }
      if (cmd === 'sh' && args[1] === 'command -v "$1"')
        return ['newuidmap', 'newgidmap', 'nft', 'sudo'].includes(args.at(-1)) ? ok() : failed()
      return [cmd, ...args].includes(p.docker) ? docker(args) : failed()
    },
  }
  return pc
}

for (const [speed, labsMs] of [
  ['within seconds', 2_000],
  ['in half a minute', 30_000],
]) {
  test(`setup starts the engine again for its limits, and its lab starts ${speed}: the service stays`, async t => {
    const pc = computer(t, { labsMs, running: true })
    const result = await linux.install(pc.ctx)
    assert.deepEqual(pc.harm, [])
    assert.equal(result.kind, 'ready', result.reason)
    assert.ok(pc.files.has(pc.p.unit) && pc.cpu)
    await pc.ctx.sleep(labsMs)
    assert.deepEqual([pc.state, pc.lab], ['active', 'runs'])
  })

  test(`a command starts the stopped engine, and its lab starts ${speed}: no second engine`, async t => {
    const pc = computer(t, { labsMs, running: false })
    const result = await linux.ensureRunning(pc.ctx)
    assert.deepEqual(pc.harm, [])
    assert.equal(result.kind, 'ready', result.reason)
    await pc.ctx.sleep(labsMs)
    assert.deepEqual([pc.state, pc.lab], ['active', 'runs'])
  })
}

const NOON = new Date(2026, 11, 28, 12, 0).getTime()
const MINUTE = 60_000
class Interrupted extends Error {}

/** {@link computer}, whose user reads what Kovo waits for. `interruptAt`: when Ctrl+C ends the wait. */
function watched(t, how, interruptAt = Infinity) {
  const pc = computer(t, how)
  const labels = []
  const { sleep } = pc.ctx
  Object.assign(pc.ctx, {
    now: () => NOON + pc.now,
    notice: event => event.kind === 'progress' && labels.push(event.label),
    sleep: async ms => {
      await sleep(ms)
      if (pc.now >= interruptAt) throw new Interrupted()
    },
  })
  return { pc, ctx: pc.ctx, labels }
}

/** The service starts, and `systemctl` has given up waiting for the lab. */
const beginStart = async ({ ctx }) =>
  void (await ctx.exec('systemctl', ['--user', 'start', linux.SERVICE_NAME], { timeoutMs: 10_000 }))

test('an uninstall while the lab still starts waits for it, then stops it in order', async t => {
  const { pc, ctx, labels } = watched(t, { labsMs: 5 * MINUTE, running: false })
  await beginStart(pc)
  assert.deepEqual(await linux.engineProcess(ctx), { kind: 'user_service' })
  assert.deepEqual(await linux.retireEngine(ctx), { kind: 'stopped' })
  assert.deepEqual([pc.harm, pc.state, pc.lab], [[], 'inactive', 'to start'])
  const [first, late, done, ...more] = labels
  assert.match(first, /^waiting for Kovo's Docker to start since 12:00: it starts the labs again/)
  assert.ok(late.startsWith(first) && late.includes('systemctl --user kill --signal=KILL'), late)
  assert.match(done, /going on$/)
  assert.deepEqual(more, [])
})

test('setup does not stop an engine for its limits while that still starts a lab', async t => {
  const { pc, ctx } = watched(t, { labsMs: 30_000, running: false })
  await beginStart(pc)
  pc.cpu = false
  const result = await linux.install(ctx)
  assert.deepEqual(pc.harm, [])
  assert.equal(result.kind, 'ready', result.reason)
  assert.ok(pc.cpu)
})

test('a Docker that never answers while its service starts: Kovo waits, says since when, and how to end it', async t => {
  const { pc, ctx, labels } = watched(t, { labsMs: Infinity, running: false }, 60 * MINUTE)
  const { exec } = ctx
  ctx.exec = async (cmd, args, options) =>
    [cmd, ...args].includes(pc.p.docker) && !args.includes('--version')
      ? failed('Cannot connect to the Docker daemon')
      : exec(cmd, args, options)
  await assert.rejects(linux.ensureRunning(ctx), Interrupted)
  assert.deepEqual([pc.harm, pc.state], [[], 'activating'])
  const [first, late, ...more] = labels
  assert.equal(first, "waiting for Kovo's Docker to start since 12:00: Docker does not answer yet")
  assert.match(
    late,
    /systemctl --user kill --signal=KILL kovo-docker\.service .*not saved by then is lost$/,
  )
  assert.deepEqual(more, [], 'a line is said again only when it says something new')
})
