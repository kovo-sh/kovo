// The service of Kovo's rootless Docker first stops each lab in its own order, and then the engine. That can take minutes, and
// systemd waits for it. Kovo asks the service whether it is still stopping, and waits as long as it is.
// Hermetic: a fake computer whose clock moves only while Kovo waits. No systemd, Docker, real home or real waiting.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { tryEngineOn } from '../packages/cli/src/runtime/linux-engine.mjs'
import * as linux from '../packages/cli/src/runtime/linux.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '', stdout = '') => ({ code: 1, stdout, stderr })
const MINUTE = 60_000
/** Longer than Kovo lets one `systemctl` command wait. */
const SLOW = 5 * MINUTE
const RUN_DIR = '/run/user/1000'
const SLICE = '/sys/fs/cgroup/user.slice/user-1000.slice'
const LIMITS = 'cpuset cpu io memory pids\n'
/** Lines of `docker ps`: Kovo and a lab. */
const LAB = 'c1|kovo|\nc2|kovo-lab-shop-1a2b|\n'
const RESTARTING = { kind: 'engine_restarting', names: 'CPU' }

/**
 * A computer where Kovo's engine runs as a user service, and started before the computer allowed CPU limits: `kovo setup` stops
 * it and starts it again.
 * @param {{ stopMs?: number, end?: 'inactive' | 'failed' | 'active' | 'silent', refuses?: boolean, containers?: string }} how
 *   `stopMs`: how long the service needs to stop; `end`: its state after that, where `active` is a stop that was cancelled and
 *   `silent` a systemd that no longer answers; `refuses`: systemd does not even begin to stop it
 */
function computer(t, { stopMs = 0, end = 'inactive', refuses = false, containers = LAB }) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-slow-stop-'))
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
  const pc = { now: 0, state: 'active', cpu: false, stops: 0, notices: [], p, files }
  let endsAt = 0
  /** Time passes. */
  const pass = ms => {
    pc.now += ms
    if (pc.state === 'deactivating' && pc.now >= endsAt) pc.state = end
  }
  const ended = what =>
    assert.notEqual(pc.state, 'deactivating', `${what} while the engine still stops`)
  const stop = timeoutMs => {
    pc.stops++
    if (refuses) return failed('Access denied')
    if (pc.state === 'active') {
      pc.state = 'deactivating'
      endsAt = pc.now + stopMs
    }
    pass(Math.min(Math.max(endsAt - pc.now, 0), timeoutMs ?? Infinity))
    if (pc.state === 'silent') return failed('Failed to connect to bus')
    // The command is killed at its time limit and says nothing; what systemd does goes on.
    if (pc.state === 'deactivating') return failed()
    return pc.state === 'active' ? failed('Job for kovo-docker.service canceled.') : ok()
  }
  const systemctl = (args, timeoutMs) => {
    if (args[0] === 'show') return ok('FragmentPath=/usr/lib/systemd/system/user@.service\n')
    if (args.includes('is-active')) {
      if (pc.state === 'silent') return failed('Failed to connect to bus')
      return pc.state === 'active' ? ok('active\n') : failed('', `${pc.state}\n`)
    }
    if (args.includes('stop') || args.includes('disable')) return stop(timeoutMs)
    if (args.includes('enable') || args.includes('start')) {
      ended('a new start')
      Object.assign(pc, { state: 'active', cpu: true })
    }
    return ok()
  }
  const docker = args => {
    if (args.includes('--version')) return ok('Docker version 29.0.0\n')
    if (pc.state !== 'active') return failed('Cannot connect to the Docker daemon')
    if (args.includes('ps')) return ok(containers)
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
    notice: event => pc.notices.push(event),
    sandboxUse: async () => ({ project: 'kovo', scans: { kind: 'none' } }),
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
      rm: async path => {
        if (path === p.unit) ended('its unit is deleted')
        files.delete(path)
      },
    },
    exec: async (cmd, args, options) => {
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok(args[0] === '-r' ? '6.1.0\n' : 'x86_64\n')
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'systemctl') return systemctl(args, options?.timeoutMs)
      if (cmd === 'busctl') return ok('s "0123abcd"\n')
      if (cmd === 'sh' && args[1]?.startsWith('nohup')) {
        ended('a second engine starts')
        return ok('77\n')
      }
      if (cmd === 'sh' && args[1] === 'command -v "$1"')
        return ['newuidmap', 'newgidmap', 'nft', 'sudo'].includes(args.at(-1)) ? ok() : failed()
      return [cmd, ...args].includes(p.docker) ? docker(args) : failed()
    },
  }
  return pc
}

/** The two progress lines of a wait: what Kovo waits for, then that it is over. */
function assertToldOnce(notices) {
  assert.deepEqual(
    notices.map(({ kind }) => kind),
    ['progress', 'progress'],
  )
  assert.match(notices[0].label, /waiting for Kovo's Docker to stop.*lab/)
  assert.match(notices[1].label, /Kovo's Docker has stopped/)
}

for (const end of ['inactive', 'failed']) {
  test(`setup waits for an engine that needs minutes to stop its lab and ends ${end}, then starts it`, async t => {
    const pc = computer(t, { stopMs: SLOW, end })
    const result = await linux.install(pc.ctx)
    assert.equal(result.kind, 'ready', result.reason)
    assert.ok(pc.now >= SLOW && pc.cpu)
    assert.deepEqual(pc.notices[0], RESTARTING)
    assertToldOnce(pc.notices.slice(1))
  })

  test(`an uninstall deletes nothing of an engine that needs minutes to stop until it ends ${end}`, async t => {
    const pc = computer(t, { stopMs: SLOW, end })
    assert.deepEqual(await linux.retireEngine(pc.ctx), { kind: 'stopped' })
    assert.ok(pc.now >= SLOW && !pc.files.has(pc.p.unit))
    assertToldOnce(pc.notices)
  })
}

test('the repair of the data starts no second engine until the first has stopped', async t => {
  const pc = computer(t, { stopMs: SLOW })
  assert.equal(await tryEngineOn(pc.ctx, { user: 'ana', uid: '1000' }, pc.p.trialData), 'ended')
  assert.ok(pc.now >= SLOW)
  assertToldOnce(pc.notices)
})

test('a stop that fails at once is reported at once', async t => {
  const setup = computer(t, { refuses: true })
  const asked = await linux.install(setup.ctx)
  assert.equal(asked.kind, 'blocked')
  assert.match(asked.reason, /Kovo could not stop it\./)
  assert.deepEqual([setup.now, setup.stops, setup.notices], [0, 1, [RESTARTING]])

  const uninstall = computer(t, { refuses: true })
  const kept = await linux.retireEngine(uninstall.ctx)
  assert.equal(kept.kind, 'failed')
  assert.match(kept.reason, /still running: Access denied/)
  assert.deepEqual([uninstall.now, uninstall.stops, uninstall.notices], [0, 1, []])
  assert.ok(uninstall.files.has(uninstall.p.unit))
})

for (const [what, end] of [
  ['is cancelled', 'active'],
  ['nobody can follow to its end', 'silent'],
])
  test(`a slow stop that ${what} is a failed one: nothing is deleted`, async t => {
    const pc = computer(t, { stopMs: SLOW, end })
    assert.equal((await linux.retireEngine(pc.ctx)).kind, 'failed')
    assert.ok(pc.files.has(pc.p.unit))

    const setup = computer(t, { stopMs: SLOW, end })
    assert.match((await linux.install(setup.ctx)).reason, /Kovo could not stop it\./)
  })

test('an engine without containers stops within seconds: one command, and no word about waiting', async t => {
  const setup = computer(t, { stopMs: 2_000, containers: '' })
  assert.equal((await linux.install(setup.ctx)).kind, 'ready')
  assert.deepEqual([setup.now, setup.stops, setup.notices], [2_000, 1, []])

  const uninstall = computer(t, { stopMs: 2_000, containers: '' })
  assert.deepEqual(await linux.retireEngine(uninstall.ctx), { kind: 'stopped' })
  assert.deepEqual([uninstall.now, uninstall.stops, uninstall.notices], [2_000, 1, []])
})
