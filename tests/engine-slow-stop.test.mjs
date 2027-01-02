// The service of Kovo's rootless Docker first stops each lab in its own order, and then the engine. That can take minutes, and
// systemd waits for it. Kovo asks the service whether it is still stopping, and waits as long as it is.
// Hermetic: a fake computer whose clock moves only while Kovo waits. No systemd, Docker, real home or real waiting.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { tryEngineOn } from '../packages/cli/src/runtime/linux-engine.mjs'
import { labsScript } from '../packages/cli/src/runtime/linux-lab-shutdown.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import * as linux from '../packages/cli/src/runtime/linux.mjs'
import { lockRecord } from '../packages/cli/src/setup-lock.mjs'
import { startForTest } from './helpers/spawn-async.ts'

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
/** When the fake clock starts. */
const NOON = new Date(2026, 11, 28, 12, 0).getTime()
const FORCE = 'systemctl --user kill --signal=KILL kovo-docker.service kovodocker.slice'
class Interrupted extends Error {}
const RESTARTING = { kind: 'engine_restarting', names: 'CPU' }

/**
 * A computer where Kovo's engine runs as a user service, and started before the computer allowed CPU limits: `kovo setup` stops
 * it and starts it again.
 * @param {{ stopMs?: number, end?: 'inactive' | 'failed' | 'active' | 'silent', refuses?: boolean, containers?: string }} how
 *   `stopMs`: how long the service needs to stop; `end`: its state after that, where `active` is a stop that was cancelled and
 *   `silent` a systemd that no longer answers; `refuses`: systemd does not even begin to stop it;
 *   `times`: `.Config.StopTimeout` of its containers; `mute`: Docker does not answer once the stop has begun
 */
function computer(
  t,
  {
    stopMs = 0,
    end = 'inactive',
    refuses = false,
    containers = LAB,
    times = [null, 600],
    mute = false,
  },
) {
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
  const pc = {
    now: 0,
    state: 'active',
    cpu: false,
    stops: 0,
    notices: [],
    p,
    files,
    link: true,
    interruptAt: Infinity,
  }
  let endsAt = 0
  let began = 0
  /** Time passes. */
  const pass = ms => {
    // Ctrl+C ends Kovo in the middle of a wait. What systemd does goes on.
    const cut = pc.now + ms >= pc.interruptAt
    pc.now = cut ? pc.interruptAt : pc.now + ms
    if (pc.state === 'deactivating' && pc.now >= endsAt) pc.state = end
    if (!cut) return
    pc.interruptAt = Infinity
    throw new Interrupted()
  }
  const ended = what =>
    assert.notEqual(pc.state, 'deactivating', `${what} while the engine still stops`)
  const stop = timeoutMs => {
    pc.stops++
    if (refuses) return failed('Access denied')
    if (pc.state === 'active') {
      pc.state = 'deactivating'
      began = pc.now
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
    if (args.includes('disable') && !refuses) pc.link = false
    if (args.includes('stop') || args.includes('disable')) return stop(timeoutMs)
    if (args.includes('enable') || args.includes('start')) {
      ended('a new start')
      if (args.includes('enable')) pc.link = true
      Object.assign(pc, { state: 'active', cpu: true })
    }
    return ok()
  }
  const docker = args => {
    if (args.includes('--version')) return ok('Docker version 29.0.0\n')
    if (pc.state !== 'active' && (pc.state !== 'deactivating' || mute))
      return failed('Cannot connect to the Docker daemon')
    if (args.includes('inspect'))
      return ok(`${times.map(time => JSON.stringify(time)).join('\n')}\n`)
    if (args.some(arg => arg.startsWith('{{.ID}} '))) return ok('c1 kovo\nc2 kovo-lab-shop-1a2b\n')
    if (args.includes('ps')) return ok(containers)
    if (!args.some(arg => arg.includes('.CgroupDriver'))) return ok('29.0.0\n')
    const limits = { cpu: pc.cpu, memory: true, pids: true }
    return ok(JSON.stringify({ driver: 'systemd', security: ['name=rootless'], limits }))
  }
  const read = async path => {
    if (files.has(path)) return files.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  /** systemd's bus: the times are in microseconds. */
  const busctl = args => {
    if (!args.includes('get-property')) return ok('s "0123abcd"\n')
    if (pc.state === 'silent') return failed('Failed to connect to bus')
    const at = (NOON + began) * 1_000
    const sub = pc.state === 'deactivating' ? 'stop' : 'running'
    return ok(`s "${pc.state}"\ns "${sub}"\nt ${at - 5}\nt ${at}\n`)
  }
  pc.ctx = {
    homedir,
    now: () => NOON + pc.now,
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: RUN_DIR },
    interactive: false,
    log: () => {},
    notice: event => pc.notices.push(event),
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
      if (cmd === 'busctl') return busctl(args)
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

test('an engine that has to stop so that it can limit containers runs on while the user has to answer first', async t => {
  const pc = computer(t, { stopMs: SLOW, end: 'inactive' })
  const question = new Error('whose lab is it?')
  pc.ctx.beforeRestart = async () => {
    throw question
  }
  await assert.rejects(linux.install(pc.ctx), question)
  assert.deepEqual([pc.state, pc.cpu, pc.now], ['active', false, 0])
})

test('the repair of the data starts no second engine until the first has stopped', async t => {
  const pc = computer(t, { stopMs: SLOW })
  assert.equal(await tryEngineOn(pc.ctx, { user: 'ana', uid: '1000' }, pc.p.trialData), 'ended')
  assert.ok(pc.now >= SLOW)
  assertToldOnce(pc.notices)
})

test('a stop that fails at once is reported at once', async t => {
  const setup = computer(t, { refuses: true })
  const said = []
  setup.ctx.beforeRestart = async () => () => said.push('it did not stop')
  const asked = await linux.install(setup.ctx)
  assert.equal(asked.kind, 'blocked')
  assert.match(asked.reason, /Kovo could not stop it\./)
  assert.deepEqual([setup.now, setup.stops, setup.notices], [0, 1, [RESTARTING]])
  assert.deepEqual(said, ['it did not stop'])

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

const HOUR = 60 * MINUTE
const uninstall = pc => linux.retireEngine(pc.ctx)
const labels = pc => pc.notices.map(({ label }) => label)

test('an engine that never ends: the line says since when, what still runs, and past the stop times how to end it', async t => {
  const pc = computer(t, { stopMs: Infinity })
  pc.interruptAt = HOUR
  await uninstall(pc)
  const [first, late, ...more] = labels(pc)
  assert.deepEqual(more, [], 'a line is said again only when it says something new')
  assert.match(
    first,
    /^waiting for Kovo's Docker to stop since 12:00: .*still running: kovo-lab-shop-1a2b\)$/,
  )
  assert.ok(late.startsWith(first), late)
  // Docker's own 10 s for the container that sets none, and the 600 s of the lab.
  assert.match(late, /longer than the stop times of its containers add up to \(610 s\)/)
  assert.ok(late.includes(`\`${FORCE}\``), late)
  assert.match(late, /has not saved by then is lost$/)
  assert.ok(pc.files.has(pc.p.unit), 'nothing is deleted before the engine has ended')
})

test('an engine that ends late, but within the stop times of its labs: no word about force', async t => {
  const pc = computer(t, { stopMs: 9 * MINUTE })
  assert.deepEqual(await uninstall(pc), { kind: 'stopped' })
  assertToldOnce(pc.notices)
  assert.match(labels(pc)[0], /since 12:00: .*still running: kovo-lab-shop-1a2b/)
  assert.ok(!labels(pc).some(label => label.includes('force')), labels(pc).join('\n'))
})

test('a Docker that does not answer: the times the stop script wrote down count, and without them Kovo says that it has none', async t => {
  const known = computer(t, { stopMs: Infinity, mute: true })
  known.files.set(known.p.stopTimes, '1798000000\nnull\n600\n-1\n')
  known.interruptAt = HOUR
  await uninstall(known)
  assert.match(labels(known)[0], /but Docker does not answer$/)
  assert.match(labels(known)[1], /add up to \(610 s, and one has no limit\)/)

  const unknown = computer(t, { stopMs: Infinity, mute: true })
  unknown.interruptAt = HOUR
  await uninstall(unknown)
  assert.match(
    labels(unknown)[0],
    /Docker does not say how long its containers may take\. To end it by force/,
  )
})

/** Another live Kovo command holds the turn. */
function holdTurn(t, pc, args) {
  const script = join(pc.ctx.homedir, 'kovo.mjs')
  writeFileSync(script, 'setTimeout(() => {}, 60_000)')
  const { child } = startForTest(t, process.execPath, [script, ...args], { cwd: pc.ctx.homedir })
  pc.files.set(`/proc/${child.pid}/cmdline`, [process.execPath, script, ...args, ''].join('\0'))
  mkdirSync(dirname(pc.p.engineLock), { recursive: true })
  // With its identity on every system: without one Kovo goes by the time, and this process began at the real one, not at NOON.
  const record = { ...lockRecord(child.pid, NOON), identity: identityOf(child.pid) }
  writeFileSync(pc.p.engineLock, JSON.stringify(record))
  return { pid: child.pid, end: () => rmSync(pc.p.engineLock) }
}

test('a command that waits for the turn says which command has it, since when, and the same advice', async t => {
  const pc = computer(t, { stopMs: 20 * MINUTE })
  const holder = holdTurn(t, pc, ['uninstall', '--purge', 'https://user:secret@host/'])
  // The holder told systemd to stop the engine.
  await pc.ctx.exec('systemctl', ['--user', 'stop', linux.SERVICE_NAME], { timeoutMs: 1 })
  const { sleep } = pc.ctx
  pc.ctx.sleep = async ms => {
    await sleep(ms)
    if (pc.now >= 15 * MINUTE) {
      holder.end()
      pc.ctx.sleep = sleep
    }
  }
  assert.equal((await linux.ensureRunning(pc.ctx)).kind, 'ready')
  const [short, long, late] = labels(pc)
  const who = `waiting for \`kovo uninstall\` (process ${holder.pid}), which has been working on Kovo's Docker since 12:00`
  assert.equal(short, who)
  assert.ok(long.startsWith(`${who}. It is waiting for Kovo's Docker to stop since 12:00`), long)
  assert.ok(!long.includes('force') && late.includes(FORCE), late)
  assert.ok(!labels(pc).join().includes('secret'))
})

test('an uninstall that is interrupted while it waits: the next one goes on, and deletes only after the end', async t => {
  const pc = computer(t, { stopMs: SLOW })
  pc.interruptAt = 2 * MINUTE
  await uninstall(pc)
  assert.equal(pc.state, 'deactivating')
  assert.ok(pc.files.has(pc.p.unit))
  assert.deepEqual(await uninstall(pc), { kind: 'stopped' })
  assert.ok(pc.now >= SLOW && !pc.files.has(pc.p.unit) && !pc.files.has(pc.p.serviceOff))
})

test('another command after an interrupted uninstall waits for the end, then starts the engine, also with the computer', async t => {
  const pc = computer(t, { stopMs: SLOW })
  pc.interruptAt = 2 * MINUTE
  await uninstall(pc)
  assert.equal(pc.link, false)
  assert.equal((await linux.ensureRunning(pc.ctx)).kind, 'ready')
  assert.ok(pc.now >= SLOW)
  assert.deepEqual([pc.state, pc.link], ['active', true])

  // A service that the user turned off stays off.
  Object.assign(pc, { state: 'inactive', link: false })
  assert.equal((await linux.ensureRunning(pc.ctx)).kind, 'ready')
  assert.equal(pc.link, false)
})

test('the stop script that an older Kovo wrote is written again while its engine runs', async t => {
  const pc = computer(t, {})
  pc.files.set(pc.p.labsScript, 'old')
  assert.equal((await linux.ensureRunning(pc.ctx)).kind, 'ready')
  assert.equal(pc.files.get(pc.p.labsScript), labsScript(pc.p))
})
