// `kovo down` stops a lab for good, also while Kovo's Docker still starts that lab again, and also when one of its containers
// could not start. The stop is the one of `kovo down` and the script is the engine's own; only the docker program is a fake.
// The same for a change of app, `kovo lab down` and an uninstall, and for Kovo's own VM: there the guest's scripts run in a temp
// folder, and ssh is a shell.
// A container that Docker takes long to launch: Kovo waits without a limit, on a clock that runs a thousand times too fast.
// Every step waits for the one before it, by the locks of the scripts and never by a time, so a busy computer changes nothing.
import assert from 'node:assert/strict'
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
import { setTimeout as delay } from 'node:timers/promises'
import { labDown, labDownAll } from '../packages/cli/src/lab-down.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { PROJECT_LABEL } from '../packages/cli/src/lab-network.mjs'
import { stopAndKeepLabs, stopLab, stopRunningLabs } from '../packages/cli/src/lab-stop.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { labsScript } from '../packages/cli/src/runtime/linux-lab-shutdown.mjs'
import { guestLabsCommand } from '../packages/cli/src/runtime/linux-vm-shutdown.mjs'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { stopLeftLabs } from '../packages/cli/src/setup-app.mjs'
import { loadSetupState } from '../packages/cli/src/setup-state.mjs'
import { createContext, defaultRunner } from '../packages/cli/src/util.mjs'
import { FAKE_DOCKER } from './helpers/fake-lab-docker.mjs'
import { startForTest } from './helpers/spawn-async.ts'

const onLinux = { skip: process.platform === 'linux' ? false : 'the script runs on Linux only' }
const LAB = 'kovo-lab-shop-1a2b'

/** An engine that has just started, with the lab's containers a, b and c to start again. `others`: more of them, by their lab. */
function engine(t, { lab = LAB, others = {} } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-down-'))
  const p = linuxPaths(dir, {})
  let list = p.labsToStart
  /** The end of the start under way, also one that nobody here has started: it has this lock until then. */
  const startEnds = () => exec('flock', [`${list}.lock`, 'true'])
  t.after(async () => {
    // A test that failed half-way leaves a start that waits for this, and that writes here until it ends.
    for (const name of readdirSync(dir)) if (name.startsWith('slow-')) rmSync(join(dir, name))
    await startEnds()
    rmSync(dir, { recursive: true, force: true })
  })
  for (const folder of [p.bin, p.run]) mkdirSync(folder, { recursive: true })
  writeFileSync(join(dir, 'docker.cjs'), FAKE_DOCKER, { mode: 0o755 })
  const docker = `#!/bin/sh
if [ "$1 $2" = 'ps -aq' ]; then echo "\${'$'}{4#id=}"; exit; fi
if [ "$1" = stop ]; then exit; fi
if [ "$1" = start ]; then
  shift
  code=0
  for id in "$@"; do
    [ ! -e "${dir}/broken-$id" ] || { echo "port is already allocated" >&2; code=1; continue; }
    while [ -e "${dir}/slow-$id" ]; do : >'${dir}/waits'; sleep 0.02; done
    '${dir}/docker.cjs' start "$id"
  done
  exit $code
fi
exec '${dir}/docker.cjs' "$@"
`
  writeFileSync(p.docker, docker, { mode: 0o755 })
  writeFileSync(p.labsScript, labsScript(p), { mode: 0o755 })
  const file = join(dir, 'containers.json')
  const labOf = { a: lab, b: lab, c: lab, ...others }
  const all = Object.entries(labOf).map(([id, project]) => ({
    id,
    project,
    restart: 'unless-stopped',
    running: false,
    byHand: true,
  }))
  writeFileSync(file, JSON.stringify(all))
  const listed = `${Object.keys(labOf).join('\n')}\n`
  writeFileSync(p.labsToStart, listed)
  const env = { PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: dir, FAKE_DOCKER: dir }
  /** The runner of Kovo itself: the scripts of a stop talk with it. */
  const exec = (cmd, args, options) => defaultRunner(cmd, args, { ...options, cwd: dir, env })
  const until = async isSo => {
    while (!(await isSo())) await delay(10, undefined, { signal: t.signal })
  }
  const mark = name => join(dir, name)
  const port = {
    docker: args => exec(p.docker, args),
    compose: args => exec(p.docker, ['compose', ...args]),
    sandbox: createContext({ homedir: dir, env, runner: exec }),
  }
  const ctx = { now: () => Date.now(), sleep: ms => delay(ms), log: () => {} }
  const containers = () => JSON.parse(readFileSync(file, 'utf8'))
  return {
    ...{ dir, p, port, ctx, exec, env, listed, containers, home: join(dir, '.kovo') },
    ...{ until, startEnds },
    /** The list is another file, as in the VM. */
    listIs: file => (list = file),
    save: rows => writeFileSync(file, JSON.stringify(rows)),
    toStart: () => (existsSync(list) ? readFileSync(list, 'utf8').trim().split('\n') : []),
    set: name => writeFileSync(mark(name), ''),
    clear: name => rmSync(mark(name)),
    script: verb => exec(p.labsScript, [verb]),
    down: () => stopRunningLabs(ctx, port, join(dir, '.kovo'), true),
    /** Docker launches a slow container. */
    waits: () => until(() => existsSync(mark('waits'))),
    /** While it does: a stop is in the queue, and so has the turn next. */
    stopQueues: () =>
      until(async () => (await exec('flock', ['-n', `${list}.queue`, 'true'])).code !== 0),
    running: () =>
      containers()
        .filter(c => c.running)
        .map(c => c.id),
  }
}

test(
  'control: a lab that kovo down stopped stays stopped over the next stop and start of Docker',
  onLinux,
  async t => {
    const pc = engine(t)
    await pc.script('start')
    assert.deepEqual(pc.running(), ['a', 'b', 'c'])
    assert.equal((await pc.down()).labs[0]?.stop.kind, 'stopped')
    await pc.script('stop')
    await pc.script('start')
    assert.deepEqual(pc.running(), [])
  },
)

test('a container that could not start does not come back after kovo down', onLinux, async t => {
  const pc = engine(t)
  pc.set('broken-b')
  await pc.script('start')
  assert.deepEqual(pc.running(), ['a', 'c'])
  assert.equal((await pc.down()).labs[0]?.stop.kind, 'stopped')
  pc.clear('broken-b')
  await pc.script('stop')
  await pc.script('start')
  assert.deepEqual(pc.running(), [])
})

test(
  'kovo down while Docker still starts the lab: nothing of it runs afterwards',
  onLinux,
  async t => {
    const pc = engine(t)
    pc.set('slow-b')
    const start = pc.script('start')
    await pc.waits()
    const down = pc.down()
    await pc.stopQueues()
    pc.clear('slow-b')
    assert.equal((await down).labs[0]?.stop.kind, 'stopped')
    await start
    assert.deepEqual(pc.running(), [])
  },
)

/** `stop` comes while b is starting. When it is done, the start goes on to its end, and Docker stops and starts once more. */
async function duringStart(pc, stop) {
  pc.set('slow-b')
  const start = pc.script('start')
  await pc.waits()
  const stopping = stop()
  await pc.stopQueues()
  pc.clear('slow-b')
  const answer = await stopping
  assert.deepEqual(pc.running(), [], 'it runs no more when Kovo says so')
  await start
  await pc.script('stop')
  await pc.script('start')
  assert.deepEqual(pc.running(), [])
  return answer
}

test(
  'a change of app during the start stops the lab of the app before, for good',
  onLinux,
  async t => {
    const path = join(tmpdir(), 'shop')
    const pc = engine(t, { lab: labProjectName(path) })
    const said = []
    const deps = { stopLab, labEngine: () => pc.port }
    const state = { ...loadSetupState(pc.home, pc.ctx.now()), leftLabs: [path] }
    const next = await duringStart(pc, () =>
      stopLeftLabs(pc.ctx, pc.home, state, deps, text => said.push(text)),
    )
    assert.deepEqual(next.leftLabs ?? [], [])
    assert.deepEqual(said, [`The lab of ${path} is stopped, and its data was kept.`])
  },
)

test(
  'an uninstall that keeps the labs, during the start, stops them for good',
  onLinux,
  async t => {
    const pc = engine(t)
    const docker = async args =>
      args[0] === 'volume' ? { code: 0, stdout: '', stderr: '' } : pc.port.docker(args)
    const kept = await duringStart(pc, () =>
      stopAndKeepLabs(pc.ctx, { ...pc.port, docker }, pc.home, () => true),
    )
    assert.deepEqual(kept.labs, [{ project: LAB, repo: null, stop: { kind: 'stopped' } }])
  },
)

for (const [what, remove] of [
  ['kovo lab down', (engine, home) => labDown(engine, home, LAB, 'keep')],
  ['an uninstall with --purge', async (engine, home) => (await labDownAll(engine, home))[0]],
])
  test(
    `${what} during the start removes the lab once no container of it is starting`,
    onLinux,
    async t => {
      const pc = engine(t)
      const removing = []
      const docker = async args => {
        const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
        if (args[0] === 'rm') {
          removing.push(pc.running(), pc.toStart())
          pc.save(pc.containers().filter(c => !args.includes(c.id)))
        }
        if (args[0] === 'ps' && args[1] !== '-aq') return pc.port.docker(args)
        // The lab has only containers: no network, volume, port relay or builder.
        const ofLab = args[0] === 'ps' && args.at(-1) === `label=${PROJECT_LABEL}=${LAB}`
        return ok(
          ofLab
            ? pc
                .containers()
                .map(c => c.id)
                .join('\n')
            : '',
        )
      }
      const result = await duringStart(pc, () =>
        remove({ ...pc.port, docker, kovoProject: 'kovo' }, pc.home),
      )
      assert.deepEqual(result, { kind: 'down', project: LAB, removed: ['3 container(s)'] })
      assert.deepEqual(removing, [['a', 'b'], []])
    },
  )

test(
  'kovo down finds a lab of which nothing runs yet, and the start goes on with a lab that nobody stopped',
  onLinux,
  async t => {
    const other = 'kovo-lab-blog-3c4d'
    const pc = engine(t, { others: { x: other, y: other } })
    pc.set('slow-a')
    const start = pc.script('start')
    await pc.waits()
    const stop = stopLab(pc.ctx, pc.port, pc.home, LAB)
    pc.set('slow-x')
    await pc.stopQueues()
    pc.clear('slow-a')
    assert.deepEqual(await stop, { kind: 'stopped' })
    assert.deepEqual(pc.toStart(), ['x', 'y'])
    pc.clear('slow-x')
    await start
    assert.deepEqual(pc.running(), ['x', 'y'], 'the other lab is whole')

    const none = engine(t)
    for (const id of ['a', 'b', 'c']) none.set(`broken-${id}`)
    await none.script('start')
    assert.deepEqual(
      (await none.down()).labs.map(({ name, stop }) => [name, stop.kind]),
      [[LAB, 'stopped']],
    )
    assert.deepEqual(none.toStart(), [])
  },
)

test(
  'a lab that Kovo cannot take off the list is not reported as stopped, but what runs of it stops',
  onLinux,
  async t => {
    const pc = engine(t)
    pc.set('broken-b')
    await pc.script('start')
    const runner = async () => ({ code: 1, stdout: '', stderr: 'No space left on device\n' })
    const sandbox = { ...pc.port.sandbox, runner }
    // KOVO_HOME can be another folder than the one with the engine's files.
    const stop = await stopLab(pc.ctx, { ...pc.port, sandbox }, join(pc.dir, 'elsewhere'), LAB)
    assert.deepEqual(stop, {
      kind: 'failed',
      reason: "Kovo's Docker may start it again: No space left on device",
    })
    assert.deepEqual([pc.running(), pc.toStart()], [[], ['b']])
  },
)

test(
  'an engine that does not say where its files are stops no lab: Kovo never guesses the usual folder',
  onLinux,
  async t => {
    const pc = engine(t)
    const { sandbox: _none, ...port } = pc.port
    for (const end of [
      () => stopLab(pc.ctx, port, pc.home, LAB),
      () => stopRunningLabs(pc.ctx, port, pc.home, true),
      () => labDown(port, pc.home, LAB, 'keep'),
    ])
      await assert.rejects(end(), TypeError, String(end))
    assert.deepEqual(pc.toStart(), ['a', 'b', 'c'])
    assert.equal(pc.containers().length, 3)
  },
)

/** The same engine, but in Kovo's VM: its list and its script are the guest's, and Kovo reaches them over ssh only. */
function vmEngine(t, clock = {}) {
  const pc = engine(t)
  rmSync(pc.p.labsToStart)
  const guest = join(pc.dir, 'guest')
  mkdirSync(guest)
  const labsToStart = join(guest, 'labs-to-start')
  writeFileSync(labsToStart, pc.listed)
  pc.listIs(labsToStart)
  for (const openrc of ['rc-update', 'rc-service'])
    writeFileSync(join(pc.p.bin, openrc), '#!/bin/sh\n', { mode: 0o755 })
  const inGuest = text =>
    text
      .replaceAll('/usr/local/sbin', guest)
      .replaceAll('/var/lib/kovo', guest)
      .replaceAll('/run/kovo-', `${guest}/run-`)
      .replaceAll('/etc/init.d/', `${guest}/init-`)
  const vm = vmPaths(pc.dir)
  mkdirSync(vm.vm, { recursive: true })
  const { child } = startForTest(
    t,
    process.execPath,
    ['-e', 'setInterval(() => {}, 1000)', vm.disk],
    { cwd: pc.dir },
  )
  writeFileSync(vm.pidfile, `${child.pid}\n`)
  writeFileSync(vm.runState, JSON.stringify({ sshPort: 2222, accel: 'kvm', forwards: [] }))
  /** `drops`: the connection of a take-off breaks once it is made. */
  const world = { answers: true, drops: false, pid: child.pid }
  const inside = (command, options) => {
    const script = /^echo (\S+) \| base64 -d \| sh$/.exec(command)?.[1]
    const text = inGuest(script === undefined ? command : Buffer.from(script, 'base64').toString())
    return pc.exec('/usr/bin/env', [`PATH=${pc.p.bin}:/usr/bin:/bin`, 'sh', '-c', text], options)
  }
  const runner = async (cmd, args, options) => {
    if (cmd !== 'ssh') return pc.exec(cmd, args, options)
    if (world.drops && args.at(-1).includes('flock'))
      return { code: 255, stdout: '', stderr: 'client_loop: send disconnect: Broken pipe\n' }
    return world.answers
      ? inside(args.at(-1), options)
      : { code: 255, stdout: '', stderr: 'Connection refused\n' }
  }
  const port = { ...pc.port, sandbox: { ...pc.port.sandbox, runner, ...clock } }
  return {
    ...{ ...pc, port, world, guest },
    down: () => stopRunningLabs(pc.ctx, port, pc.home, true),
    connect: () => inside(guestLabsCommand()),
    script: verb =>
      pc.exec('/usr/bin/env', [`PATH=${pc.p.bin}:/usr/bin:/bin`, join(guest, 'kovo-labs'), verb]),
  }
}

test(
  'in the VM: kovo down while the guest still starts the lab, and nothing of it runs afterwards',
  onLinux,
  async t => {
    const pc = vmEngine(t)
    pc.set('slow-b')
    assert.equal((await pc.connect()).code, 0)
    await pc.waits()
    const down = pc.down()
    await pc.stopQueues()
    pc.clear('slow-b')
    assert.equal((await down).labs[0]?.stop.kind, 'stopped')
    assert.deepEqual([pc.running(), pc.toStart()], [[], []])
    // The stop waits for the end of the start.
    await pc.script('stop')
    await pc.script('start')
    assert.deepEqual(pc.running(), [])
  },
)

test(
  'in the VM: a container that could not start does not come back after kovo down',
  onLinux,
  async t => {
    const pc = vmEngine(t)
    pc.set('broken-b')
    await pc.connect()
    await pc.until(() => pc.toStart().join() === 'b')
    await pc.startEnds()
    assert.equal((await pc.down()).labs[0]?.stop.kind, 'stopped')
    pc.clear('broken-b')
    await pc.script('stop')
    await pc.script('start')
    assert.deepEqual(pc.running(), [])
  },
)

test(
  'in the VM: a guest that cannot be asked is a failure, and a VM that does not run is not asked',
  onLinux,
  async t => {
    const pc = vmEngine(t)
    pc.world.answers = false
    assert.deepEqual(await pc.down(), { kind: 'failed', reason: 'Connection refused' })
    rmSync(vmPaths(pc.dir).pidfile)
    assert.deepEqual(await pc.down(), { kind: 'done', labs: [] })
  },
)

const MINUTE = 60_000
// Half a minute past, so the seconds since a launch began leave the minute as it is.
const NOON = new Date(2026, 11, 28, 12, 0, 30).getTime()

/** A clock on which each wait of Kovo takes twenty times as long; `at(minutes)` runs `then` once that much time has gone. */
function fastClock() {
  const [said, due] = [[], []]
  let now = NOON
  const sleep = async ms => {
    now += 20 * ms
    for (const one of due.splice(0)) {
      if (now - NOON < one.minutes * MINUTE) due.push(one)
      else await one.then()
    }
  }
  const at = (minutes, then) => due.push({ minutes, then })
  return {
    said,
    at,
    minutes: () => (now - NOON) / MINUTE,
    clock: { now: () => now, sleep, err: line => said.push(line) },
  }
}

const LAUNCH = `[kovo] waiting for Kovo's Docker to start the container ${LAB}-b-1 of the lab ${LAB} since 12:00: it starts the labs again that ran when it stopped, one container at a time`
const slowLine = command =>
  `${LAUNCH}. That takes longer than usual for one container. To end it by force, run \`${command}\`: that ends Kovo's Docker with every lab in it, and what an app or a database there has not saved by then is lost`
const DONE = "[kovo] Kovo's Docker is done with that container; going on"
const FORCE = 'systemctl --user kill --signal=KILL kovo-docker.service kovodocker.slice'

/** The engine as a user service, on the fast clock, while it launches b. */
async function launching(t) {
  const time = fastClock()
  const pc = engine(t)
  const runner = async (cmd, args, options) => {
    if (cmd === 'systemctl') return { code: 0, stdout: 'active\n', stderr: '' }
    if (args.join(' ').includes('flock'))
      assert.ok(!options?.timeoutMs, 'the wait for the turn has no limit')
    return pc.exec(cmd, args, options)
  }
  const port = { ...pc.port, sandbox: { ...pc.port.sandbox, runner, ...time.clock } }
  pc.set('slow-b')
  const start = startForTest(t, pc.p.labsScript, ['start'], { cwd: pc.dir, env: pc.env })
  const ended = new Promise(resolve => start.child.once('close', resolve))
  await pc.waits()
  return { pc, port, time, start, ended, stop: () => stopLab(pc.ctx, port, pc.home, LAB) }
}

test(
  'a launch of ten minutes that ends: kovo down waits for it, says so, and nothing comes back',
  onLinux,
  async t => {
    const { pc, time, ended, stop } = await launching(t)
    time.at(10, async () => {
      await pc.stopQueues()
      pc.clear('slow-b')
    })
    assert.deepEqual(await stop(), { kind: 'stopped' })
    assert.ok(time.minutes() >= 10)
    assert.deepEqual(time.said, [LAUNCH, slowLine(FORCE), DONE])
    await ended
    assert.deepEqual([pc.running(), pc.toStart()], [[], []])
  },
)

test(
  'a launch that never ends: Kovo waits on and names the command, and once that has ended it goes on',
  onLinux,
  async t => {
    const { pc, time, start, stop } = await launching(t)
    let still = null
    time.at(180, () => {
      still = pc.toStart()
      // What the command does to the start script and the docker program under it. Neither gives the turn back.
      process.kill(-start.child.pid, 'SIGKILL')
    })
    assert.deepEqual(await stop(), { kind: 'stopped' })
    assert.ok(time.minutes() >= 180)
    assert.deepEqual(still, ['b', 'c'], 'the lab is whole on the list as long as Kovo waits')
    assert.deepEqual(time.said, [LAUNCH, slowLine(FORCE), DONE])
    assert.deepEqual([pc.running(), pc.toStart()], [[], []])
    pc.clear('slow-b')
    await pc.script('start')
    assert.deepEqual(pc.running(), [])
  },
)

test('what a start that has gone left does not make the next stop wait', onLinux, async t => {
  const { pc, time, start, ended, stop } = await launching(t)
  process.kill(-start.child.pid, 'SIGKILL')
  await ended
  assert.deepEqual(await stop(), { kind: 'stopped' })
  assert.deepEqual([time.said, pc.toStart()], [[], []])
})

test(
  'what a start that has gone left is never told as a launch that takes long, however long the turn takes to come',
  onLinux,
  async t => {
    const { pc, time, start, ended, stop } = await launching(t)
    process.kill(-start.child.pid, 'SIGKILL')
    await ended
    // Another stop has the turn meanwhile.
    pc.set('held')
    const turn = `${pc.p.labsToStart}.turn`
    const wait = `: >${pc.dir}/has-turn; while [ -e ${pc.dir}/held ]; do sleep 0.02; done`
    const other = pc.exec('flock', [turn, 'sh', '-c', wait])
    await pc.until(() => existsSync(join(pc.dir, 'has-turn')))
    time.at(10, () => pc.clear('held'))
    assert.deepEqual(await stop(), { kind: 'stopped' })
    await other
    assert.ok(time.minutes() >= 10)
    assert.deepEqual([time.said, pc.toStart()], [[], []])
  },
)

/** ssh as a program of its own, which lives on when Kovo is killed: its guest is the temp folder. */
const sshTo = guest => `#!/bin/sh
for command; do :; done
sh -c "$(echo "$command" | sed 's#/var/lib/kovo#${guest}#g')"
`

for (const where of ["Kovo's Docker", "Kovo's VM"])
  test(
    `a stop in ${where} whose Kovo is killed while it waits changes nothing: the lab stays on the list, and starts`,
    onLinux,
    async t => {
      const pc = where === "Kovo's VM" ? vmEngine(t) : engine(t)
      pc.set('slow-b')
      const starting = pc.guest === undefined ? pc.script('start') : pc.connect()
      await pc.waits()
      const programs = join(pc.dir, 'programs')
      mkdirSync(programs)
      writeFileSync(join(programs, 'ssh'), sshTo(pc.guest), { mode: 0o755 })
      const source = name =>
        JSON.stringify(new URL(`../packages/cli/src/${name}.mjs`, import.meta.url))
      const script = `const { takeOffStartList } = await import(${source('lab-start-list')})
const { createContext } = await import(${source('util')})
const { spawnSync } = await import('node:child_process')
const [dir, docker, lab] = process.argv.slice(1)
const engine = { docker: async args => {
  const { status, stdout, stderr } = spawnSync(docker, args, { encoding: 'utf8' })
  return { code: status, stdout, stderr }
}, sandbox: createContext({ homedir: dir }) }
await takeOffStartList(engine, lab)`
      const args = ['--input-type=module', '-e', script, pc.dir, pc.p.docker, LAB]
      const kovo = startForTest(t, process.execPath, args, {
        cwd: pc.dir,
        env: { ...pc.env, PATH: `${programs}:${pc.env.PATH}` },
      })
      await pc.until(() => kovo.output().includes('waiting for'))
      assert.match(kovo.output(), /waiting for Kovo's Docker to start the container/)
      // Only Kovo itself: the shell that waits for the turn outlives it, and so does ssh.
      const gone = new Promise(resolve => kovo.child.once('exit', resolve))
      kovo.child.kill('SIGKILL')
      await gone
      assert.deepEqual(pc.toStart(), ['b', 'c'])
      pc.clear('slow-b')
      await starting
      await pc.startEnds()
      assert.deepEqual(pc.running(), ['a', 'b', 'c'])
    },
  )

test(
  'in the VM: a slow launch is waited for, and a guest that is silent meanwhile is named',
  onLinux,
  async t => {
    const time = fastClock()
    const pc = vmEngine(t, time.clock)
    pc.set('slow-b')
    await pc.connect()
    await pc.waits()
    time.at(5, () => (pc.world.answers = false))
    time.at(8, () => (pc.world.answers = true))
    time.at(10, async () => {
      await pc.stopQueues()
      pc.clear('slow-b')
    })
    assert.equal((await pc.down()).labs[0]?.stop.kind, 'stopped')
    const slow = slowLine(`kill -KILL ${pc.world.pid}`)
    const silent = slow.replace(
      'one container at a time',
      'one container at a time, but it does not answer',
    )
    assert.deepEqual(time.said, [LAUNCH, slow, silent, slow, DONE])
    assert.deepEqual([pc.running(), pc.toStart()], [[], []])
  },
)

test(
  'in the VM: a connection that is lost is a failure with that reason, and no slow launch',
  onLinux,
  async t => {
    const time = fastClock()
    const pc = vmEngine(t, time.clock)
    pc.set('slow-b')
    await pc.connect()
    await pc.waits()
    pc.world.drops = true
    const { labs } = await pc.down()
    assert.deepEqual(labs[0]?.stop, {
      kind: 'failed',
      reason:
        "Kovo's Docker may start it again: Kovo lost the connection to its VM: client_loop: send disconnect: Broken pipe",
    })
    assert.deepEqual([time.said, pc.toStart()], [[], ['b', 'c']])
    pc.clear('slow-b')
    await pc.startEnds()
  },
)
