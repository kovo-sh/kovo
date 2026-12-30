// An engine of Kovo that starts its labs again after a restart, for the tests of a stop during that: the start script runs for real in a
// temp folder, only the docker program is a fake. `vmEngine`: the same in Kovo's VM, where ssh is a shell.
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
import { setTimeout as delay } from 'node:timers/promises'
import { stopLab, stopRunningLabs } from '../../packages/cli/src/lab-stop.mjs'
import { linuxPaths } from '../../packages/cli/src/runtime/linux-host.mjs'
import { labsScript, launchScript } from '../../packages/cli/src/runtime/linux-lab-shutdown.mjs'
import { guestLabsCommand } from '../../packages/cli/src/runtime/linux-vm-shutdown.mjs'
import { vmPaths } from '../../packages/cli/src/runtime/linux-vm.mjs'
import { createContext, defaultRunner } from '../../packages/cli/src/util.mjs'
import { FAKE_DOCKER } from './fake-lab-docker.mjs'
import { startForTest, UNTIL_THE_TEST_ENDS } from './spawn-async.ts'

export const onLinux = {
  skip: process.platform === 'linux' ? false : 'the script runs on Linux only',
}
export const LAB = 'kovo-lab-shop-1a2b'

/**
 * An engine that has just started, with the lab's containers a, b and c to start again. `others`: more of them, by their lab;
 * `installed`: the start script on this computer.
 */
export function engine(t, { lab = LAB, others = {}, installed = labsScript } = {}) {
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
  // A start in the background outlives a killed test, whose `t.after` never runs: the wait for a slow container then ends by itself.
  const docker = `#!/bin/sh
case "$1 $2 $4" in 'ps -aq id='*) echo "\${'$'}{4#id=}"; exit;; esac
if [ "$1" = stop ]; then exit; fi
if [ "$1" = start ]; then
  shift
  code=0
  for id in "$@"; do
    [ ! -e "${dir}/broken-$id" ] || { echo "port is already allocated" >&2; code=1; continue; }
    while [ -e "${dir}/slow-$id" ]; do
      kill -0 ${process.pid} 2>/dev/null || { rm -rf '${dir}'; exit 1; }
      : >'${dir}/waits'; sleep 0.02
    done
    '${dir}/docker.cjs' start "$id"
  done
  exit $code
fi
exec '${dir}/docker.cjs' "$@"
`
  writeFileSync(p.docker, docker, { mode: 0o755 })
  writeFileSync(p.labsScript, installed(p), { mode: 0o755 })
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

/** The same engine, but in Kovo's VM: its list and its script are the guest's, and Kovo reaches them over ssh only. */
export function vmEngine(t, clock = {}) {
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
    ['-e', UNTIL_THE_TEST_ENDS, vm.disk],
    { cwd: pc.dir, stdin: 'pipe' },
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

export const MINUTE = 60_000
// Half a minute past, so the seconds since a launch began leave the minute as it is.
export const NOON = new Date(2026, 11, 28, 12, 0, 30).getTime()

/** A clock on which each wait of Kovo takes twenty times as long; `at(minutes)` runs `then` once that much time has gone. */
export function fastClock() {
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

export const LAUNCH = `[kovo] waiting for Kovo's Docker to start the container ${LAB}-b-1 of the lab ${LAB} since 12:00: it starts the labs again that ran when it stopped, one container at a time`
export const slowLine = command =>
  `${LAUNCH}. That takes longer than usual for one container. To end it by force, run \`${command}\`: that ends Kovo's Docker with every lab in it, and what an app or a database there has not saved by then is lost`
export const DONE = "[kovo] Kovo's Docker is done with that container; going on"
export const FORCE = 'systemctl --user kill --signal=KILL kovo-docker.service kovodocker.slice'

/**
 * The engine as a user service, on the fast clock, while it launches b. Kovo looks at the launch as often as ever, but nothing about
 * one that hangs for hours changes: past the first ten minutes only each twentieth look reads the processes, and the ones between
 * get its answer.
 */
export async function launching(t, options) {
  const time = fastClock()
  const pc = engine(t, options)
  const look = launchScript(pc.p.labsToStart)
  let [looks, answer] = [0, null]
  const runner = async (cmd, args, options) => {
    if (cmd === 'systemctl') return { code: 0, stdout: 'active\n', stderr: '' }
    if (args.join(' ').includes('flock'))
      assert.ok(!options?.timeoutMs, 'the wait for the turn has no limit')
    if (args.at(-1) !== look) return pc.exec(cmd, args, options)
    if (time.minutes() <= 10 || looks++ % 20 === 0) answer = pc.exec(cmd, args, options)
    return answer
  }
  const port = { ...pc.port, sandbox: { ...pc.port.sandbox, runner, ...time.clock } }
  pc.set('slow-b')
  const start = startForTest(t, pc.p.labsScript, ['start'], { cwd: pc.dir, env: pc.env })
  const ended = new Promise(resolve => start.child.once('close', resolve))
  await pc.waits()
  return { pc, port, time, start, ended, stop: () => stopLab(pc.ctx, port, pc.home, LAB) }
}
