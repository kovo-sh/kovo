// `kovo down` stops a lab for good, also while Kovo's Docker still starts that lab again, and also when one of its containers
// could not start. The stop is the one of `kovo down` and the script is the engine's own; only the docker program is a fake.
// The same for a change of app, `kovo lab down` and an uninstall, and for Kovo's own VM: there the guest's scripts run in a temp
// folder, and ssh is a shell.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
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
import { FAKE_DOCKER } from './helpers/fake-lab-docker.mjs'
import { spawnAsync, startForTest } from './helpers/spawn-async.ts'

const onLinux = { skip: process.platform === 'linux' ? false : 'the script runs on Linux only' }
const LAB = 'kovo-lab-shop-1a2b'

/** An engine that has just started, with the lab's containers a, b and c to start again. `others`: more of them, by their lab. */
function engine(t, { lab = LAB, others = {} } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-down-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const p = linuxPaths(dir, {})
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
  const list = `${Object.keys(labOf).join('\n')}\n`
  writeFileSync(p.labsToStart, list)
  const env = { PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: dir, FAKE_DOCKER: dir }
  const exec = async (cmd, args) => {
    const { status, stdout, stderr } = await spawnAsync(t, cmd, args, {
      cwd: dir,
      env,
      signal: t.signal,
    })
    return { code: status ?? 1, stdout, stderr }
  }
  const mark = name => join(dir, name)
  const port = {
    docker: args => exec(p.docker, args),
    compose: args => exec(p.docker, ['compose', ...args]),
  }
  const ctx = { now: () => Date.now(), sleep: ms => delay(ms), log: () => {} }
  const containers = () => JSON.parse(readFileSync(file, 'utf8'))
  return {
    ...{ dir, p, port, ctx, exec, env, list, containers, home: join(dir, '.kovo') },
    save: rows => writeFileSync(file, JSON.stringify(rows)),
    toStart: () =>
      existsSync(p.labsToStart) ? readFileSync(p.labsToStart, 'utf8').trim().split('\n') : [],
    set: name => writeFileSync(mark(name), ''),
    clear: name => rmSync(mark(name)),
    script: verb => exec(p.labsScript, [verb]),
    down: () => stopRunningLabs(ctx, port, join(dir, '.kovo'), true),
    async waits() {
      for (let i = 0; i < 500 && !existsSync(mark('waits')); i++) await delay(10)
      assert.ok(existsSync(mark('waits')))
    },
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
    await delay(300)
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
  await delay(300)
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
    await delay(300)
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
    const sandbox = { homedir: pc.dir, runner, env: pc.env }
    // KOVO_HOME can be another folder than the one with the engine's files.
    const stop = await stopLab(pc.ctx, { ...pc.port, sandbox }, join(pc.dir, 'elsewhere'), LAB)
    assert.deepEqual(stop, {
      kind: 'failed',
      reason: "Kovo's Docker may start it again: No space left on device",
    })
    assert.deepEqual([pc.running(), pc.toStart()], [[], ['b']])
  },
)

/** The same engine, but in Kovo's VM: its list and its script are the guest's, and Kovo reaches them over ssh only. */
function vmEngine(t) {
  const pc = engine(t)
  rmSync(pc.p.labsToStart)
  const guest = join(pc.dir, 'guest')
  mkdirSync(guest)
  const labsToStart = join(guest, 'labs-to-start')
  writeFileSync(labsToStart, pc.list)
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
  const world = { answers: true }
  const inside = command => {
    const script = /^echo (\S+) \| base64 -d \| sh$/.exec(command)?.[1]
    const text = inGuest(script === undefined ? command : Buffer.from(script, 'base64').toString())
    return pc.exec('/usr/bin/env', [`PATH=${pc.p.bin}:/usr/bin:/bin`, 'sh', '-c', text])
  }
  const runner = async (cmd, args) => {
    assert.equal(cmd, 'ssh')
    return world.answers
      ? inside(args.at(-1))
      : { code: 255, stdout: '', stderr: 'Connection refused\n' }
  }
  const port = { ...pc.port, sandbox: { homedir: pc.dir, runner, env: pc.env } }
  return {
    ...{ ...pc, port, world },
    toStart: () =>
      existsSync(labsToStart) ? readFileSync(labsToStart, 'utf8').trim().split('\n') : [],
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
    await delay(300)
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
    for (let i = 0; i < 500 && pc.toStart().length > 1; i++) await delay(10)
    assert.deepEqual(pc.toStart(), ['b'])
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
