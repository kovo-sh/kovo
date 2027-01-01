// @linux-only: the cases of a Linux computer run Kovo's real Linux host code, which reads /proc
// `kovo down` frees the memory: once Kovo and every lab have stopped, the machine that Kovo's own Docker runs in stops too, on Linux
// with KVM, on a Mac and on Windows alike. It stays on while something runs in it that is not Kovo's. Afterwards no command calls
// the stopped machine a fault, and none that only looks starts it; the next start of Kovo does.
// The real CLI and the real runtimes over temp homes. Every command is a fake: no VM, Colima, WSL, Docker, systemd or network. Kovo's
// VM on Linux is a small Node process that answers on QEMU's socket (`helpers/kovo-machines.mjs`).
import assert from 'node:assert/strict'
import { mkdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { publishJob } from '../packages/cli/src/background-job.mjs'
import { runningLabJobs } from '../packages/cli/src/lab-stop.mjs'
import {
  initialSetupState,
  loadSetupState,
  saveSetupState,
} from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack } from '../packages/cli/src/stack-fingerprint.mjs'
import { materializeStack, stackPaths } from '../packages/cli/src/stack.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { dockerIn, failed, ok, PROJECT, put, SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { atWork } from './helpers/lab-jobs.mjs'

/** Words that would call the stopped machine a fault. */
const FAULT = /not work|broken|crash|does not answer|Is the stack running|after a restart|damaged/i

for (const [system, { make, machine, skip }] of Object.entries(SYSTEMS)) {
  const ready = async t => {
    const pc = make(t)
    await pc.world.ready?.()
    return pc
  }

  test(
    `${system}: kovo down stops the machine last, says so, and kovo up starts it again`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      const down = await cli('down')
      assert.equal(down.code, 0, down.said)
      const own = system === 'Windows' ? ['its Docker stopped'] : []
      assert.deepEqual(world.did, [
        'Kovo stopped',
        'the lab stopped',
        ...own,
        'the machine stopped',
      ])
      assert.equal(world.on, false)
      assert.ok(down.said.includes(`Stopped ${machine} too: `), down.said)
      assert.match(down.said, /The next start of Kovo takes a little longer/)

      world.did.length = 0
      const up = await cli('up', '--no-wait')
      assert.equal(up.code, 0, up.said)
      assert.deepEqual(world.did, ['the machine started', 'Kovo started'])
      assert.ok(up.said.includes(`Starting ${machine}, which \`kovo down\` stopped`), up.said)

      // Once more: nothing of the first time is left.
      world.did.length = 0
      assert.equal((await cli('down')).code, 0)
      assert.equal(world.did.at(-1), 'the machine stopped')
    },
  )

  test(
    `${system}: no command calls the stopped machine a fault, and none that only looks starts it`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      assert.equal((await cli('down')).code, 0)
      const off = `Kovo is off since \`kovo down\`, and so is ${machine}`
      for (const [args, code] of [
        [['down'], 0],
        [['down', '--json'], 0],
        [['status', '--json'], 0],
        [['status', '--url', 'http://127.0.0.1:8000', '--json'], 1],
        [['doctor'], 0],
        [['doctor', '--json'], 0],
        [['logs'], 0],
        [['logs', '--json'], 0],
        [['login', '--json'], 1],
      ]) {
        const answer = await cli(...args)
        const what = `kovo ${args.join(' ')}: ${answer.said}`
        assert.equal(world.on, false, what)
        assert.equal(answer.code, code, what)
        assert.ok(answer.said.includes(off), what)
        assert.doesNotMatch(answer.said, FAULT, what)
      }
      const doctor = (await cli('doctor', '--json')).envelope
      assert.equal(doctor.status, 'ok')
      assert.deepEqual(doctor.remediation, [])
    },
  )

  test(
    `${system}: with the machine off, kovo doctor says what it did not check, and calls none of it passed`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      assert.equal((await cli('down')).code, 0)
      world.calls.length = 0
      const { code, envelope } = await cli('doctor', '--json')
      assert.deepEqual([code, envelope.data.ok], [0, true])
      const unchecked = envelope.data.checks.filter(c => c.detail === 'not checked: Kovo is off')
      const asked = [
        'docker',
        'docker-api',
        'compose',
        'buildx',
        'health',
        'isolation',
        'scan-worker',
      ]
      for (const id of asked) {
        const row = unchecked.find(c => c.id === id)
        assert.equal(row?.status, 'WARN', id)
      }
      assert.equal(unchecked.find(c => c.id === 'docker').required, true)
      // What passed was looked at.
      const passed = envelope.data.checks.filter(c => c.status === 'PASS').map(c => c.id)
      assert.deepEqual(passed.sort(), ['local-lab', 'node', 'stack-files'])
      assert.ok(!world.calls.some(call => /\bdocker\b.* info\b/.test(call)), world.calls.join('\n'))
      assert.doesNotMatch(envelope.data.message, /all required checks passed/)
      assert.match(envelope.data.message, /What needs Kovo on was not checked/)

      const { said } = await cli('doctor')
      assert.match(said, /WARN +Docker CLI & daemon +not checked: Kovo is off/)
      assert.doesNotMatch(said, /all required checks passed/)
    },
  )

  test(
    `${system}: something that is not Kovo's keeps the machine on, by name, until it has ended`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      world.containers.set('my-registry', { [PROJECT]: 'mine' })
      const down = await cli('down', '--json')
      assert.equal(down.code, 0, down.said)
      assert.equal(world.on, true)
      assert.deepEqual(world.did, ['Kovo stopped', 'the lab stopped'])
      assert.match(
        down.envelope.data.message,
        /still runs and uses memory, because something that is not Kovo's runs in it: my-registry\. Once that has ended, run `kovo down` again\./,
      )
      // It is on, so nobody says that it is off.
      assert.doesNotMatch((await cli('logs', '--json')).said, /is off since/)

      world.containers.delete('my-registry')
      assert.equal((await cli('down')).code, 0)
      assert.equal(world.on, false)
    },
  )

  test(
    `${system}: what a stopped scan left behind does not keep the machine on`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      world.containers.set('worker-1', { 'dev.kovo.run': 'r-1', 'kovo.owner_pid': '7' })
      assert.equal((await cli('down')).code, 0)
      assert.equal(world.on, false)
    },
  )

  test(
    `${system}: a machine that does not stop is an error that says what it costs, and the next try works`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      world.stops = 'refuses'
      const down = await cli('down', '--json')
      assert.equal(down.code, 1, down.said)
      assert.equal(down.envelope.status, 'error')
      const { message } = down.envelope.data
      assert.ok(
        message.includes(
          `Kovo and the labs were stopped, but ${machine} still runs and uses memory: `,
        ),
        message,
      )
      assert.doesNotMatch(message, /its memory is free|gives its memory back/)
      assert.match(down.envelope.remediation[0].message, /Run `kovo down` again/)

      world.stops = true
      const again = await cli('down')
      assert.equal(again.code, 0, again.said)
      assert.equal(world.on, false)
    },
  )

  test(
    `${system}: a lab that does not stop, a silent Docker and a Kovo job at work leave the machine on`,
    { skip },
    async t => {
      const busy = await ready(t)
      const job = { schema: 'kovo.job/v1', pid: process.pid, identity: null, startedAt: Date.now() }
      const progress = { label: 'starting', step: 0, total: null }
      publishJob(busy.home, 'start', { ...job, task: { kind: 'start' }, kind: 'running', progress })
      const during = await busy.cli('down')
      assert.equal(during.code, 0, during.said)
      assert.match(during.said, /another Kovo command works in it/)
      assert.equal(busy.world.on, true)

      const silent = await ready(t)
      silent.world.silent = true
      assert.equal((await silent.cli('down')).code, 1)
      assert.equal(silent.world.on, true)
    },
  )
}

/** Another Kovo home on the user's own Docker, which runs while Kovo's machine is off. */
function homeOnSystemDocker({ homedir, world }) {
  const home = join(homedir, 'other-kovo')
  mkdirSync(home)
  materializeStack(home, { now: Date.now })
  world.system = { containers: new Map([['kovo-kovo-1', { [PROJECT]: 'kovo' }]]), did: [] }
  return home
}

for (const [system, { make, skip }] of Object.entries(SYSTEMS)) {
  if (system === 'Windows') continue // Kovo there has one Docker for every home.
  test(
    `${system}: with the machine off, kovo down --dir stops a stack that runs on the system's Docker`,
    { skip },
    async t => {
      const pc = make(t)
      await pc.world.ready?.()
      const { cli, world } = pc
      assert.equal((await cli('down')).code, 0)
      const other = homeOnSystemDocker(pc)
      for (const command of ['logs', 'login', 'doctor', 'status']) {
        const answer = await cli(command, '--dir', other, '--json')
        assert.doesNotMatch(answer.said, /is off since/, command)
      }
      const down = await cli('down', '--dir', other, '--json')
      assert.equal(down.code, 0, down.said)
      assert.doesNotMatch(down.said, /nothing to stop/)
      assert.deepEqual(world.system.did, ['Kovo stopped'])
      assert.equal(world.on, false, 'the machine stays off')
      // The home whose stack is in the machine is still off.
      assert.match((await cli('down')).said, /nothing to stop/)
    },
  )
}

for (const [system, { make, skip }] of Object.entries(SYSTEMS)) {
  if (system === 'Windows') continue // Kovo there has one Docker for every home.
  test(
    `${system}: with the machine off, kovo doctor --dir finds that the other home's Docker is broken`,
    { skip },
    async t => {
      const pc = make(t)
      await pc.world.ready?.()
      assert.equal((await pc.cli('down')).code, 0)
      const other = homeOnSystemDocker(pc)
      pc.world.system.broken = true
      const doctor = await pc.cli('doctor', '--dir', other, '--json')
      assert.equal(doctor.code, 1, doctor.said)
      const docker = doctor.envelope.data.checks.find(c => c.id === 'docker')
      assert.deepEqual([docker.required, docker.status], [true, 'FAIL'], doctor.said)
      assert.doesNotMatch(doctor.said, /is off since|Kovo is off/)
      // The home whose stack was in the machine is off, not broken.
      const own = await pc.cli('doctor', '--json')
      assert.equal(own.code, 0, own.said)
      assert.match(own.envelope.data.message, /is off since/)
      assert.equal(pc.world.on, false)
    },
  )
}

test(
  'Linux: with the machine off, a home set up on native Docker is not called off',
  { skip: SYSTEMS.Linux.skip },
  async t => {
    const pc = SYSTEMS.Linux.make(t)
    await pc.world.ready()
    assert.equal((await pc.cli('down')).code, 0)
    const other = homeOnSystemDocker(pc)
    const runtime = { setting: 'native', engine: 'native' }
    saveSetupState(other, { ...initialSetupState(0), runtime })
    const answer = await pc.cliIn({ KOVO_HOME: other }, 'logs', '--json')
    assert.doesNotMatch(answer.said, /is off since/)
    assert.equal(pc.world.on, false)
  },
)

test("a Docker without a machine of Kovo's own runs on after kovo down", async t => {
  const h = harness(t)
  put(stackPaths(h.home).compose, 'services: {}\n')
  const calls = []
  const runner = async (cmd, args) => {
    calls.push([cmd, ...args].join(' '))
    return ok()
  }
  const down = await h.cli(['down'], { runner })
  assert.equal(down.code, 0, down.stderr)
  assert.doesNotMatch(down.stderr, /machine|distro/)
  assert.ok(
    calls.every(call => /^docker /.test(call)),
    calls.join('\n'),
  )
})

test('kovo lab boot after kovo down starts Kovo with its machine first, once', async t => {
  const h = harness(t)
  const started = []
  const setup = {
    enableLocalLab: async () => {
      started.push('Kovo')
      rmSync(join(h.home, 'run', 'machine.stopped-by-down'))
      return { kind: 'enabled' }
    },
  }
  const ready = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'], { setup })
  assert.equal(ready.code, 0, ready.stdout)
  assert.deepEqual(started, [], 'control: Kovo runs')
  put(join(h.home, 'run', 'machine.stopped-by-down'))
  for (let i = 0; i < 2; i++) {
    const boot = await h.cli(['lab', 'boot', '--json'], { setup, runner: async () => failed() })
    assert.equal(boot.code, 0, boot.stdout)
    assert.deepEqual(started, ['Kovo'])
  }
})

test('kovo down in the Docker of the user ends the first boot of an app that has not written a file yet, and ends itself', async t => {
  const pc = await labComputer(t, SYSTEMS.Linux.make)
  const plain = dockerIn({ containers: new Map(), did: [] })
  const { runner } = pc.world
  pc.world.runner = async (cmd, args, options) => {
    if (cmd === 'uname') return ok('x86_64\n')
    return cmd === 'docker'
      ? plain(args[0] === '--host' ? args.slice(2) : args)
      : runner(cmd, args, options)
  }
  const runtime = { setting: 'native', engine: 'native' }
  saveSetupState(pc.home, { ...loadSetupState(pc.home, 0), runtime })
  recordStartedStack(pc.home, { fingerprint: null, engine: 'docker', host: null })
  const fresh = join(pc.homedir, 'fresh')
  mkdirSync(fresh)
  // `kovo lab boot --repo fresh` downloads the server image now, which comes before the first write to `.kovo/`.
  await atWork(t, pc, fresh)
  // A loop that never lets go of the event loop, no timer could end.
  const { now } = Date
  const until = now() + 5000
  const clock = t.mock.method(Date, 'now', () => {
    if (now() > until) throw new Error('kovo down spins')
    return now()
  })
  const { code, said } = await pc.cli('down')
  clock.mock.restore()
  assert.equal(code, 0, said)
  assert.ok(said.includes(`Stopped the lab of ${fresh}.`), said)
  assert.deepEqual(runningLabJobs(pc.home, now()), [])
})
