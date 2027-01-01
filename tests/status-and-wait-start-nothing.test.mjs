// @linux-only: the cases of a Linux computer run Kovo's real Linux host code, which reads /proc
/**
 * Who only looks starts nothing: `kovo status`, with and without `--url`, and `kovo wait`, with Kovo's machine on, starting, off and without
 * its disk, with a part of the docker client missing or too old, whether or not something answers as Kovo's server, and while a job starts
 * Kovo. Every command that would start something and every download is counted, and each of them gives its answer. Of the labs they say what
 * Kovo's files say, and that Docker did not say the rest. The real commands and runtimes on stand-in computers.
 */
import assert from 'node:assert/strict'
import { existsSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { liveProof } from '../packages/cli/src/live-proof.mjs'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { takeTurn } from '../packages/cli/src/setup-lock.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack, stackFingerprint } from '../packages/cli/src/stack-fingerprint.mjs'
import { onlyLooking, resolveStackConfig, stackRuntime } from '../packages/cli/src/stack-engine.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { sandboxJobAtWork, withJobs } from './helpers/lab-jobs.mjs'
import { native } from './helpers/native-computer.mjs'
import { contextOf } from './helpers/two-dockers.mjs'

const onLinux = { skip: SYSTEMS.Linux.skip }
const URL_OF_KOVO = 'http://127.0.0.1:8000'
const LOOKS = [
  ['status', '--json'],
  ['status', '--url', URL_OF_KOVO, '--json'],
  ['wait', '--json'],
]
const VM = "Kovo's virtual machine"
const NO_PROGRAM = 'the docker program that Kovo runs is missing or damaged'
const macFiles = pc => macPaths({ homedir: () => pc.homedir, env: {} })
/** `client`: the programs that ask Docker, where they are files of this computer. */
const COMPUTERS = {
  Linux: {
    ...SYSTEMS.Linux,
    disk: pc => vmPaths(pc.homedir).disk,
    client: pc => linuxPaths(pc.homedir),
  },
  'Linux without a machine': {
    ...{ ...onLinux, make: native, machine: "Kovo's Docker", disk: null },
    client: pc => linuxPaths(pc.homedir),
  },
  macOS: { ...SYSTEMS.macOS, disk: pc => macFiles(pc).dataDisk, client: macFiles },
  Windows: {
    ...SYSTEMS.Windows,
    disk: pc => join(pc.home, 'wsl', 'ext4.vhdx'),
    client: () => null,
  },
}

/** Would this command start the machine, its Docker, a container or Kovo? */
function wouldStart(world, cmd, args) {
  const words = args.slice(args.findIndex(word => /docker(\.exe)?$/.test(word)) + 1)
  return (
    (cmd.includes('ld-musl') && !args.some(arg => arg.endsWith('/qemu-img'))) ||
    (cmd.endsWith('colima') && args[0] === 'start') ||
    (cmd === 'systemctl' && ['start', 'restart', 'enable'].some(word => args.includes(word))) ||
    (cmd === 'wsl' && args[0] === '-d' && !world.on) ||
    args.join(' ').includes('kovo-dockerd-up') ||
    ['start', 'restart', 'run', 'unpause'].includes(words[0]) ||
    (words[0] === 'compose' && ['up', 'start', 'restart'].some(word => words.includes(word)))
  )
}

/** Setup is finished for `shop`, and `zoo` has a lab too. `looks()`: each command that only looks, in this state of the computer. */
async function computer(t, make) {
  const pc = await labComputer(t, make)
  pc.labs.remove(pc.deskProject)
  const zoo = join(pc.homedir, 'zoo')
  recordStart(pc.home, pc.lab(zoo), zoo, LAB_COMPOSE_FILE)
  const state = loadSetupState(pc.home, 0)
  const { start: done } = state.steps
  const steps = { ...state.steps, app: done, model_key: done, lab_boot: done, ready: done }
  saveSetupState(pc.home, { ...state, steps, app: { kind: 'repo', path: pc.shop } })
  withJobs(pc)
  const { world } = pc
  const { labLive } = world.setup
  // As the real one: it asks Docker first.
  world.setup.labLive = async (ctx, engine, ...of) => {
    await engine.docker(['version'])
    return labLive(ctx, engine, ...of)
  }
  const started = []
  const { runner } = world
  world.runner = async (cmd, args, options) => {
    if (wouldStart(world, cmd, args)) started.push([cmd, ...args].join(' '))
    return runner(cmd, args, options)
  }
  /** @returns {Promise<any[]>} their answers, as in {@link LOOKS} */
  const looks = async (what, isUp) => {
    world.setup.checkHealth = async () => ({ ok: isUp, status: isUp ? 200 : 0 })
    world.healthy = isUp
    const was = [world.on, world.engine]
    const answers = []
    for (const look of LOOKS) {
      started.length = world.did.length = 0
      const { envelope, said } = await pc.cli(...look)
      const about = `kovo ${look.join(' ')}, ${what}, ${isUp ? 'something' : 'nothing'} answers\n${said}`
      assert.deepEqual([started, world.did, world.on, world.engine], [[], [], ...was], about)
      assert.equal(globalThis.fetch.mock.callCount(), 0, about)
      if (look.includes('--url')) assert.equal(envelope.data?.health.ok, isUp, about)
      else assert.equal(envelope.status, 'ok', about)
      answers.push({ ...envelope, said: about })
    }
    return answers
  }
  return { ...pc, zoo, looks }
}

/** What an earlier setup wrote down of the Docker that it saw: a later call asks that one without a look whether it is on. */
async function seenBefore(pc) {
  const ctx = contextOf(pc)
  const runtime = await stackRuntime(ctx, resolveStackConfig(ctx, pc.home))
  const host = 'dockerHost' in runtime ? runtime.dockerHost : null
  const fingerprint = stackFingerprint({ ...ctx, stackRuntime: runtime }, pc.home)
  recordStartedStack(pc.home, { fingerprint, engine: runtime.engine, host })
  const containers = [{ id: `always-of-${labProjectName(pc.shop)}`, startedAt: 'then' }]
  await liveProof.save(ctx, pc.home, pc.shop, { origin: 'http://always:3000', containers })
  pc.world.setup.liveProof = liveProof
  const record = {
    ...{ schema: 'kovo.scan-worker/v2', worker: { kind: 'started' } },
    ...{ ref: resolveStackConfig(ctx, pc.home).workerImage, container: 'kovo1 then', image: 'i' },
    ...{ engine: 'e', runtime: { engine: runtime.engine, dockerHost: host } },
  }
  record.runtime.docker = runtime.dockerArgv([])
  writeFileSync(join(pc.home, 'run', 'scan-worker.json'), JSON.stringify(record))
}

for (const [system, { make, machine, skip, disk }] of Object.entries(COMPUTERS))
  test(
    `${system}: status and wait start nothing, with Kovo's Docker on, starting, off and without its disk`,
    { skip },
    async t => {
      const pc = await computer(t, make)
      const { world } = pc
      await seenBefore(pc)
      const both = async (what, check) => {
        for (const isUp of [true, false]) check(await pc.looks(what, isUp), isUp)
      }
      await both('on', ([status, url], isUp) => {
        assert.equal(status.data.live?.kind, isUp ? undefined : 'down', status.said)
        assert.equal(url.data.composeError, null, url.said)
      })

      // The machine is on and its Docker is not up yet.
      const isNative = make === native
      Object.assign(world, isNative ? { mute: true } : { engine: false })
      const silent = isNative
        ? "Kovo's Docker is on, and it does not answer"
        : `${machine} is on, and its Docker does not answer`
      /** What they say while Docker may not be started: that it is so, and what starts Kovo. */
      const saysWhy =
        why =>
        ([status, url, wait], isUp) => {
          const { warnings, data } = status
          assert.equal(url.data.composeError, `${why}.`, url.said)
          const fixes = isUp ? [] : ['kovo up --json']
          assert.deepEqual(
            url.remediation.map(({ command }) => command),
            fixes,
          )
          assert.equal(data.next.command, 'kovo setup --json', status.said)
          assert.equal(data.live?.kind, isUp ? undefined : 'down', status.said)
          assert.match(wait.data.message, /There is nothing to wait for now\./)
          if (!isUp) return
          const lab = warnings.find(({ code }) => code === 'lab_down')
          assert.equal(lab.message, `${why}.`, status.said)
        }
      const { ending } = world
      world.ending = () => assert.fail('it waits for what starts')
      await both('starting', saysWhy(silent))
      world.ending = ending
      Object.assign(world, { mute: false, engine: true })
      await world.runner('docker', ['ps'])

      await pc.offByRestart()
      if (isNative) world.on = false
      await both('off', saysWhy(`${machine} is off`))

      // A job that starts Kovo is at work, and is killed while `kovo wait` waits for it.
      const job = await sandboxJobAtWork(t, pc)
      world.did.length = 0
      const status = await pc.cli('status', '--json')
      assert.equal(status.envelope.data.next.kind, 'running', status.said)
      // Nobody waits for the end of the machine any more, so a sleep is one again.
      world.ending = undefined
      const waited = pc.cli('wait', '--json')
      job.kill()
      assert.match((await waited).said, /stopped before it finished/)
      assert.deepEqual([world.did, world.on], [[], false])

      if (disk === null) return
      renameSync(disk(pc), `${disk(pc)}-before`)
      await both('its disk is gone', saysWhy(`${machine} is off`))
    },
  )

/** What each part of the docker client says of itself when it is too old for a lab. */
const TOO_OLD = { compose: '2.20.0\n', buildx: 'github.com/docker/buildx v0.9.0 abc\n' }
/** From now on this part of the docker client is missing, or too old. */
function lacks(pc, files, part, isOld) {
  if (files !== null && !isOld) rmSync(files[part])
  const { runner } = pc.world
  const notThere =
    part === 'docker'
      ? { code: 127, stdout: '', stderr: 'docker: not found' }
      : { code: 1, stdout: '', stderr: `docker: '${part}' is not a docker command.` }
  pc.world.runner = async (cmd, args, options) => {
    const words = [cmd, ...args]
    const at = words.findIndex(word => /(^|[\\/])docker(\.exe)?$/.test(word))
    const isMeant = at >= 0 && (part === 'docker' || words.includes(part, at))
    if (!isMeant) return runner(cmd, args, options)
    if (!isOld) return notThere
    return words.includes('version', at)
      ? { code: 0, stdout: TOO_OLD[part], stderr: '' }
      : runner(cmd, args, options)
  }
}

for (const [system, { make, machine, skip, client }] of Object.entries(COMPUTERS))
  for (const [part, isOld] of [
    ['docker', false],
    ['compose', false],
    ['compose', true],
    ['buildx', false],
    ['buildx', true],
  ])
    test(
      `${system}: status and wait answer and install nothing while the ${part} of the docker client is ${isOld ? 'too old' : 'missing'}`,
      { skip },
      async t => {
        const pc = await computer(t, make)
        const files = client(pc)
        lacks(pc, files, part, isOld)
        const noClient = system === 'Windows' ? 'its Docker does not answer' : NO_PROGRAM
        const said = {
          docker: `${machine} is on, and ${noClient}.`,
          // It is compose that says what Kovo runs: as for every Docker that does not say it, its own words.
          compose: isOld ? null : "docker: 'compose' is not a docker command.",
          buildx: null,
        }
        for (const isUp of [true, false]) {
          const [status, url] = await pc.looks(`${part} is not right`, isUp)
          assert.equal(url.data.composeError, said[part], url.said)
          // Docker itself answers, so the lab is not one that nobody could ask about.
          const isAsked = !status.warnings.some(({ code }) => code === 'lab_down')
          assert.equal(isAsked, part !== 'docker' || !isUp, status.said)
        }
        if (files !== null) assert.equal(existsSync(files[part]), isOld)
      },
    )

/** Files of Kovo's that are gone while its machine runs, and what status says of Docker then. */
for (const [system, what, gone, says] of [
  ['Linux', 'the disk file', pc => vmPaths(pc.homedir).disk, null],
  ['Linux', 'the pidfile', pc => vmPaths(pc.homedir).pidfile, null],
  [
    'Linux',
    'the pidfile, and Docker does not answer',
    pc => {
      pc.world.engine = false
      return vmPaths(pc.homedir).pidfile
    },
    'Kovo cannot tell whether its virtual machine is on, and its Docker does not answer.',
  ],
  [
    'Linux',
    'the pidfile and the docker program',
    pc => {
      lacks(pc, linuxPaths(pc.homedir), 'docker', false)
      return vmPaths(pc.homedir).pidfile
    },
    `Kovo cannot tell whether its virtual machine is on, and ${NO_PROGRAM}.`,
  ],
  [
    'macOS',
    "the folder with Kovo's programs",
    pc => withoutPrograms(pc),
    `Kovo's VM still runs, and ${NO_PROGRAM}.`,
  ],
  [
    'macOS',
    "the folder with Kovo's programs, and the processes cannot be listed",
    pc => withoutPrograms(pc, { code: 1, stdout: '', stderr: 'not permitted' }),
    `Kovo could not see whether its VM still runs (\`ps\`: not permitted), and ${NO_PROGRAM}.`,
  ],
])
  test(
    `${system}: no look says that the machine is off while it runs and a file is gone: ${what}`,
    { skip: COMPUTERS[system].skip },
    async t => {
      const pc = await computer(t, COMPUTERS[system].make)
      // The stand-in takes a missing pidfile for an end that it has to wait for.
      pc.world.settled = async () => {}
      rmSync(gone(pc), { recursive: true })
      for (const isUp of [true, false]) {
        const [status, url] = await pc.looks(what, isUp)
        assert.equal(pc.world.on, true)
        assert.equal(url.data.composeError, says, url.said)
        assert.doesNotMatch(status.said + url.said, /virtual machine is off/)
      }
    },
  )

/** A program that is not there does not run. `listed`: what `ps` says instead. @returns {string} the folder with Kovo's programs */
function withoutPrograms(pc, listed = null) {
  const { root } = macFiles(pc)
  const { runner } = pc.world
  pc.world.runner = async (cmd, args, options) => {
    if (cmd === 'ps' && listed !== null) return listed
    const program = [cmd, ...args].find(word => word.startsWith(`${root}/`))
    if (program === undefined || existsSync(program)) return runner(cmd, args, options)
    return { code: 127, stdout: '', stderr: `${program}: No such file` }
  }
  return root
}

test(
  "status and wait answer while the Docker of the user's that Kovo runs in is off",
  onLinux,
  async t => {
    const pc = await computer(t, native)
    const record = { fingerprint: null, engine: 'docker', host: 'unix:///var/run/docker.sock' }
    writeFileSync(join(pc.home, 'run', 'stack-started.json'), JSON.stringify(record))
    for (const isUp of [true, false]) {
      const [, url] = await pc.looks("the user's Docker is off", isUp)
      assert.match(url.data.composeError, /^Kovo runs in .*, and it does not answer\.$/, url.said)
    }
  },
)

test('of a lab that did not come back, status says with the machine off what it says when Docker does not answer', async t => {
  const pc = await computer(t, SYSTEMS.Windows.make)
  Object.assign(pc.world, { starts: 'fails before it begins', onlyOf: pc.zoo })
  assert.equal((await pc.cli('down')).code, 0)
  await pc.cli('up', '--no-wait', '--json')
  const aboutLabs = async () => {
    const [{ warnings, said }] = await pc.looks('a lab failed', true)
    const message = warnings.find(({ code }) => code === 'lab_stays_off')?.message
    assert.ok(message, said)
    return message
  }
  assert.match(await aboutLabs(), /^Kovo could not bring back the lab of \S+zoo, which stays off/)
  Object.assign(pc.world, { on: false, engine: false })
  assert.equal(await aboutLabs(), "Kovo could not check which labs run: Kovo's WSL distro is off.")
})

/** The way to Docker in the VM has ended, as with a sleep of the computer. `world.hasWay`: somebody has made it again. */
async function withoutWay(t) {
  const pc = await computer(t, SYSTEMS.Linux.make)
  const { world } = pc
  const { runner } = world
  Object.assign(world, { hasWay: false, ways: 0 })
  world.runner = async (cmd, args, options) => {
    if (cmd === 'sh' && args.includes('-L')) {
      world.ways += 1
      // A login over ssh takes its time.
      await delay(20)
      world.hasWay = true
    }
    if (cmd === 'ssh' && args.includes('-O') && world.hasWay)
      return { code: 0, stdout: '', stderr: '' }
    const isClient = args.some(arg => arg.endsWith('docker')) && args.includes('info')
    if (isClient && !world.hasWay) return { code: 1, stdout: '', stderr: 'no way' }
    return runner(cmd, args, options)
  }
  const look = () => pc.cli('status', '--url', URL_OF_KOVO, '--json')
  return { ...pc, look }
}

test(
  'two looks at the same time make the way to Docker in the VM again once, and both reach it',
  onLinux,
  async t => {
    const { world, look } = await withoutWay(t)
    const both = await Promise.all([look(), look()])
    for (const { envelope, said } of both) assert.equal(envelope.data.composeError, null, said)
    assert.deepEqual([world.ways, world.did], [1, []])
  },
)

for (const [what, becomes, says] of [
  ['makes the way to its Docker', world => (world.hasWay = true), null],
  ['leaves the way to its Docker to others', () => {}, null],
  ['stops it', world => world.runner('kill', []), `${VM} is off.`],
])
  test(
    `a look waits for the command that has the turn of the VM, which ${what}, and then looks again`,
    onLinux,
    async t => {
      const { world, look, home } = await withoutWay(t)
      const endTurn = await takeTurn(join(home, 'run', 'vm-start.lock'), delay, () => {})
      let waits = 0
      // Called at each sleep of the look.
      world.ending = async () => {
        waits += 1
        if (waits !== 3) return
        assert.equal(world.ways, 0, 'not while another command has the turn')
        await becomes(world)
        while (says !== null && world.on) await delay(5)
        endTurn()
      }
      const { envelope, said } = await look()
      assert.equal(envelope.data.composeError, says, said)
      assert.deepEqual([waits, world.did], [3, says === null ? [] : ['the machine stopped']])
      assert.equal(world.hasWay, says === null)
    },
  )

for (const [what, answer] of [
  ['cannot be started', { code: 127, stderr: 'spawn EAGAIN' }],
  ['ends without a word', { code: 1, stderr: '' }],
  ['is refused', { code: 1, stderr: [...'Access is denied.\r\n'].join('\0') }],
  ['names an error of WSL', { code: 1, stderr: 'Error code: Wsl/Service/E_UNEXPECTED' }],
])
  test(`Windows: the \`wsl\` that lists the distros that run ${what}: a look does not say that Kovo's is off`, async t => {
    const pc = await labComputer(t, SYSTEMS.Windows.make)
    pc.world.lists = { stdout: '', ...answer }
    const { envelope, said } = await pc.cli('status', '--url', URL_OF_KOVO, '--json')
    assert.equal(
      envelope.data.composeError,
      "WSL did not say whether Kovo's WSL distro is on.",
      said,
    )
    assert.ok(envelope.data.health, said)
    assert.deepEqual([pc.world.on, pc.world.did], [true, []])
  })

test('what starts Docker does not take the context of a command that only looks', () => {
  const ctx = onlyLooking(/** @type {any} */ ({ platform: 'win32', homedir: '/nowhere', env: {} }))
  assert.throws(() => runtimeFor(ctx, false), /only looks starts no Docker/)
})
