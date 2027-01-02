// @linux-only: the cases of a Linux computer run Kovo's real Linux host code, which reads /proc
/**
 * Which labs Kovo knows nothing about, and in which Docker. An older Kovo wrote no start record, so the first command of this one marks
 * the labs that it can have begun, once: no lab that comes later is one of them. What Kovo notes of its labs is about the Docker it runs
 * in, so when it leaves that one for another, every lab there loses its restart policies first, and gets them back with its next start.
 * Kovo's own machine is not started for that when it is off: there the labs lose them when Kovo starts that machine again.
 * The real commands and runtimes run on the stand-in computers of `helpers/lab-computer.mjs`.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labDown } from '../packages/cli/src/lab-down.mjs'
import { recordStart, rememberLabFolder } from '../packages/cli/src/lab-folders.mjs'
import { recordPath } from '../packages/cli/src/lab-record.mjs'
import { beginStart } from '../packages/cli/src/lab-stop.mjs'
import { holdOldLabs } from '../packages/cli/src/lab-without-record.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { runtimeChoiceDeps, stopSandboxBeforeReset } from '../packages/cli/src/setup-runtime.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack } from '../packages/cli/src/stack-fingerprint.mjs'
import { dockerIn, PROJECT, put, SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { NONE, POLICIES } from './helpers/lab-docker.mjs'
import { leftByOlderKovo } from './helpers/older-kovo.mjs'
import { backInMachine, contextOf, twoDockers, withDesktop } from './helpers/two-dockers.mjs'

const linux = { skip: SYSTEMS.Linux.skip }
const up = pc => pc.cli('up', '--no-wait', '--json')
const startFile = (pc, project) => join(pc.home, 'labs', `${project}.started-in`)
const chooseApp = (pc, path) =>
  saveSetupState(pc.home, { ...loadSetupState(pc.home, 0), app: { kind: 'repo', path } })
/** An app below a folder that is a link, as with `~/code` on another disk. */
function appBelowLink(pc) {
  const top = dirname(pc.desk)
  mkdirSync(join(top, 'disk', 'new', '.kovo'), { recursive: true })
  symlinkSync(join(top, 'disk'), join(top, 'code'))
  return join(top, 'code', 'new')
}

test(
  'Kovo leaves a Docker: no lab in it starts by itself any more, whatever happens to that lab in the other Docker',
  linux,
  async t => {
    const pc = await twoDockers(t)
    const project = pc.shopProject
    const { note, news } = await pc.change('vm')
    assert.deepEqual(
      pc.projects.map(one => pc.native.policies(one)),
      [NONE, NONE],
    )
    assert.match(note, /Labs in Docker stay there with their data, .*`kovo lab boot` starts each/)
    assert.deepEqual(news, [])

    // In the VM the lab is started and removed, and then another app is at its path.
    assert.equal(
      (await beginStart(pc.labs.engine, pc.home, project, pc.shop, LAB_COMPOSE_FILE)).kind,
      'begun',
    )
    pc.labs.up(project)
    assert.equal((await labDown(pc.labs.engine, pc.home, project, 'keep')).kind, 'down')
    renameSync(pc.shop, `${pc.shop}-before`)
    symlinkSync(pc.other, pc.shop)
    await pc.change('native')
    pc.native.restart()
    assert.deepEqual(
      pc.projects.map(one => pc.native.runs(one)),
      [false, false],
    )

    // Once somebody starts it here, it has the policies that it had.
    assert.equal(
      (await beginStart(pc.native.engine, pc.home, project, pc.shop, LAB_COMPOSE_FILE)).kind,
      'begun',
    )
    assert.deepEqual(pc.native.policies(project), POLICIES)
  },
)

test(
  'Kovo leaves its VM: it holds the labs there before the VM stops, and those of a VM that was off since a restart when it starts again',
  linux,
  async t => {
    for (const isOff of [false, true]) {
      const pc = await twoDockers(t)
      await pc.change('vm')
      for (const project of pc.projects) pc.labs.up(project)
      if (isOff) {
        await pc.offByRestart()
        pc.labs.asOlderKovoLeftIt(pc.shopProject)
      }
      await pc.change('native')
      await pc.world.settled()
      assert.equal(pc.world.on, false)
      if (isOff) {
        assert.deepEqual(pc.world.did, [])
        await pc.change('vm')
        await up(pc)
        assert.equal(pc.world.on, true)
        assert.ok(!pc.projects.some(one => pc.labs.runs(one)))
      }
      assert.deepEqual(
        pc.projects.map(one => pc.labs.policies(one)),
        [NONE, NONE],
      )
    }
  },
)

test(
  'Kovo is back in a VM that was off when it left, and Docker does not let it hold a lab: the next command holds it',
  linux,
  async t => {
    const pc = await twoDockers(t)
    await pc.change('vm')
    pc.labs.up(pc.shopProject)
    await pc.offByRestart()
    pc.labs.asOlderKovoLeftIt(pc.shopProject)
    await pc.change('native')
    await pc.change('vm')
    Object.assign(pc.labs.world, { update: 'refuses', only: pc.shopProject })
    const mayStart = ({ code, message }) => code === 'lab_may_start' && message.includes(pc.shop)
    const failed = await up(pc)
    assert.ok(failed.envelope.warnings.some(mayStart), failed.said)
    assert.notDeepEqual(pc.labs.policies(pc.shopProject), NONE)
    pc.labs.world.update = null
    const held = await up(pc)
    assert.ok(!held.envelope.warnings?.some(mayStart), held.said)
    assert.deepEqual(
      [pc.labs.runs(pc.shopProject), pc.labs.policies(pc.shopProject)],
      [false, NONE],
    )
    // It is held once: what the user starts from here on is theirs.
    await beginStart(pc.labs.engine, pc.home, pc.shopProject, pc.shop, LAB_COMPOSE_FILE)
    pc.labs.up(pc.shopProject)
    await up(pc)
    assert.equal(pc.labs.runs(pc.shopProject), true)
  },
)

test('a Docker that does not confirm it is not left', linux, async t => {
  const pc = await twoDockers(t)
  pc.world.system.containers.set('kovo-kovo-1', { [PROJECT]: 'kovo' })
  pc.native.world.update = 'refuses'
  await assert.rejects(
    pc.change('vm'),
    /did not leave its Docker, which may start the lab of \S+ by itself: .*no space left/,
  )
  assert.equal(loadSetupState(pc.home, 0).runtime.engine, 'native')
  assert.deepEqual(
    pc.projects.map(one => [pc.native.runs(one), pc.native.policies(one)]),
    [
      [true, POLICIES],
      [true, POLICIES],
    ],
  )
  assert.deepEqual([pc.world.system.did, pc.world.system.containers.size], [[], 1])
})

test('a reset that moves Kovo from its own machine to a Docker of the user holds the labs in that machine first', async t => {
  for (const answers of [true, false]) {
    const pc = await labComputer(t, SYSTEMS.macOS.make)
    recordStartedStack(pc.home, { fingerprint: null, engine: 'Kovo Colima profile', host: null })
    const socket = join(pc.homedir, '.docker', 'run', 'docker.sock')
    if (answers) put(socket)
    const { kovoSocket } = macPaths({ homedir: () => pc.homedir, env: {} })
    const desktop = dockerIn({ containers: new Map(), did: [] })
    const { runner } = pc.world
    const ctx = contextOf(pc, async (cmd, args, options) => {
      const at = args.indexOf('--host') + 1
      if (args[at] === `unix://${socket}`) return desktop(args.slice(at + 1))
      const isElsewhere = at > 0 && args[at] !== `unix://${kovoSocket}`
      return isElsewhere ? { code: 1, stdout: '', stderr: 'no engine' } : runner(cmd, args, options)
    })
    const said = await stopSandboxBeforeReset(ctx, {}, runtimeChoiceDeps, pc.home)
    assert.equal(/virtual machine stay there with their data/.test(said), answers)
    // Without such a Docker setup takes the same machine again.
    assert.deepEqual(pc.labs.policies(pc.shopProject), answers ? NONE : POLICIES)
  }
})

for (const [what, before] of Object.entries({
  'is on': async () => {},
  'is off since a restart': pc => pc.offByRestart(),
  'is off since kovo down': pc => pc.off(),
}))
  test(`a reset that moves Kovo to a Docker of the user leaves Kovo's own machine off, and its labs start by themselves no more: the machine ${what}`, async t => {
    const pc = await withDesktop(t)
    await before(pc)
    const comeBack = backInMachine(pc)
    const { said } = await pc.cli('setup', '--reset', '--json')
    assert.equal(pc.world.on, false, said)
    assert.match(said, /virtual machine stay there with their data/)
    const areHeld = () => {
      for (const project of [pc.deskProject, pc.shopProject])
        assert.deepEqual([pc.labs.runs(project), pc.labs.policies(project)], [false, NONE])
    }
    if (what === 'is on') return areHeld()
    assert.ok(!pc.world.did.includes('the machine started'), pc.world.did.join('\n'))
    const back = await comeBack()
    assert.equal(pc.world.on, true, back.said)
    areHeld()
    // What Docker ran for that moment, the user reads.
    assert.match(
      back.said,
      /Docker started the lab of \S+desk together with itself.*Kovo stopped it/,
    )
  })

test('a reset does not go on when the machine that Kovo leaves does not stop', async t => {
  const pc = await withDesktop(t)
  pc.world.stops = false
  const { said, envelope } = await pc.cli('setup', '--reset', '--json')
  assert.equal(envelope.status, 'error', said)
  assert.match(said, /VM is busy/)
  assert.equal(loadSetupState(pc.home, 0).steps.start.status, 'done')
  // Kovo stays, and with it the lab that it knows the folder of, as it was.
  assert.deepEqual(
    [pc.labs.runs(pc.shopProject), pc.labs.policies(pc.shopProject)],
    [true, POLICIES],
  )
  assert.deepEqual(pc.labs.policies(pc.deskProject), NONE)
})

test(
  'Kovo leaves its VM after kovo down: a lab that rested by then with its policies is held too, once the VM starts again',
  linux,
  async t => {
    const pc = await twoDockers(t)
    await pc.change('vm')
    recordStart(pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
    for (const project of pc.projects) pc.labs.up(project)
    pc.labs.stop(pc.shopProject)
    assert.equal((await pc.cli('down')).code, 0)
    await pc.world.settled()
    pc.world.did.length = 0
    await pc.change('native')
    assert.deepEqual([pc.world.on, pc.world.did], [false, []])
    await pc.change('vm')
    await up(pc)
    assert.equal(pc.world.on, true)
    assert.deepEqual(
      pc.projects.map(one => [pc.labs.runs(one), pc.labs.policies(one)]),
      [
        [false, NONE],
        [false, NONE],
      ],
    )
  },
)

/** Of the lab of setup's app, below a link, Docker alone knows: an older Kovo had begun it. */
async function onlyInDocker(t) {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  recordStart(pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
  await pc.off()
  const repo = appBelowLink(pc)
  chooseApp(pc, repo)
  leftByOlderKovo(pc.home)
  return { ...pc, repo, asks: said => said.includes(`whether the lab of ${repo} still belongs`) }
}

test("a setup file that cannot be read hides the lab of setup's app from no later command", async t => {
  const pc = await onlyInDocker(t)
  const path = join(pc.home, 'setup-state.json')
  const good = readFileSync(path)
  writeFileSync(path, '{')
  await up(pc)
  await pc.cli('down')
  writeFileSync(path, good)
  const asked = await up(pc)
  assert.ok(pc.asks(asked.said), asked.said)
})

test("a reset as the first command of this Kovo keeps the lab of setup's app on the list", async t => {
  const pc = await onlyInDocker(t)
  await pc.cli('setup', '--reset', '--json')
  // The user names the app again.
  rememberLabFolder(pc.home, labProjectName(pc.repo), pc.repo)
  const asked = await up(pc)
  assert.ok(pc.asks(asked.said), asked.said)
})

for (const [what, add] of Object.entries({
  'an app that setup has just been given': chooseApp,
  'an app whose first boot ended before its start': (pc, repo) =>
    rememberLabFolder(pc.home, labProjectName(repo), repo),
}))
  test(`${what}, below a link: Kovo starts without a question about it`, async t => {
    const pc = await labComputer(t, SYSTEMS.macOS.make)
    recordStart(pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
    await pc.off()
    add(pc, appBelowLink(pc))
    const answer = await up(pc)
    assert.deepEqual([answer.envelope.status, pc.world.on], ['ok', true], answer.said)
    assert.doesNotMatch(answer.said, /first start did not end/)
  })

test('what an older Kovo can have begun is asked about until Docker has nothing of it, and never again', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  recordStart(pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
  await pc.off()
  const repo = appBelowLink(pc)
  rememberLabFolder(pc.home, labProjectName(repo), repo)
  leftByOlderKovo(pc.home)
  const asked = await up(pc)
  assert.equal(asked.envelope.status, 'needs_human', asked.said)
  assert.ok(asked.said.includes(`whether the lab of ${repo} still belongs`), asked.said)
  // Somebody else starts the machine: with Docker on, Kovo looks.
  await pc.world.runner(...pc.startMachine)
  assert.equal((await up(pc)).envelope.status, 'ok')
  await pc.off()
  assert.equal((await up(pc)).envelope.status, 'ok')
})

test('a first start on record, with a link to another app at its path: every command of the question leads on', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  recordStart(pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
  rmSync(recordPath(pc.home, pc.deskProject))
  await pc.off()
  pc.link()
  const asked = await up(pc)
  assert.equal(asked.envelope.status, 'needs_human', asked.said)
  assert.ok(asked.said.includes(`that path leads to ${pc.other} now`), asked.said)
  const commands = asked.envelope.remediation.map(({ command }) => command)
  assert.deepEqual(commands, [`kovo lab down --repo ${pc.desk} --json`])
  const down = await pc.cli('lab', 'down', '--repo', pc.desk, '--json')
  assert.equal(down.envelope.status, 'ok', down.said)
  assert.equal((await up(pc)).envelope.status, 'ok')
})

test('a look that overlaps the start of a lab neither stops it nor takes its restart policies', async t => {
  for (const at of ['ps -aq', 'container inspect']) {
    const pc = await labComputer(t, SYSTEMS.macOS.make)
    pc.link()
    const { engine } = pc.labs
    let isBegun = false
    const docker = async args => {
      const answer = await engine.docker(args)
      if (!isBegun && args.join(' ').startsWith(at)) {
        isBegun = true
        await beginStart(engine, pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
      }
      return answer
    }
    const done = await holdOldLabs(contextOf(pc), () => ({ ...engine, docker }), pc.home)
    assert.deepEqual([isBegun, done], [true, { said: [], failed: [] }])
    assert.deepEqual(
      [pc.labs.runs(pc.deskProject), pc.labs.policies(pc.deskProject)],
      [true, POLICIES],
    )
    assert.ok(existsSync(startFile(pc, pc.deskProject)))
  }
})

test('a removal that ends at the record of the lab leaves the start record beside it', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  const record = recordPath(pc.home, pc.shopProject)
  rmSync(record)
  mkdirSync(record)
  await assert.rejects(labDown(pc.labs.engine, pc.home, pc.shopProject, 'keep'))
  assert.ok(existsSync(startFile(pc, pc.shopProject)))
})
