// @linux-only: the cases of a Linux computer run Kovo's real Linux host code, which reads /proc
/**
 * Docker can start a lab together with itself. So while Kovo's own Docker is off, and the path of a lab without a start record leads
 * through a link, `kovo up`, `kovo setup` and a typed `kovo lab boot` of another lab start nothing, not even that Docker. They answer
 * `needs_human`: which lab, which link, where it leads, the two ways on, and the command that removes the lab with its data for a user who
 * can take neither. The boot of that same lab asks too, and goes on with the user's yes.
 * `kovo upgrade` asks the same. A start of Kovo's own Docker is noted while there is a lab without a start record, so that the next look
 * stops what Docker started with it.
 * The real commands and runtimes on the stand-in computers of `helpers/kovo-machines.mjs`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import {
  isDockerStartNoted,
  markStoppedByDown,
  recordStart,
  rememberLabFolder,
} from '../packages/cli/src/lab-folders.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack } from '../packages/cli/src/stack-fingerprint.mjs'
import { cmdUpgrade } from '../packages/cli/src/stack-upgrade.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { SYSTEMS } from './helpers/kovo-machines.mjs'

/** A computer whose lab of `desk` has no start record, with a link to `other` in place of that folder. */
async function computer(t, make) {
  const pc = make(t)
  await pc.world.ready?.()
  const top = realpathSync(pc.homedir)
  const [desk, other, shop] = ['desk', 'other', 'shop'].map(name => join(top, name))
  for (const repo of [desk, other, shop]) {
    mkdirSync(join(repo, '.kovo'), { recursive: true })
    writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: web:1\n')
  }
  const project = labProjectName(desk)
  writeLabRecord(pc.home, project, {
    ...{ projectId: '00000000-0000-4000-8000-0000000000ca', origin: 'http://web:3000' },
    ...{ hostPorts: [], database: { kind: 'none' } },
    restore: {
      ...{
        args: ['-p', project],
        override: '{"services":{}}',
        service: 'web',
        network: 'n',
        alias: 'a',
      },
      ...{ root: desk, composeFile: LAB_COMPOSE_FILE },
    },
  })
  rememberLabFolder(pc.home, project, desk)
  const link = () => {
    renameSync(desk, `${desk}-before`)
    symlinkSync(other, desk)
  }
  const putBack = () => {
    rmSync(desk)
    renameSync(`${desk}-before`, desk)
  }
  return { ...pc, desk, other, shop, project, link, putBack }
}

/** The context of a command on this computer. `write`: gets what the command prints. */
const contextOf = (pc, write = () => {}) => ({
  ...createContext({
    env: { PATH: join(pc.homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
    ...{ homedir: pc.homedir, cwd: pc.homedir, platform: pc.platform, sleep: async () => {} },
    readTextFile: () => {
      throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
    },
    request: async url => assert.fail(url),
    ...{ runner: pc.world.runner, stdout: write, stderr: () => {} },
  }),
  // The CLI of a release.
  installSource: () => ({ kind: 'package' }),
})

/** @param {{ code: number, envelope: any }} answer */
function refuses({ code, envelope }, { desk, other }) {
  assert.deepEqual([code, envelope.status], [0, 'needs_human'], JSON.stringify(envelope))
  const { message } = envelope.data
  assert.match(message, /Kovo did not start its Docker/)
  // The question is all there is to say of the labs.
  assert.deepEqual(
    envelope.warnings.filter(({ code }) => code.startsWith('lab_')),
    [],
  )
  assert.ok(
    message.includes(`Kovo does not know whether the lab of ${desk} still belongs`),
    message,
  )
  assert.ok(message.includes(`${desk} is a link to ${other}`), message)
  assert.match(message, /put the folder back in place of the link/)
  const boot = `kovo lab boot --repo ${desk} --same-app --json`
  assert.ok(message.includes(boot), message)
  const down = `kovo lab down --repo ${desk} --json`
  assert.ok(
    message.includes(`\`${down}\` removes the lab of ${desk}. That deletes the data`),
    message,
  )
  assert.deepEqual(
    envelope.remediation.map(({ command }) => command),
    [boot, down],
  )
}

/** The command goes on, and Kovo runs. A question ends with 0 too. */
async function goesOn(pc, ...command) {
  pc.world.did.length = 0
  const { code, said, envelope } = await pc.cli(...command, '--json')
  assert.deepEqual([code, envelope.status, pc.world.on], [0, 'ok', true], said)
  assert.ok(pc.world.did.includes('Kovo started'), said)
}
/** `kovo down` ends with Kovo and its machine off. */
async function goesOff(pc) {
  const { said, envelope } = await pc.cli('down', '--json')
  assert.deepEqual([envelope.status, pc.world.on], ['ok', false], said)
}

for (const [system, { make, skip }] of Object.entries(SYSTEMS)) {
  test(
    `${system}: with the machine off, a lab without a record behind a link keeps it off until the folder is back`,
    { skip },
    async t => {
      const pc = await computer(t, make)
      await goesOff(pc)
      pc.link()
      pc.world.did.length = 0
      for (const command of [['up'], ['setup'], ['lab', 'boot', '--repo', pc.shop]])
        refuses(await pc.cli(...command, '--json'), pc)
      let stdout = ''
      const code = await cmdUpgrade(
        contextOf(pc, text => (stdout += text)),
        { json: true },
      )
      refuses({ code, envelope: JSON.parse(stdout) }, pc)
      const plain = await pc.cli('up')
      assert.equal(plain.code, 0)
      assert.ok(plain.said.includes(`${pc.desk} is a link to ${pc.other}`), plain.said)
      assert.deepEqual([pc.world.on, pc.world.did], [false, []])

      pc.putBack()
      const up = await pc.cli('up', '--no-wait')
      assert.equal(up.code, 0, up.said)
      assert.deepEqual(pc.world.did, ['the machine started', 'Kovo started'])
    },
  )

  test(
    `${system}: a machine that runs, and a lab with a start record, are no reason to refuse`,
    { skip },
    async t => {
      const pc = await computer(t, make)
      pc.link()
      await goesOn(pc, 'up', '--no-wait')
      pc.putBack()
      recordStart(pc.home, pc.project, pc.desk, LAB_COMPOSE_FILE)
      await goesOff(pc)
      pc.link()
      await goesOn(pc, 'up', '--no-wait')
    },
  )
}

for (const [system, { make, skip }] of Object.entries(SYSTEMS)) {
  test(
    `${system}: a start of Kovo's Docker is noted only when it was off and a lab has no start record`,
    { skip },
    async t => {
      const pc = await computer(t, make)
      const starts = async () => {
        let noted = false
        const ctx = contextOf(pc)
        const { runner } = ctx
        ctx.runner = async (...call) => {
          noted ||= isDockerStartNoted(pc.home)
          return runner(...call)
        }
        assert.equal((await runtimeFor(ctx, false).ensureRunning()).kind, 'ready')
        // The look at what Docker started has done its work.
        assert.equal(isDockerStartNoted(pc.home), false)
        return noted
      }
      assert.equal(await starts(), false)
      await goesOff(pc)
      assert.equal(await starts(), true)
      recordStart(pc.home, pc.project, pc.desk, LAB_COMPOSE_FILE)
      await goesOff(pc)
      assert.equal(await starts(), false)
    },
  )

  test(
    `${system}: a lab whose path leads to a folder that is gone keeps nothing off`,
    { skip },
    async t => {
      const pc = await computer(t, make)
      await goesOff(pc)
      pc.link()
      rmSync(pc.other, { recursive: true })
      await goesOn(pc, 'up', '--no-wait')
    },
  )
}

test('a typed boot looks at the other labs before Kovo starts, and says it also when Kovo does not start', async t => {
  const pc = await computer(t, SYSTEMS.macOS.make)
  recordStart(pc.home, pc.project, pc.desk, LAB_COMPOSE_FILE)
  const { setup } = harness(t, 'darwin')
  const shop = labProjectName(pc.shop)
  const events = []
  const state = { on: true }
  const docker = async args => {
    const cmd = args.join(' ')
    if (args[0] === 'ps' && cmd.includes(shop))
      return { code: 0, stdout: state.on || args[1].includes('a') ? 'c1\n' : '', stderr: '' }
    if (cmd.startsWith('container inspect')) {
      const Status = state.on ? 'running' : 'exited'
      const one = {
        ...{ id: 'c1', policy: { Name: 'no', MaximumRetryCount: 0 }, mode: 'default' },
        ...{ state: { Status, ExitCode: 0, Error: '', StartedAt: '' }, networks: {} },
      }
      return { code: 0, stdout: JSON.stringify(one), stderr: '' }
    }
    if (args[0] === 'stop') {
      state.on = false
      events.push('the other lab stopped')
    }
    return { code: 0, stdout: '', stderr: '' }
  }
  rememberLabFolder(pc.home, shop, pc.shop)
  markStoppedByDown(pc.home, shop, pc.shop)
  await goesOff(pc)
  let stdout = ''
  const { env, ...ctx } = contextOf(pc)
  const code = await runCli(['lab', 'boot', '--repo', pc.desk, '--same-app', '--json'], {
    ...{ ...ctx, env, stdout: text => (stdout += text), stderr: () => {} },
    setup: {
      ...setup,
      labEngine: () => ({
        ...{
          kovoProject: 'kovo',
          docker,
          compose: async () => ({ code: 0, stdout: '', stderr: '' }),
        },
        sandbox: { ...ctx, env, err: () => {} },
      }),
      enableLocalLab: async () => {
        events.push('Kovo starts')
        return { kind: 'failed', reason: 'no image', fixes: [] }
      },
      labBoot: async () => assert.fail('no server'),
    },
  })
  assert.notEqual(code, 0)
  assert.deepEqual(events, ['the other lab stopped', 'Kovo starts'])
  assert.match(stdout, /no image.*Docker started the lab of \S+shop together with itself/)
})

test('the typed boot of the lab behind the link goes on, and starts Kovo for it', async t => {
  const pc = await computer(t, SYSTEMS.macOS.make)
  await goesOff(pc)
  pc.link()
  const { setup } = harness(t, 'darwin')
  const started = []
  let stdout = ''
  const code = await runCli(['lab', 'boot', '--repo', pc.desk, '--same-app', '--json'], {
    env: { PATH: join(pc.homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
    ...{ homedir: pc.homedir, cwd: pc.homedir, platform: pc.platform, sleep: async () => {} },
    readTextFile: () => assert.fail('no file is asked for'),
    request: async url => assert.fail(url),
    runner: pc.world.runner,
    ...{ stdout: text => (stdout += text), stderr: () => {} },
    setup: {
      ...setup,
      enableLocalLab: async () => {
        started.push('Kovo')
        return { kind: 'enabled' }
      },
      labBoot: async (_ctx, { repo }) => {
        started.push(repo)
        return {
          ...{ kind: 'ready', origin: 'http://web:3000', projectId: 'project-1', vendors: [] },
          services: [{ name: 'web', healthy: true }],
          ...{ blockedHosts: [], baseImageRegistries: [], warnings: [] },
          buildHosts: { kind: 'not_built' },
        }
      },
    },
  })
  assert.deepEqual([code, JSON.parse(stdout).status], [0, 'ok'], stdout)
  assert.deepEqual(started, ['Kovo', pc.desk])
})

test(
  "Kovo's own Docker on Linux without a machine stays off too",
  { skip: SYSTEMS.Linux.skip },
  async t => {
    const pc = await computer(t, SYSTEMS.Linux.make)
    const state = initialSetupState(0)
    saveSetupState(pc.home, { ...state, runtime: { setting: 'native', engine: 'native' } })
    recordStartedStack(pc.home, {
      ...{ fingerprint: null, engine: 'kovo-rootless-docker' },
      host: `unix://${join(pc.homedir, 'docker.sock')}`,
    })
    pc.link()
    pc.world.calls.length = 0
    for (const command of [['up'], ['setup']]) refuses(await pc.cli(...command, '--json'), pc)
    assert.doesNotMatch(pc.world.calls.join('\n'), /systemctl.* (re)?start |dockerd-rootless/)
  },
)
