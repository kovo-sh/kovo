/**
 * The `.kovo/` of an app is gone, or something else is in its place, after its lab ran. Nothing in it changed then, so no reader of it may fail
 * on that: `kovo status`, `kovo setup`, `kovo up` and the restore of the lab all answer, and say what to do next. Also after
 * Kovo refused a boot with a lab file in the app root, and when an older Kovo remembered that file: neither is the lab file of the app.
 * The real commands, jobs, boot and restore run; the engine is a fake whose lab has one container.
 */
import assert from 'node:assert/strict'
import {
  lstatSync,
  mkdirSync,
  readdirSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { readJob } from '../packages/cli/src/background-job.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { blamingDeadEngine } from '../packages/cli/src/lab-boot-diagnostics.mjs'
import { forgetStart, markStoppedByDown, recordStart } from '../packages/cli/src/lab-folders.mjs'
import { recordPath, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { labFileOf } from '../packages/cli/src/lab-state.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { goneLabFileBoot } from '../packages/cli/src/setup-job-report.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { SYSTEMS } from './helpers/kovo-machines.mjs'

const ROOT_FILE = 'compose.yml'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

/** An engine that lists one container of the lab, which does not run, while `isThere` says so. */
const engineIn = (homedir, isThere = () => true) => ({
  docker: async args => ok(args[0] === 'ps' && args.includes('-aq') && isThere() ? 'web-1\n' : ''),
  compose: async () => ok(),
  sandbox: {
    ...{ homedir, env: {}, now: () => 0, sleep: async () => {}, err: () => {} },
    runner: async () => ok(),
  },
})

function writeLab(repo, file = LAB_COMPOSE_FILE) {
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, file), 'services:\n  web:\n    image: web:1\n')
  // From before setup began: setup leaves a lab alone whose files changed since.
  utimesSync(join(repo, file), 1, 1)
}

/** What a boot that ended ready leaves in Kovo's home. */
function recordBoot(home, repo, file = LAB_COMPOSE_FILE) {
  const project = labProjectName(repo)
  recordStart(home, project, repo, file)
  writeLabRecord(home, project, {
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
      ...{ root: repo, copied: false, composeFile: file },
    },
  })
}

const READY = {
  ...{ kind: 'ready', origin: 'http://web:3000', projectId: 'project-1', vendors: [] },
  ...{ services: [{ name: 'web', healthy: true }], blockedHosts: [], baseImageRegistries: [] },
  ...{ buildHosts: { kind: 'not_built' }, warnings: [] },
}

const FOLDERS = {
  'no `.kovo/`': () => {},
  'a file in place of `.kovo/`': dir => writeFileSync(dir, ''),
  '`.kovo` is a link to a folder that is gone': dir => symlinkSync(`${dir}-gone`, dir),
}

/** The lab of `repo` ran; since then its `.kovo/` went. */
function loseFolder(repo, folder) {
  rmSync(join(repo, '.kovo'), { recursive: true })
  FOLDERS[folder](join(repo, '.kovo'))
}

/** What happened since with a lab file in the app root. @typedef {'nothing' | 'refused' | 'remembered'} RootFile */
const ROOT_FILES = {
  nothing: '',
  refused: ', and Kovo refused a boot with a lab file in the app root',
  remembered: ', and an older Kovo remembered a lab file in the app root',
}

/** What an older Kovo wrote down after it refused a boot with {@link ROOT_FILE}. */
function rememberRootFile(home, repo) {
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(join(home, 'labs', `${labProjectName(repo)}.lab-file`), ROOT_FILE)
}

/** Setup is finished, and its lab, booted from `file`, went down. */
async function wentDown(t, file = LAB_COMPOSE_FILE) {
  const h = harness(t)
  writeLab(h.repo, file)
  const world = { live: true, down: 'down', kovo: true, restores: 0, there: false }
  Object.assign(h.setup, {
    labEngine: () => engineIn(h.home, () => world.there),
    labLive: async () =>
      world.live ? { kind: 'live' } : { kind: world.down, reason: 'it exited' },
    labBoot: async () => {
      recordBoot(h.home, h.repo, file)
      world.there = true
      return READY
    },
    labRestore: async (...args) => {
      world.restores++
      return labRestore(...args)
    },
    checkHealth: async () => ({ ok: world.kovo, status: world.kovo ? 200 : 0 }),
    startStack: async () => {
      world.kovo = true
      return { config: { url: h.localUrl, origin: h.localUrl } }
    },
  })
  const cli = (...args) => h.cli([...args, '--json'], { runner: async () => ok() })
  const done = await cli('setup', '--skip-model-key', '--app-current')
  assert.equal(done.data.complete, true, done.stdout)
  h.setup.labBoot = labBoot
  world.live = false
  return { ...h, h, cli, world }
}

/** {@link wentDown}, and its `.kovo/` is gone. @param {RootFile} rootFile */
async function lost(t, folder, rootFile) {
  const pc = await wentDown(t)
  const { h, cli } = pc
  loseFolder(h.repo, folder)
  if (rootFile !== 'nothing') writeFileSync(join(h.repo, ROOT_FILE), 'services: {}\n')
  if (rootFile === 'remembered') rememberRootFile(h.home, h.repo)
  if (rootFile === 'refused') {
    const refused = await cli('lab', 'boot', '--compose-file', ROOT_FILE)
    assert.equal(refused.envelope.status, 'lab_boot_failed', refused.stdout)
    assert.match(
      refused.data.message,
      /Write the lab compose file to \S+\/\.kovo\/lab\.compose\.yml/,
    )
  }
  assert.equal(labFileOf(h.home, h.repo), LAB_COMPOSE_FILE)
  return pc
}

/** The lab file is what is missing, whatever is in place of its folder. */
const NO_LAB_FILE =
  /Kovo could not read the lab file \.kovo\/lab\.compose\.yml: .*The lab file is gone\. Put it back if there is a copy, for example in git\. Else run `kovo lab boot /

/** What is at `.kovo` in an app, and the names beside it: no reader may change that. */
const seen = repo => {
  const at = lstatSync(join(repo, '.kovo'), { throwIfNoEntry: false })
  return [readdirSync(repo).sort(), at?.isFile(), at?.isSymbolicLink()]
}

const commandsOf = ({ envelope }) => envelope.remediation.map(({ command }) => command)

const SETUP = 'kovo setup --json'
/** Both ways through setup that restore a lab: the return of a stopped one, and the lab step of a setup from the beginning. */
const WAYS = [[], ['--reset', '--skip-model-key', '--app-current']]
/** What setup says of a failed restore while the lab file is there. */
const RESTORE_AGAIN = [
  ['Try again: setup restores the lab it kept, with its data', SETUP],
  [
    'If that never works, boot the lab anew: this runs its seeds again on the kept data',
    'kovo lab boot --json',
  ],
]

/** Setup fails to restore the lab, both ways: its advice is `fixes`, and its next step is the first of them. */
async function advises(pc, fixes) {
  for (const [i, flags] of WAYS.entries()) {
    const setup = await pc.cli('setup', ...flags)
    assert.equal(setup.envelope.status, 'lab_boot_failed', setup.stdout)
    const said = setup.envelope.remediation.map(({ message, command }) => [message, command])
    assert.deepEqual(said, fixes)
    assert.equal(setup.data.next.command, fixes[0][1])
    assert.equal(pc.world.restores, i + 1)
  }
  // The failed lab step is on record now.
  const status = await pc.cli('status')
  assert.equal(status.data.next.command, fixes[0][1], status.stdout)
}

test('a lab file with another name is gone: the boot that setup names first asks for that file', async t => {
  const file = '.kovo/other.yml'
  const pc = await wentDown(t, file)
  rmSync(join(pc.repo, file))
  const boot = `kovo lab boot --compose-file ${file} --json`
  await advises(pc, [
    [
      'The lab file is gone. Put it back if there is a copy, for example in git. Else run this: Kovo says which file to write',
      boot,
    ],
    ['Once the lab file is back, run setup again', SETUP],
  ])
  const booted = await pc.cli(...boot.split(' ').slice(1, -1))
  assert.ok(booted.data.message.includes(join(pc.repo, file)), booted.stdout)
})

test('a lab file that is there and cannot be read is not gone: setup restores first', async t => {
  const pc = await wentDown(t)
  rmSync(join(pc.repo, LAB_COMPOSE_FILE))
  mkdirSync(join(pc.repo, LAB_COMPOSE_FILE))
  await advises(pc, RESTORE_AGAIN)
})

test('a result of an older Kovo does not say that the lab file is gone: setup restores first', async t => {
  const pc = await wentDown(t)
  rmSync(join(pc.repo, LAB_COMPOSE_FILE))
  const restore = pc.h.setup.labRestore
  pc.h.setup.labRestore = async (...args) => {
    const { labFileGone, ...older } = await restore(...args)
    assert.deepEqual(labFileGone, { boot: 'kovo lab boot --json' })
    return older
  }
  await advises(pc, RESTORE_AGAIN)
})

test('the engine stopped, and the lab file is gone: the engine comes first', async () => {
  const gone = {
    ...{ kind: 'failed', stage: 'validate', fixBy: 'compose_file', services: [], hint: '' },
    labFileGone: { boot: 'kovo lab boot --json' },
  }
  const dead = async () => ({ code: 1, stdout: '', stderr: 'no daemon' })
  const { result, stopped } = await blamingDeadEngine(
    { docker: dead, compose: dead },
    async engine => {
      await engine.docker(['ps'])
      return gone
    },
  )
  assert.equal(stopped, true)
  assert.equal(goneLabFileBoot(result), null)
  assert.equal(goneLabFileBoot(gone), 'kovo lab boot --json')
})

for (const folder of Object.keys(FOLDERS)) {
  for (const [rootFile, what] of Object.entries(ROOT_FILES)) {
    const boot = 'kovo lab boot --json'

    test(`status and setup answer for a lab that ran before: ${folder}${what}`, async t => {
      const pc = await lost(t, folder, rootFile)
      const before = seen(pc.repo)
      const isDown = async () => {
        const status = await pc.cli('status')
        assert.equal(status.envelope.status, 'ok', status.stdout)
        assert.deepEqual(status.data.live, { kind: 'lab_down' })
        assert.deepEqual(commandsOf(status), ['kovo setup --json'])
      }
      const setupSays = async (...flags) => {
        const setup = await pc.cli('setup', ...flags)
        assert.equal(setup.envelope.status, 'lab_boot_failed', setup.stdout)
        assert.match(setup.data.message, NO_LAB_FILE)
        assert.deepEqual(commandsOf(setup), [boot, 'kovo setup --json'])
        assert.equal(setup.data.next.command, boot)
      }
      await isDown()
      await setupSays()
      assert.equal(pc.world.restores, 1)
      await isDown()
      // After a restart of the computer the start job goes on with the lab.
      pc.world.kovo = false
      await setupSays()
      assert.deepEqual([pc.world.kovo, pc.world.restores], [true, 2])
      // The lab step itself, of a setup from the beginning.
      await setupSays('--reset', '--skip-model-key', '--app-current')
      assert.equal(pc.world.restores, 3)
      // The boot that setup names says which file to write.
      const booted = await pc.cli(...boot.split(' ').slice(1, -1))
      assert.ok(booted.data.message.includes(join(pc.repo, LAB_COMPOSE_FILE)), booted.stdout)
      assert.deepEqual(seen(pc.repo), before)
    })
  }

  test(`setup boots, and restores nothing, when no lab ran: ${folder}`, async t => {
    const h = harness(t)
    FOLDERS[folder](join(h.repo, '.kovo'))
    writeFileSync(join(h.repo, ROOT_FILE), 'services: {}\n')
    Object.assign(h.setup, { labEngine: () => engineIn(h.home, () => false), labBoot })
    h.setup.labRestore = async () => assert.fail('no lab to restore')
    const cli = (...args) => h.cli([...args, '--json'], { runner: async () => ok() })
    const first = await cli('setup', '--skip-model-key', '--app-current')
    assert.equal(first.envelope.status, 'lab_file_needed', first.stdout)
    await cli('lab', 'boot', '--compose-file', ROOT_FILE)
    assert.equal(labFileOf(h.home, h.repo), LAB_COMPOSE_FILE)
    rememberRootFile(h.home, h.repo)
    assert.equal(labFileOf(h.home, h.repo), LAB_COMPOSE_FILE)
    const status = await cli('status')
    assert.equal(status.envelope.status, 'ok', status.stdout)
    assert.ok(commandsOf(status).length > 0, status.stdout)
    const setup = await cli('setup')
    assert.equal(setup.envelope.status, 'lab_file_needed', setup.stdout)
    assert.ok(
      setup.data.message.includes(
        `write its lab file: ${join(h.repo, LAB_COMPOSE_FILE)} does not exist yet`,
      ),
      setup.stdout,
    )
    assert.deepEqual(commandsOf(setup), ['kovo lab boot --json'])
  })

  for (const [rootFile, what] of Object.entries(ROOT_FILES))
    test(`setup boots a lab that \`kovo lab down\` removed: ${folder}${what}`, async t => {
      const pc = await lost(t, folder, rootFile)
      const project = labProjectName(pc.repo)
      rmSync(recordPath(pc.home, project))
      forgetStart(pc.home, project)
      Object.assign(pc.world, { down: 'unrecorded', there: false })
      const status = await pc.cli('status')
      assert.deepEqual(status.data.live, { kind: 'lab_down' }, status.stdout)
      const setup = await pc.cli('setup')
      assert.equal(pc.world.restores, 0)
      assert.ok(setup.data.message.includes(join(pc.repo, LAB_COMPOSE_FILE)), setup.stdout)
      assert.ok(
        commandsOf(setup).some(command => command.startsWith('kovo lab boot')),
        setup.stdout,
      )
    })

  test(`the restore that \`kovo up\` starts says what is missing: ${folder}`, async t => {
    const pc = SYSTEMS.macOS.make(t)
    const repo = join(pc.homedir, 'shop')
    writeLab(repo)
    recordBoot(pc.home, repo)
    markStoppedByDown(pc.home, labProjectName(repo), repo)
    loseFolder(repo, folder)
    const before = seen(repo)
    const tasks = []
    const fakes = {
      labEngine: () => engineIn(pc.home),
      mirrorLabRepo: async () => ({ kind: 'mirrored', files: 1 }),
    }
    // The job runs in this process; everything it does is real, except for the engine and the copy.
    const spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
      tasks.push(task)
      await runJobTask(ctx, home, name, task, { ...deps, ...fakes }, startedAt)
      return process.pid
    }
    let said = ''
    const say = text => (said += text)
    const code = await runCli(['up', '--no-wait', '--json'], {
      env: { PATH: join(pc.homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
      ...{ homedir: pc.homedir, cwd: pc.homedir, platform: pc.platform, sleep: async () => {} },
      readTextFile: () => {
        throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
      },
      request: async () => {
        throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      },
      ...{ runner: pc.world.runner, stdout: say, stderr: say, setup: { spawnJob } },
    })
    assert.equal(code, 0, said)
    assert.deepEqual(JSON.parse(said).data.labs, [repo])
    assert.deepEqual(tasks, [{ kind: 'lab_restore', repo, sameApp: null }])
    const { result } = readJob(pc.home, labJobName(repo))
    assert.deepEqual([result.kind, result.stage], ['failed', 'validate'], JSON.stringify(result))
    assert.match(result.hint, NO_LAB_FILE)
    assert.deepEqual(seen(repo), before)
  })
}
