/**
 * A lab belongs to the folder its path led to when it was last started. When the path leads to another folder now, no command starts the
 * lab: `kovo lab boot`, `kovo setup`, `kovo status` and `kovo up` say where the path led and where it leads. The other folder has a lab
 * of its own when somebody names it. A folder made anew at the same real path is the same place.
 * When the last start itself used another folder and the lab's own one is back, Kovo asks whose lab it is, and a yes starts it. It asks
 * the same, once, about every lab whose last start did not write down where the path led, whatever the times of its folder are.
 * A lab without any record of which Docker has a container or a volume is such a lab too: its first start did not end. Without them it is
 * a first boot, which setup does itself.
 * The real commands run; the engine keeps one container per lab, and a boot or a restore is a stand-in that writes down its start.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, win32 } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { JOB_SCHEMA, JOB_STARTING, publishJob } from '../packages/cli/src/background-job.mjs'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import {
  folderNow,
  markKeptByUninstall,
  markStoppedByDown,
  recordStart,
  rememberLabFolder,
} from '../packages/cli/src/lab-folders.mjs'
import { readLabRecord, recordPath, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { beginStart } from '../packages/cli/src/lab-stop.mjs'
import { otherPlace } from '../packages/cli/src/nested-labs.mjs'
import { linksOn } from '../packages/cli/src/path-containment.mjs'
import { labBootTask, labJobName, startStoppedLabs } from '../packages/cli/src/setup-jobs.mjs'
import { leftByOlderKovo, nothingFromOlderKovo } from './helpers/older-kovo.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { startForTest } from './helpers/spawn-async.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const SKIP_KEY = ['setup', '--skip-model-key']

/** An engine that keeps one container for each lab that was started. */
function engineOf(homedir) {
  /** @type {Map<string, boolean>} whether it runs, by project */
  const labs = new Map()
  /** The volume of a lab, by project. @type {Map<string, string>} */
  const volumes = new Map()
  /** The listing that Docker does not answer. @type {{ to: string | null }} */
  const deaf = { to: null }
  const docker = async args => {
    const cmd = args.join(' ')
    if (deaf.to !== null && cmd.startsWith(deaf.to))
      return { code: 1, stdout: '', stderr: 'the Docker daemon is not there' }
    if (cmd.startsWith('volume ls'))
      return ok(
        [...volumes].flatMap(([name, of]) => (cmd.includes(name) ? [`${of}\n`] : [])).join(''),
      )
    if (cmd.startsWith('volume rm'))
      for (const [name, of] of volumes) if (args.includes(of)) volumes.delete(name)
    const project = [...labs.keys()].find(name => cmd.includes(name))
    if (args[0] === 'stop' && project) labs.set(project, false)
    if (args[0] === 'rm' && project) labs.delete(project)
    if (args[0] === 'ps' && project && cmd.includes(`com.docker.compose.project=${project}`))
      return ok(labs.get(project) || args[1].includes('a') ? `web-of-${project}\n` : '')
    if (cmd.startsWith('container inspect') && project) {
      const Status = labs.get(project) ? 'running' : 'exited'
      const state = { Status, ExitCode: 0, Error: '', StartedAt: '2026-01-01T00:00:00Z' }
      const policy = { Name: 'no', MaximumRetryCount: 0 }
      const networks = { 'kovo:start-this-lab-with-kovo-lab-boot': { NetworkID: '' } }
      const id = `web-of-${project}`
      return ok(`${JSON.stringify({ id, policy, state, mode: 'default', networks })}\n`)
    }
    return ok()
  }
  const sandbox = {
    ...{ homedir, env: {}, now: () => 0, sleep: async () => {}, err: () => {} },
    runner: async () => ok(),
  }
  return { labs, volumes, deaf, engine: { docker, compose: async () => ok(), sandbox } }
}

function writeLab(repo) {
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: web:1\n')
  // From before setup began: setup leaves a lab alone whose files changed since.
  utimesSync(join(repo, LAB_COMPOSE_FILE), 1, 1)
}

const recordOf = repo => ({
  ...{ projectId: '00000000-0000-4000-8000-0000000000ca', origin: 'http://web:3000' },
  ...{ hostPorts: [], database: { kind: 'none' } },
  restore: {
    ...{ args: ['-p', 'x'], override: '{}', service: 'web', network: 'n', alias: 'a' },
    ...{ root: repo, composeFile: LAB_COMPOSE_FILE },
  },
})

/** Setup is finished for the app in `top/code/shop`, and its lab runs. `git`: whether `top/code` is a git repository. */
async function finished(t, { git = false, prepare = () => {} } = {}) {
  const h = harness(t)
  const top = realpathSync(dirname(h.repo))
  const code = join(top, 'code')
  prepare(top)
  const shop = join(code, 'shop')
  writeLab(shop)
  if (git) mkdirSync(join(code, '.git'))
  const { labs, volumes, deaf, engine } = engineOf(h.home)
  /** Each start of a lab: which kind, and of which app folder. */
  const starts = []
  const start =
    kind =>
    async (_ctx, { repo }) => {
      starts.push([kind, repo])
      labs.set(labProjectName(repo), true)
      await beginStart(engine, h.home, labProjectName(repo), repo, LAB_COMPOSE_FILE)
      writeLabRecord(h.home, labProjectName(repo), recordOf(repo))
      return {
        ...{ kind: 'ready', origin: 'http://web:3000', projectId: 'project-1', vendors: [] },
        ...{
          services: [{ name: 'web', healthy: true }],
          blockedHosts: [],
          baseImageRegistries: [],
        },
        ...{ buildHosts: { kind: 'not_built' }, warnings: [] },
      }
    }
  const isRunning = repo => labs.get(labProjectName(repo)) === true
  Object.assign(h.setup, {
    // The real choice of a folder, not the harness's fixed one.
    ...{ resolveChoice: undefined, listCandidates: undefined },
    labEngine: () => engine,
    labLive: async (_ctx, _engine, _home, repo) => {
      if (!existsSync(recordPath(h.home, labProjectName(repo)))) return { kind: 'unrecorded' }
      return isRunning(repo) ? { kind: 'live' } : { kind: 'down', reason: 'it exited' }
    },
    ...{ labBoot: start('boot'), labRestore: start('restore') },
  })
  const cli = (...args) => h.cli([...args, '--json'], { cwd: top, runner: async () => ok() })
  const done = await cli(...SKIP_KEY, '--app-folder', shop)
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual(starts.splice(0), [['boot', shop]])
  return {
    ...h,
    h,
    cli,
    labs,
    volumes,
    deaf,
    engine,
    isRunning,
    shop,
    starts,
    top,
    project: labProjectName(shop),
  }
}

const boot = (pc, ...more) => pc.cli('lab', 'boot', '--repo', pc.shop, ...more)

/** The answer names the path, where it led and where it leads, and no command starts the lab. */
function saysElsewhere(pc, answer, status, { from = pc.shop, to }) {
  assert.equal(answer.envelope.status, status, answer.stdout)
  assert.ok(answer.data.message.includes(`the lab of ${pc.shop}: that path leads to ${to} now`))
  if (from !== null)
    assert.ok(answer.data.message.includes(`and led to ${from} when`), answer.stdout)
  assert.match(answer.data.message, /Put the folder back, or name the other folder itself/)
  assert.deepEqual(pc.starts, [])
  assert.equal(pc.isRunning(pc.shop), false)
}

/** `kovo status` and `kovo setup` say the same, and suggest no boot of a lab. */
async function setupSaysElsewhere(pc, led) {
  for (const [command, status] of [
    ['status', 'ok'],
    ['setup', 'needs_human'],
    ['status', 'ok'],
  ]) {
    const answer = await pc.cli(command)
    saysElsewhere(pc, answer, status, led)
    assert.doesNotMatch(answer.stdout, /kovo lab boot/)
    assert.equal(answer.data.complete, false)
    assert.deepEqual(answer.data.live, { kind: 'lab_led_elsewhere' })
    assert.equal(answer.data.next.command, 'kovo setup --json')
    const commands = answer.envelope.remediation.map(fix => fix.command)
    assert.ok(commands.includes(`kovo setup --json --app-folder ${led.to}`), answer.stdout)
  }
}

for (const git of [true, false]) {
  const where = git ? 'in a git repository' : 'outside of git'

  test(`${where}: a path that leads to another app starts nothing, and that app has a lab of its own`, async t => {
    const pc = await finished(t, { git })
    const other = join(pc.top, 'other')
    writeLab(other)
    writeFileSync(join(other, '.kovo/lab.json'), '{}')
    utimesSync(join(other, '.kovo/lab.json'), 1, 1)
    renameSync(pc.shop, `${pc.shop}-before`)
    symlinkSync(other, pc.shop)
    // What a start of Kovo has to bring back is still on record afterwards.
    markStoppedByDown(pc.home, pc.project, pc.shop)
    pc.engine.docker(['stop', pc.project])
    for (const more of [[], ['--force'], ['--plan', '--service', 'web', '--port', '3000']]) {
      const refused = await boot(pc, ...more)
      saysElsewhere(pc, refused, 'lab_boot_failed', { to: other })
      assert.deepEqual(
        refused.envelope.remediation.map(fix => fix.command),
        [`kovo lab boot --repo ${other} --json`],
      )
    }
    // Also from inside of it: there the system says the real path.
    const inside = await pc.h.cli(['lab', 'boot', '--json'], {
      ...{ cwd: other, runner: async () => ok() },
    })
    saysElsewhere(pc, inside, 'lab_boot_failed', { to: other })
    assert.ok(existsSync(join(pc.home, 'labs', `${pc.project}.stopped-by-down`)))
    await setupSaysElsewhere(pc, { to: other })

    const own = await pc.cli('lab', 'boot', '--repo', other)
    assert.equal(own.envelope.status, 'ok', own.stdout)
    assert.deepEqual(pc.starts.splice(0), [['boot', other]])
    assert.equal(own.data.labRepo.path, other)
    const chosen = await pc.cli('setup', '--app-folder', other)
    assert.match(chosen.data.message, new RegExp(`Kovo now tests ${other} instead of ${pc.shop}`))
    assert.equal(chosen.data.complete, true, chosen.stdout)
  })

  test(`${where}: a path that leads to a folder without a lab file does not ask for one there`, async t => {
    const pc = await finished(t, { git })
    const empty = join(pc.top, 'empty')
    mkdirSync(empty)
    renameSync(pc.shop, `${pc.shop}-before`)
    symlinkSync(empty, pc.shop)
    // It ran until now. What Kovo does not start, it does not leave running either.
    assert.equal(pc.isRunning(pc.shop), true)
    saysElsewhere(pc, await boot(pc), 'lab_boot_failed', { to: empty })
    await setupSaysElsewhere(pc, { to: empty })
    assert.equal(existsSync(join(empty, '.kovo')), false)

    unlinkSync(pc.shop)
    renameSync(`${pc.shop}-before`, pc.shop)
    const status = await pc.cli('status')
    assert.doesNotMatch(status.data.message, /that path leads/)
    const back = await pc.cli('setup')
    assert.equal(back.data.complete, true, back.stdout)
    assert.deepEqual(pc.starts, [['restore', pc.shop]])
  })

  test(`${where}: a repository that was moved and linked back is named by its new path`, async t => {
    const pc = await finished(t, { git })
    const code = dirname(pc.shop)
    renameSync(code, join(pc.top, 'disk'))
    symlinkSync(join(pc.top, 'disk'), code)
    const to = join(pc.top, 'disk/shop')
    saysElsewhere(pc, await boot(pc), 'lab_boot_failed', { to })
    await setupSaysElsewhere(pc, { to })
    const own = await pc.cli('lab', 'boot', '--repo', to)
    assert.equal(own.envelope.status, 'ok', own.stdout)
    assert.deepEqual(pc.starts, [['boot', to]])
  })

  test(`${where}: a folder that was made anew at the same place starts`, async t => {
    const pc = await finished(t, { git })
    renameSync(pc.shop, `${pc.shop}-before`)
    writeLab(pc.shop)
    const again = await boot(pc)
    assert.equal(again.envelope.status, 'ok', again.stdout)
    assert.deepEqual(pc.starts, [['boot', pc.shop]])
  })
}

test('a link on the way that was always there does not count, also with a folder made anew below it', async t => {
  const pc = await finished(t, {
    prepare: top => {
      mkdirSync(join(top, 'disk'))
      symlinkSync(join(top, 'disk'), join(top, 'code'))
    },
  })
  assert.equal((await boot(pc, '--force')).envelope.status, 'ok')
  renameSync(pc.shop, `${pc.shop}-before`)
  writeLab(pc.shop)
  assert.equal((await boot(pc, '--force')).envelope.status, 'ok')
  assert.equal(pc.starts.length, 2)

  // The same link, to another place.
  pc.starts.length = 0
  writeLab(join(pc.top, 'disk-2/shop'))
  unlinkSync(join(pc.top, 'code'))
  symlinkSync(join(pc.top, 'disk-2'), join(pc.top, 'code'))
  const led = { from: join(pc.top, 'disk/shop'), to: join(pc.top, 'disk-2/shop') }
  saysElsewhere(pc, await boot(pc), 'lab_boot_failed', led)
})

test('a link that leads nowhere is named too, without a command for that place', async t => {
  const pc = await finished(t)
  renameSync(pc.shop, `${pc.shop}-before`)
  symlinkSync(join(pc.top, 'nowhere'), pc.shop)
  const refused = await boot(pc)
  saysElsewhere(pc, refused, 'lab_boot_failed', { to: join(pc.top, 'nowhere') })
  assert.deepEqual(refused.envelope.remediation, [])
})

/** Another app comes to the path of the lab, through a link. */
function linkOther(pc) {
  const other = join(pc.top, 'other')
  writeLab(other)
  renameSync(pc.shop, `${pc.shop}-before`)
  symlinkSync(other, pc.shop)
  return other
}
const startedIn = pc => join(pc.home, 'labs', `${pc.project}.started-in`)
const writtenPlace = pc =>
  existsSync(startedIn(pc)) ? (JSON.parse(readFileSync(startedIn(pc), 'utf8')).real ?? null) : null

/** What an older Kovo left on record of the lab: which folder it was, or not even that. */
const OLDER = {
  'the mark of the folder': pc => {
    const { real, ...mark } = JSON.parse(readFileSync(startedIn(pc), 'utf8'))
    assert.equal(typeof real, 'string')
    writeFileSync(startedIn(pc), JSON.stringify(mark))
  },
  'the path only': pc => {
    rememberLabFolder(pc.home, pc.project, pc.shop)
    rmSync(startedIn(pc))
  },
}

test('a start that did not write down the real path never refuses: it is asked about once', async t => {
  // The app was always named through a link.
  const pc = await finished(t, {
    prepare: top => {
      mkdirSync(join(top, 'code'))
      mkdirSync(join(top, 'clone'))
      symlinkSync(join(top, 'clone'), join(top, 'code/shop'))
    },
  })
  const [clone, other] = [join(pc.top, 'clone'), join(pc.top, 'other')]
  const started = startedIn(pc)
  const forget = (from, instead) => {
    const { real, ...mark } = JSON.parse(readFileSync(started, 'utf8'))
    assert.equal(real, from)
    writeFileSync(started, JSON.stringify({ ...mark, ...instead }))
  }
  const starts = async (to, ...more) => {
    const answer = await boot(pc, ...more)
    assert.equal(answer.envelope.status, 'ok', answer.stdout)
    assert.deepEqual(pc.starts.splice(0), [['boot', pc.shop]])
    assert.equal(writtenPlace(pc), to)
  }
  const askedOnce = async (to, ...more) => {
    const asked = await boot(pc, ...more)
    assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
    assert.ok(asked.data.message.includes(`It leads to ${to} now. Is that the app`), asked.stdout)
    assert.deepEqual(
      asked.envelope.remediation.map(fix => fix.command),
      [`kovo lab boot --repo ${pc.shop} --same-app --json`],
    )
    assert.deepEqual([pc.starts, writtenPlace(pc)], [[], null])
    await starts(to, '--same-app', ...more)
    // From here on Kovo knows the place.
    await starts(to, '--force')
  }
  // The folder is made anew at the same target, as by a fresh clone. The link never changed.
  for (const [at, [instead, ...more]] of [[{}], [{}, '--force'], [{ real: null }]].entries()) {
    forget(clone, instead)
    renameSync(clone, `${clone}-before-${at}`)
    writeLab(clone)
    await askedOnce(clone, ...more)
  }
  // Once the place is written down, a folder made anew there starts without a question.
  renameSync(clone, `${clone}-before`)
  writeLab(clone)
  await starts(clone)

  // Nothing says whether the link led to another folder before.
  forget(clone, {})
  writeLab(other)
  unlinkSync(pc.shop)
  symlinkSync(other, pc.shop)
  await askedOnce(other)

  // The lab has started: from here on, Kovo knows where the path led, and no answer starts it elsewhere.
  unlinkSync(pc.shop)
  symlinkSync(clone, pc.shop)
  for (const more of [[], ['--same-app']])
    saysElsewhere(pc, await boot(pc, ...more), 'lab_boot_failed', { from: other, to: clone })

  // The same with a link above the folder.
  forget(other, {})
  unlinkSync(pc.shop)
  renameSync(dirname(pc.shop), join(pc.top, 'disk'))
  symlinkSync(join(pc.top, 'disk'), dirname(pc.shop))
  writeLab(pc.shop)
  await askedOnce(join(pc.top, 'disk/shop'))
})

const OTHER_FILE = '.kovo/other.yml'

/** The lab of `finished`, started with a lab file of another name. `files`: the lab file of every boot from then on. */
async function withOtherFile(t) {
  const pc = await finished(t)
  const files = []
  const { labBoot: start } = pc.setup
  pc.setup.labBoot = async (ctx, input) => {
    files.push(input.composeFile)
    return start(ctx, input)
  }
  const addFile = repo => renameSync(join(repo, LAB_COMPOSE_FILE), join(repo, OTHER_FILE))
  addFile(pc.shop)
  const booted = await boot(pc, '--compose-file', OTHER_FILE)
  assert.equal(booted.envelope.status, 'ok', booted.stdout)
  assert.deepEqual([files.splice(0), pc.starts.splice(0)], [[OTHER_FILE], [['boot', pc.shop]]])
  /** Run a command as it was printed: it boots the lab of `repo` with its lab file. */
  const asPrinted = async (command, repo) => {
    const args = command.split(' ').slice(1, -1)
    const answer = await pc.cli(...args)
    assert.equal(answer.envelope.status, 'ok', answer.stdout)
    assert.deepEqual([files.splice(0), pc.starts.splice(0)], [[OTHER_FILE], [['boot', repo]]])
  }
  return { ...pc, files, addFile, asPrinted }
}

test('the question about an unclear folder names the lab file when it is not the usual one', async t => {
  const pc = await withOtherFile(t)
  OLDER['the mark of the folder'](pc)
  pc.addFile(linkOther(pc))
  pc.engine.docker(['stop', pc.project])
  const command = `kovo lab boot --repo ${pc.shop} --compose-file ${OTHER_FILE} --same-app --json`
  // With `--full` and in the plain text, an answer may say a long command twice.
  for (const step of ['status', 'setup']) {
    const asked = await pc.cli(step, '--full')
    assert.equal(asked.envelope.remediation[0].command, command, asked.stdout)
    assert.ok(asked.data.message.includes(`\`${command}\``), asked.stdout)
  }
  const inText = async (...more) => {
    const args = ['lab', 'boot', '--repo', pc.shop, ...more]
    const asked = await pc.h.cli(args, { cwd: pc.top, runner: async () => ok() })
    return [
      ...new Set(
        (asked.stdout + asked.stderr).match(/kovo lab boot [^`\n]*--same-app(?: --json)?/g),
      ),
    ]
  }
  // A person types it without `--json`.
  const typed = command.replace(' --json', '')
  assert.deepEqual(await inText(), [typed])
  assert.deepEqual(await inText('--compose-file', OTHER_FILE), [typed])
  // The call names the usual lab file, which is there too: that one is asked about.
  writeLab(pc.shop)
  assert.deepEqual(await inText('--compose-file', LAB_COMPOSE_FILE), [
    `kovo lab boot --repo ${pc.shop} --same-app`,
  ])
  await pc.asPrinted(command, pc.shop)
})

test('the question about a lab that was started with another folder names the lab file when it is not the usual one', async t => {
  const pc = await withOtherFile(t)
  OLDER['the path only'](pc)
  pc.addFile(linkOther(pc))
  await pc.asPrinted(
    `kovo lab boot --repo ${pc.shop} --compose-file ${OTHER_FILE} --same-app --json`,
    pc.shop,
  )
  putBack(pc)
  const command = `kovo lab boot --repo ${pc.shop} --compose-file ${OTHER_FILE} --same-app --json`
  for (const more of [[], ['--compose-file', OTHER_FILE], ['--compose-file', '.kovo/slip.yml']]) {
    // As in the test above: the plain text, which may say a long command twice.
    const args = ['lab', 'boot', '--repo', pc.shop, ...more]
    const asked = await pc.h.cli(args, { cwd: pc.top, runner: async () => ok() })
    const said = asked.stdout + asked.stderr
    assert.match(said, /used another folder/)
    const commands = said.match(/kovo lab boot [^`\n]*--same-app(?: --json)?/g)
    assert.deepEqual([...new Set(commands)], [command.replace(' --json', '')])
    assert.deepEqual(pc.starts, [])
  }
  await pc.asPrinted(command, pc.shop)
})

test('the refusal for a swapped path names the lab file of the other folder when it is not the usual one', async t => {
  const pc = await withOtherFile(t)
  const other = linkOther(pc)
  const command = `kovo lab boot --repo ${other} --compose-file ${OTHER_FILE} --json`
  const offered = async (...more) => {
    const refused = await boot(pc, ...more)
    saysElsewhere(pc, refused, 'lab_boot_failed', { to: other })
    return refused.envelope.remediation.map(fix => fix.command)
  }
  // It has the usual one only.
  assert.deepEqual(await offered(), [`kovo lab boot --repo ${other} --json`])
  // The one that this lab was started with is there.
  pc.addFile(other)
  assert.deepEqual(await offered(), [command])
  assert.deepEqual(await offered('--compose-file', OTHER_FILE), [command])
  await pc.asPrinted(command, other)
  // From here on that folder has a lab of its own, and a lab file that Kovo knows.
  writeLab(other)
  assert.deepEqual(await offered('--compose-file', '.kovo/slip.yml'), [command])
})

/** What runs behind a link is stopped, with its containers kept, and setup asks whose lab it is. */
async function setupStopsIt(pc, now) {
  const asked = await pc.cli('setup')
  assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
  const said = asked.envelope.warnings.filter(({ code }) => code === 'lab_stopped')
  assert.equal(said.length, 1, asked.stdout)
  assert.ok(
    said[0].message.startsWith(`The lab of ${pc.shop} runs, and its path leads to ${now} now: `),
    said[0].message,
  )
  assert.doesNotMatch(asked.stdout, /Docker started/)
  assert.deepEqual([pc.labs.get(pc.project), pc.starts], [false, []])
}

for (const [what, makeOlder] of Object.entries(OLDER)) {
  for (const git of [true, false])
    test(`${git ? 'in a git repository' : 'outside of git'}: a link that is newer than the lab of an older Kovo is asked about (on record: ${what})`, async t => {
      const pc = await finished(t, { git })
      makeOlder(pc)
      renameSync(dirname(pc.shop), join(pc.top, 'disk'))
      symlinkSync(join(pc.top, 'disk'), dirname(pc.shop))
      await setupStopsIt(pc, join(pc.top, 'disk/shop'))
      assert.equal(writtenPlace(pc), null)

      const command = `kovo lab boot --repo ${pc.shop} --same-app --json`
      for (const [args, status] of [
        [['status'], 'ok'],
        [['setup'], 'needs_human'],
        [['lab', 'boot', '--repo', pc.shop], 'needs_human'],
        [['lab', 'boot', '--repo', pc.shop, '--force'], 'needs_human'],
      ]) {
        const asked = await pc.cli(...args)
        assert.equal(asked.envelope.status, status, asked.stdout)
        assert.ok(asked.data.message.includes(`It leads to ${join(pc.top, 'disk/shop')} now.`))
        assert.match(asked.data.message, /Is that the app this lab was started with\?/)
        assert.equal(asked.envelope.remediation[0].command, command)
        if (args[0] !== 'lab') assert.deepEqual(asked.data.live, { kind: 'lab_folder_unclear' })
      }
      assert.deepEqual([pc.starts, writtenPlace(pc)], [[], null])

      const started = await pc.cli('lab', 'boot', '--repo', pc.shop, '--same-app')
      assert.equal(started.envelope.status, 'ok', started.stdout)
      assert.deepEqual(pc.starts, [['boot', pc.shop]])
      assert.equal(writtenPlace(pc), join(pc.top, 'disk/shop'))
      assert.equal((await boot(pc, '--force')).envelope.status, 'ok')
    })
}

/** What is at the path of a lab after an update. `links`: those on the path; `now`: where it leads; both as the question names them. */
const FOLDERS = {
  'nothing changed': {
    change: pc => ({ links: [], now: pc.shop }),
  },
  'nothing changed below a link that was always there': {
    prepare: top => belowLink(top),
    change: pc => ({
      links: [[join(pc.top, 'code'), join(pc.top, 'disk')]],
      now: join(pc.top, 'disk/shop'),
    }),
  },
  'the path became a link': {
    change: pc => {
      const other = linkOther(pc)
      return { links: [[pc.shop, other]], now: other }
    },
  },
  'a link that was made before the lab was moved into place': {
    prepare: top => {
      writeLab(join(top, 'other'))
      symlinkSync(join(top, 'other'), join(top, 'ready'))
    },
    change: pc => {
      renameSync(pc.shop, `${pc.shop}-before`)
      renameSync(join(pc.top, 'ready'), pc.shop)
      return { links: [[pc.shop, join(pc.top, 'other')]], now: join(pc.top, 'other') }
    },
  },
  'a folder that holds a link from before the lab was moved into place': {
    prepare: top => {
      writeLab(join(top, 'other'))
      mkdirSync(join(top, 'code-2'))
      symlinkSync(join(top, 'other'), join(top, 'code-2/shop'))
    },
    change: pc => {
      renameSync(join(pc.top, 'code'), join(pc.top, 'code-1'))
      renameSync(join(pc.top, 'code-2'), join(pc.top, 'code'))
      return { links: [[pc.shop, join(pc.top, 'other')]], now: join(pc.top, 'other') }
    },
  },
  'a plain folder is in its place': {
    change: pc => {
      renameSync(pc.shop, `${pc.shop}-before`)
      writeLab(pc.shop)
      return { links: [], now: pc.shop }
    },
  },
  'a plain folder that was made before the lab was moved into place': {
    prepare: top => writeLab(join(top, 'ready')),
    change: pc => {
      renameSync(pc.shop, `${pc.shop}-before`)
      renameSync(join(pc.top, 'ready'), pc.shop)
      return { links: [], now: pc.shop }
    },
  },
}

/** The question names the links on the path, then the place it leads to, and only then the command. */
function asksWhose(pc, text, { links, now }) {
  const parts = [
    `whether the lab of ${pc.shop} still belongs to the folder at that path`,
    ...(links.length === 0 ? ['No link is on that path'] : []),
    ...links.map(([at, to]) => `${at} is a link to ${to}`),
    `It leads to ${now} now. Is that the app this lab was started with?`,
    `\`kovo lab boot --repo ${pc.shop} --same-app --json\``,
  ]
  const places = parts.map(part => text.indexOf(part))
  assert.ok(!places.includes(-1), text)
  assert.deepEqual(
    places,
    places.toSorted((a, b) => a - b),
    text,
  )
}

for (const [record, makeOlder] of Object.entries(OLDER))
  for (const [what, { prepare, change }] of Object.entries(FOLDERS))
    test(`a lab without a record of its folder starts only after a yes: ${what} (on record: ${record})`, async t => {
      const pc = await finished(t, { prepare })
      makeOlder(pc)
      const led = change(pc)
      const project = readLabRecord(pc.home, pc.project)
      const running = labNotes(pc.home)
      // One that runs is left running in a plain folder only.
      if (led.links.length > 0) await setupStopsIt(pc, led.now)
      else {
        const runs = await pc.cli('setup')
        assert.equal(runs.data.complete, true, runs.stdout)
        assert.deepEqual([pc.isRunning(pc.shop), labNotes(pc.home)], [true, running])
        pc.engine.docker(['stop', pc.project])
      }
      markStoppedByDown(pc.home, pc.project, pc.shop)
      const before = labNotes(pc.home)
      const said = []
      for (const [args, status] of [
        [['status'], 'ok'],
        [['setup'], 'needs_human'],
        [['lab', 'boot', '--repo', pc.shop], 'needs_human'],
        [['lab', 'boot', '--repo', pc.shop, '--force'], 'needs_human'],
        // By the real path of the folder it is the same question, and no second lab.
        [['lab', 'boot', '--repo', led.now], 'needs_human'],
        [['status'], 'ok'],
      ]) {
        const asked = await pc.cli(...args)
        assert.equal(asked.envelope.status, status, asked.stdout)
        asksWhose(pc, asked.data.message, led)
        const [{ command }] = asked.envelope.remediation
        assert.equal(command, `kovo lab boot --repo ${pc.shop} --same-app --json`)
        if (args[0] !== 'lab') assert.deepEqual(asked.data.live, { kind: 'lab_folder_unclear' })
        assert.deepEqual([pc.starts, labNotes(pc.home)], [[], before])
      }
      const ctx = { now: () => 0, sleep: async () => {}, platform: 'linux' }
      const deps = { spawnJob: () => async () => assert.fail('nothing to start') }
      const { starting, off } = await startStoppedLabs(ctx, pc.home, deps, null)
      assert.deepEqual([starting, off.length], [[], 1])
      asksWhose(pc, off[0].reason, led)
      assert.deepEqual(labNotes(pc.home), before)

      const yes = await boot(pc, '--same-app')
      assert.equal(yes.envelope.status, 'ok', yes.stdout)
      assert.deepEqual([pc.starts.splice(0), writtenPlace(pc)], [[['boot', pc.shop]], led.now])
      assert.equal(readLabRecord(pc.home, pc.project).projectId, project.projectId)
      // From here on it comes back by itself.
      pc.engine.docker(['stop', pc.project])
      const back = await pc.cli('setup')
      assert.equal(back.data.complete, true, back.stdout)
      assert.deepEqual(pc.starts, [['restore', pc.shop]])
    })

test('a lab inside the folder of another app starts only after a yes, whichever app setup is for', async t => {
  const pc = await finished(t)
  const [inner, third] = [join(pc.shop, 'api'), join(pc.top, 'third')]
  for (const repo of [inner, third]) writeLab(repo)
  const project = labProjectName(inner)
  assert.equal((await pc.cli('lab', 'boot', '--repo', inner)).envelope.status, 'ok')
  pc.starts.length = 0
  const lab = { ...pc, shop: inner, project }
  OLDER['the path only'](lab)
  pc.engine.docker(['stop', project])
  const own = () =>
    Object.fromEntries(Object.entries(labNotes(pc.home)).filter(([name]) => name.includes(project)))
  const before = own()

  const other = await pc.cli('setup', '--app-folder', third)
  assert.equal(other.data.complete, true, other.stdout)
  assert.deepEqual([pc.starts.splice(0), own()], [[['boot', third]], before])
  const led = { links: [], now: inner }
  for (const args of [['--app-folder', inner], []]) {
    const asked = await pc.cli('setup', ...args)
    assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
    asksWhose(lab, asked.data.message, led)
    assert.deepEqual([pc.starts, own()], [[], before])
  }
  assert.equal((await boot(lab, '--same-app')).envelope.status, 'ok')
  assert.deepEqual([pc.starts, writtenPlace(lab)], [[['boot', inner]], inner])
})

test('a lab without a record of its folder is asked about too when its lab file is gone, and runs on', async t => {
  const pc = await finished(t)
  OLDER['the path only'](pc)
  rmSync(join(pc.shop, LAB_COMPOSE_FILE))
  const before = labNotes(pc.home)
  assert.equal((await pc.cli('setup')).data.complete, true)
  assert.equal(pc.isRunning(pc.shop), true)
  pc.engine.docker(['stop', pc.project])
  for (const args of [['setup'], ['lab', 'boot', '--repo', pc.shop]]) {
    const asked = await pc.cli(...args)
    assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
    asksWhose(pc, asked.data.message, { links: [], now: pc.shop })
  }
  assert.deepEqual([pc.starts, labNotes(pc.home)], [[], before])
})

test('a lab that an uninstall kept, without a record of its folder, starts after a new install only after a yes', async t => {
  const pc = await finished(t)
  OLDER['the path only'](pc)
  pc.engine.docker(['stop', pc.project])
  markKeptByUninstall(pc.home, pc.project, null)
  rmSync(pc.h.stateFile)
  const before = labNotes(pc.home)
  for (const args of [[...SKIP_KEY, '--app-folder', pc.shop], ['status'], ['setup']]) {
    const asked = await pc.cli(...args)
    asksWhose(pc, asked.data.message, { links: [], now: pc.shop })
    assert.deepEqual([pc.starts, labNotes(pc.home)], [[], before])
  }
  assert.equal((await boot(pc, '--same-app')).envelope.status, 'ok')
  assert.deepEqual(pc.starts, [['boot', pc.shop]])
})

test('a lab that nobody started is not asked about', async t => {
  const pc = await finished(t)
  const fresh = join(pc.top, 'fresh')
  writeLab(join(pc.top, 'real-fresh'))
  rememberLabFolder(pc.home, labProjectName(fresh), fresh)
  symlinkSync(join(pc.top, 'real-fresh'), fresh)
  assert.deepEqual(folderNow(pc.home, labProjectName(fresh), fresh), { kind: 'same' })
  assert.equal((await pc.cli('lab', 'boot', '--repo', fresh)).envelope.status, 'ok')
})

test('Kovo does not bring back by itself a lab whose folder is unclear, and a yes in a terminal starts it', async t => {
  const pc = await finished(t)
  OLDER['the path only'](pc)
  const other = linkOther(pc)
  pc.engine.docker(['stop', pc.project])
  markStoppedByDown(pc.home, pc.project, pc.shop)
  const ctx = { now: () => 0, sleep: async () => {}, platform: 'linux' }
  const deps = { spawnJob: () => async () => assert.fail('nothing to start') }
  const { starting, off } = await startStoppedLabs(ctx, pc.home, deps, null)
  assert.deepEqual([starting, off.length], [[], 1])
  assert.ok(off[0].reason.includes(`It leads to ${other} now.`))

  const inTerminal = async answer => {
    const asked = []
    const ask = async question => (asked.push(question), answer)
    await pc.h.cli(['setup'], { cwd: pc.top, runner: async () => ok(), setup: { ask } })
    assert.equal(asked.length, 1)
    const link = `On that path, ${pc.shop} is a link to ${other}, and that path leads to ${other} now.`
    assert.ok(asked[0].includes(`${link} Is that the same app`), asked[0])
  }
  await inTerminal('')
  assert.deepEqual([pc.starts, writtenPlace(pc)], [[], null])
  await inTerminal('y')
  assert.deepEqual([pc.starts, writtenPlace(pc)], [[['restore', pc.shop]], other])
})

test('the refusal says where the lab goes on with its data, and where one starts empty', async t => {
  const pc = await finished(t)
  const moved = join(pc.top, 'moved')
  renameSync(pc.shop, moved)
  symlinkSync(moved, pc.shop)
  const back = `With the folder itself back at ${pc.shop}, this lab goes on with its data; `
  for (const said of [await boot(pc), await pc.cli('status'), await pc.cli('setup')])
    assert.ok(said.data.message.includes(`${back}under ${moved} it starts empty.`), said.stdout)
  assert.equal((await pc.cli('lab', 'boot', '--repo', moved)).envelope.status, 'ok')
  const again = await boot(pc)
  assert.ok(again.data.message.includes(`${back}${moved} has a lab of its own, with other data.`))
})

test('what Kovo brings back by itself stays off, and comes back once the folder is back', async t => {
  const pc = await finished(t)
  const other = join(pc.top, 'other')
  writeLab(other)
  renameSync(pc.shop, `${pc.shop}-before`)
  symlinkSync(other, pc.shop)
  markStoppedByDown(pc.home, pc.project, pc.shop)
  // As after an update or a restart of the computer: the start job brings Kovo back, and goes on with its labs.
  let healthy = false
  const { startStack } = pc.setup
  pc.setup.checkHealth = async () => ({ ok: healthy, status: healthy ? 200 : 0 })
  pc.setup.startStack = async () => {
    healthy = true
    return startStack()
  }
  const back = await pc.cli('setup')
  assert.equal(healthy, true)
  saysElsewhere(pc, back, 'needs_human', { to: other })

  let time = 0
  const ctx = { now: () => time, sleep: async ms => void (time += ms), platform: 'linux' }
  const jobs = []
  const deps = {
    spawnJob: () => async (_home, name) => {
      jobs.push(name)
      return process.pid
    },
  }
  const mark = join(pc.home, 'labs', `${pc.project}.stopped-by-down`)
  // The setup call above stopped the lab, which is the last word on it.
  markStoppedByDown(pc.home, pc.project, pc.shop)
  const { starting, off } = await startStoppedLabs(ctx, pc.home, deps, null)
  assert.deepEqual([starting, off.map(({ repo }) => repo), jobs], [[], [pc.shop], []])
  assert.ok(off[0].reason.includes(`leads to ${other} now`))
  assert.ok(existsSync(mark))

  unlinkSync(pc.shop)
  renameSync(`${pc.shop}-before`, pc.shop)
  assert.deepEqual((await startStoppedLabs(ctx, pc.home, deps, null)).starting, [pc.shop])
  assert.equal(jobs.length, 1)
})

test('kovo up says of a lab whose path leads elsewhere that it stays off', async t => {
  const pc = SYSTEMS.macOS.make(t)
  const top = realpathSync(pc.homedir)
  const [shop, other] = [join(top, 'shop'), join(top, 'other')]
  for (const repo of [shop, other]) writeLab(repo)
  const project = labProjectName(shop)
  recordStart(pc.home, project, shop, LAB_COMPOSE_FILE)
  writeLabRecord(pc.home, project, recordOf(shop))
  markStoppedByDown(pc.home, project, shop)
  renameSync(shop, `${shop}-before`)
  symlinkSync(other, shop)
  const up = await pc.cli('up', '--no-wait', '--json')
  assert.equal(up.code, 0, up.said)
  assert.deepEqual(up.envelope.data.labs, [])
  const [warning] = up.envelope.warnings.filter(({ code }) => code === 'lab_led_elsewhere')
  assert.ok(warning.message.includes(`leads to ${other} now, and led to ${shop} when`), up.said)
  assert.ok((await pc.cli('up', '--no-wait')).said.includes(warning.message))
  assert.ok(existsSync(join(pc.home, 'labs', `${project}.stopped-by-down`)))
})

test('in a terminal, setup does not ask to start a lab whose path leads elsewhere', async t => {
  const pc = await finished(t)
  await pc.cli('lab', 'stop', '--app-folder', pc.shop)
  mkdirSync(join(pc.top, 'other'))
  renameSync(pc.shop, `${pc.shop}-before`)
  symlinkSync(join(pc.top, 'other'), pc.shop)
  const ask = async question => assert.fail(question)
  const { stdout, stderr } = await pc.h.cli(['setup'], {
    ...{ cwd: pc.top, runner: async () => ok(), setup: { ask } },
  })
  assert.match(stdout + stderr, /that path leads to \S+other now/)
  assert.deepEqual(pc.starts, [])
})

for (const [kind, start] of Object.entries({ boot: labBoot, restore: labRestore }))
  test(`a ${kind} that has begun already looks at the path itself, before anything starts`, async t => {
    const pc = await finished(t)
    const other = join(pc.top, 'other')
    writeLab(other)
    renameSync(pc.shop, `${pc.shop}-before`)
    symlinkSync(other, pc.shop)
    const compose = async args => (args.includes('stop') ? ok() : assert.fail(args.join(' ')))
    const engine = { ...pc.engine, compose }
    const result = await start(
      {
        ...{ cwd: pc.shop, now: () => 0, sleep: async () => {}, platform: 'linux', env: {} },
        runner: async () => ok(),
      },
      {
        ...{ repo: pc.shop, home: pc.home, engine, composeFile: LAB_COMPOSE_FILE },
        ...{ service: null, port: null, knownProjectId: null, learnBuildHosts: false, force: true },
        onProgress: () => {},
        labSource: async () => assert.fail('nothing to start'),
        rpc: async method => assert.fail(method),
        enableLocalLab: async () => assert.fail('nothing to start'),
      },
    )
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    assert.ok(result.hint.includes(`that path leads to ${other} now, and led to ${pc.shop} when`))
    assert.equal(pc.isRunning(pc.shop), false)
  })

/** Every file Kovo keeps about its labs, with what is in it. */
const labNotes = home =>
  Object.fromEntries(
    readdirSync(join(home, 'labs'))
      .sort()
      .map(name => [name, readFileSync(join(home, 'labs', name), 'utf8')]),
  )

/** The other app is gone from the path of the lab, and the lab's own folder is there again. */
function putBack(pc) {
  unlinkSync(pc.shop)
  renameSync(`${pc.shop}-before`, pc.shop)
}

/** `code` is a link that was there before Kovo. */
const belowLink = top => {
  mkdirSync(join(top, 'disk'))
  symlinkSync(join(top, 'disk'), join(top, 'code'))
}

const PLACES = {
  'in a git repository': { git: true },
  'outside of git': { git: false },
  'below a link that was always there': { prepare: belowLink },
}

for (const [where, how] of Object.entries(PLACES)) {
  test(`${where}: another app at the path of a lab without a record of its folder starts nothing and is not written down`, async t => {
    const pc = await finished(t, how)
    OLDER['the path only'](pc)
    const other = linkOther(pc)
    pc.engine.docker(['stop', pc.project])
    const before = labNotes(pc.home)
    for (const [args, status] of [
      [['lab', 'boot', '--repo', pc.shop], 'needs_human'],
      [['lab', 'boot', '--repo', pc.shop, '--force'], 'needs_human'],
      [['setup'], 'needs_human'],
      [['status'], 'ok'],
    ]) {
      const asked = await pc.cli(...args)
      assert.equal(asked.envelope.status, status, asked.stdout)
      assert.ok(asked.data.message.includes(`It leads to ${other} now. Is that the app`))
      assert.deepEqual([pc.starts, labNotes(pc.home)], [[], before])
    }
  })

  /** What the start with the wrong folder left on record. */
  const RECORDS = {
    'as Kovo writes it now': () => {},
    'without the links on the way': pc => {
      const { links, ...started } = JSON.parse(readFileSync(startedIn(pc), 'utf8'))
      assert.ok(links.some(({ at }) => at.endsWith('shop')))
      writeFileSync(startedIn(pc), JSON.stringify(started))
    },
  }
  for (const [record, rewrite] of Object.entries(RECORDS))
    test(`${where}: a lab that was started with another folder goes on in its own one after a yes (record: ${record})`, async t => {
      const pc = await finished(t, how)
      const own = realpathSync(pc.shop)
      OLDER['the path only'](pc)
      const other = linkOther(pc)
      await delay(20)
      assert.equal((await boot(pc, '--same-app')).envelope.status, 'ok')
      assert.deepEqual([pc.starts.splice(0), writtenPlace(pc)], [[['boot', pc.shop]], other])
      rewrite(pc)
      await delay(20)
      putBack(pc)

      const before = readFileSync(startedIn(pc), 'utf8')
      const command = `kovo lab boot --repo ${pc.shop} --same-app --json`
      for (const [args, status] of [
        [['lab', 'boot', '--repo', pc.shop], 'needs_human'],
        [['lab', 'boot', '--repo', pc.shop, '--force'], 'needs_human'],
        [['status'], 'ok'],
        [['setup'], 'needs_human'],
      ]) {
        const asked = await pc.cli(...args)
        assert.equal(asked.envelope.status, status, asked.stdout)
        assert.ok(
          asked.data.message.includes(
            `used another folder: that path led to ${other} then, and leads to ${own} now`,
          ),
          asked.stdout,
        )
        assert.match(asked.data.message, /Is the app in \S+ the one this lab belongs to\?/)
        assert.doesNotMatch(asked.stdout, /[Pp]ut the folder back|kovo lab down/)
        assert.equal(asked.envelope.remediation[0].command, command)
        if (args[0] !== 'lab') assert.deepEqual(asked.data.live, { kind: 'lab_folder_unclear' })
        // What ran was the other app.
        assert.deepEqual([pc.starts, pc.isRunning(pc.shop)], [[], false])
        assert.equal(readFileSync(startedIn(pc), 'utf8'), before)
      }

      const yes = await boot(pc, '--same-app')
      assert.equal(yes.envelope.status, 'ok', yes.stdout)
      assert.deepEqual([pc.starts.splice(0), writtenPlace(pc)], [[['boot', pc.shop]], own])
      assert.ok(
        yes.data.message.includes(
          `Its last start used the app in ${other}, which may have changed that data.`,
        ),
      )
      assert.doesNotMatch(yes.stdout, /kovo lab down/)
      // From here on it is a lab like any other, and the other app is refused again, whoever says yes.
      const again = await boot(pc, '--force')
      assert.equal(again.envelope.status, 'ok', again.stdout)
      assert.doesNotMatch(again.data.message, /may have changed/)
      pc.starts.length = 0
      renameSync(pc.shop, `${pc.shop}-before`)
      symlinkSync(other, pc.shop)
      for (const more of [[], ['--same-app']])
        saysElsewhere(pc, await boot(pc, ...more), 'lab_boot_failed', { from: own, to: other })
    })
}

/** The lab was started with another app, and its own folder is back. */
async function startedWithOther(t, how) {
  const pc = await finished(t, how)
  OLDER['the path only'](pc)
  const other = linkOther(pc)
  assert.equal((await boot(pc, '--same-app')).envelope.status, 'ok')
  pc.starts.length = 0
  putBack(pc)
  return { ...pc, other }
}

test('after a yes whose boot failed, setup does not restore what the start with the other app left', async t => {
  const pc = await startedWithOther(t)
  const { labBoot: boots } = pc.h.setup
  pc.h.setup.labBoot = async () => {
    // None of the other app runs before the start begins, and nothing of it is left to restore after that.
    assert.equal(pc.isRunning(pc.shop), false)
    await beginStart(pc.engine, pc.home, pc.project, pc.shop, LAB_COMPOSE_FILE)
    assert.equal(readLabRecord(pc.home, pc.project).restore, null)
    throw new Error('the build failed')
  }
  assert.equal((await boot(pc, '--same-app')).envelope.status, 'lab_boot_failed')
  pc.h.setup.labRestore = labRestore
  const setup = await pc.cli('setup')
  assert.match(setup.data.message, /no record of how this lab was started\. Run `kovo lab boot/)
  assert.doesNotMatch(setup.stdout, /kovo lab down/)
  assert.deepEqual(pc.starts, [])
  pc.h.setup.labBoot = boots
  const again = await boot(pc)
  assert.equal(again.envelope.status, 'ok', again.stdout)
  assert.deepEqual(pc.starts, [['boot', pc.shop]])
  assert.equal(readLabRecord(pc.home, pc.project).projectId, recordOf(pc.shop).projectId)
})

test('while the other app cannot be stopped, a yes starts nothing and is not written down', async t => {
  const pc = await startedWithOther(t)
  const { docker } = pc.engine
  pc.engine.docker = async args =>
    args[0] === 'stop' ? { code: 1, stdout: '', stderr: 'Docker is busy' } : docker(args)
  const before = labNotes(pc.home)[`${pc.project}.started-in`]
  const refused = await boot(pc, '--same-app')
  assert.equal(refused.envelope.status, 'lab_boot_failed', refused.stdout)
  assert.match(
    refused.data.message,
    /could not stop what the last start left of it.*Docker is busy/,
  )
  assert.deepEqual([pc.starts, labNotes(pc.home)[`${pc.project}.started-in`]], [[], before])
  pc.engine.docker = docker
  assert.equal((await boot(pc, '--same-app')).envelope.status, 'ok')
})

test('Kovo does not bring back by itself a lab that was started with another folder, and a terminal shows the command', async t => {
  const pc = await startedWithOther(t)
  markStoppedByDown(pc.home, pc.project, pc.shop)
  const ctx = { now: () => 0, sleep: async () => {}, platform: 'linux' }
  const deps = { spawnJob: () => async () => assert.fail('nothing to start') }
  const { starting, off } = await startStoppedLabs(ctx, pc.home, deps, null)
  assert.deepEqual([starting, off.length], [[], 1])
  assert.ok(off[0].reason.includes(`that path led to ${pc.other} then`))
  const ask = async question => assert.fail(question)
  const { stdout, stderr } = await pc.h.cli(['setup'], {
    ...{ cwd: pc.top, runner: async () => ok(), setup: { ask } },
  })
  assert.ok((stdout + stderr).includes(`kovo lab boot --repo ${pc.shop} --same-app --json`))
  assert.deepEqual(pc.starts, [])
})

for (const hasLinks of [true, false])
  test(`an old link that comes with the folder it is in leads elsewhere (record ${hasLinks ? 'with' : 'without'} links)`, async t => {
    let other
    const pc = await finished(t, {
      prepare: top => {
        other = join(top, 'other')
        writeLab(other)
        mkdirSync(join(top, 'code-2'))
        symlinkSync(other, join(top, 'code-2/shop'))
      },
    })
    if (!hasLinks) {
      const { links, ...started } = JSON.parse(readFileSync(startedIn(pc), 'utf8'))
      assert.deepEqual(links, [])
      writeFileSync(startedIn(pc), JSON.stringify(started))
    }
    renameSync(join(pc.top, 'code'), join(pc.top, 'code-1'))
    renameSync(join(pc.top, 'code-2'), join(pc.top, 'code'))
    for (const more of [[], ['--same-app']])
      saysElsewhere(pc, await boot(pc, ...more), 'lab_boot_failed', { to: other })
  })

test('without a folder at its path, a lab that was started with another one is not offered for a start', async t => {
  const pc = await startedWithOther(t)
  renameSync(pc.shop, `${pc.shop}-before`)
  assert.equal(folderNow(pc.home, pc.project, pc.shop).kind, 'elsewhere')
})

test('kovo up neither starts a lab without a record of its folder, nor one that was started with another folder', async t => {
  const pc = SYSTEMS.macOS.make(t)
  const top = realpathSync(pc.homedir)
  const [shop, other] = [join(top, 'shop'), join(top, 'other')]
  for (const repo of [shop, other]) writeLab(repo)
  const project = labProjectName(shop)
  rememberLabFolder(pc.home, project, shop)
  writeLabRecord(pc.home, project, recordOf(shop))
  markStoppedByDown(pc.home, project, shop)
  nothingFromOlderKovo(pc.home)
  const staysOff = async said => {
    const before = labNotes(pc.home)
    const up = await pc.cli('up', '--no-wait', '--json')
    assert.equal(up.code, 0, up.said)
    assert.deepEqual(up.envelope.data.labs, [])
    const [warning] = up.envelope.warnings.filter(({ code }) => code === 'lab_led_elsewhere')
    assert.ok(warning.message.includes(said), up.said)
    assert.deepEqual(labNotes(pc.home), before)
  }
  // Nothing changed at its path: that shows nothing.
  await staysOff(`It leads to ${shop} now. Is that the app`)
  renameSync(shop, `${shop}-before`)
  symlinkSync(other, shop)
  await staysOff(`${shop} is a link to ${other}. It leads to ${other} now. Is that the app`)
  recordStart(pc.home, project, shop, LAB_COMPOSE_FILE)
  unlinkSync(shop)
  renameSync(`${shop}-before`, shop)
  await staysOff(`that path led to ${other} then, and leads to ${shop} now`)
})

test('the links on a Windows path are found on every drive, and the command is one for PowerShell', async t => {
  const links = {
    'C:\\code': 'D:\\my disk',
    'D:\\my disk\\shop': '..\\other',
    'D:\\other': 'E:\\apps\\other\\',
  }
  const found = path => linksOn(path, win32, at => links[at] ?? null)
  assert.deepEqual(found('C:\\code\\shop\\web'), [
    { at: 'C:\\code', to: 'D:\\my disk' },
    { at: 'D:\\my disk\\shop', to: 'D:\\other' },
    { at: 'D:\\other', to: 'E:\\apps\\other' },
  ])
  assert.deepEqual(found('C:\\Users\\u\\shop'), [])
  assert.deepEqual(found('\\\\server\\share\\shop'), [])

  const pc = await startedWithOther(t)
  const place = otherPlace({ platform: 'win32' }, pc.home, pc.shop)
  assert.equal(place.kind, 'back')
  assert.match(place.fixes[0].command, /^kovo lab boot --repo \S+ --same-app --json$/)
})

/** What can be at the path of a lab. `to`: where the path leads then, below the top. */
const AT_PATH = {
  'its folder, untouched': { put: () => {}, to: 'code/shop', link: false },
  'a folder made anew': {
    put: pc => {
      renameSync(pc.shop, `${pc.shop}-before`)
      writeLab(pc.shop)
    },
    ...{ to: 'code/shop', link: false },
  },
  'a link to another app': { put: linkOther, to: 'other', link: true },
}
/** What Docker has of a lab whose first start ended early. */
const LEFT = {
  'only a volume': pc => pc.volumes.set(pc.project, `${pc.project}_data`),
  'only a stopped container': pc => pc.labs.set(pc.project, false),
}
/** Where setup finds the lab: it has booted one before, or its lab step is still to come. */
const STEPS = { 'a finished setup': 'done', 'the lab step of setup': 'pending' }

/** The lab step of setup is still to come. */
function openLabStep(pc) {
  const state = JSON.parse(readFileSync(pc.stateFile, 'utf8'))
  for (const open of ['lab_boot', 'ready']) state.steps[open] = { status: 'pending' }
  writeFileSync(pc.stateFile, JSON.stringify(state))
}

/** Kovo has no record of the lab. `leave`: what Docker has of it. */
async function unrecorded(t, { leave = () => {}, step, name }) {
  const pc = await finished(t)
  pc.labs.delete(pc.project)
  for (const path of [recordPath(pc.home, pc.project), startedIn(pc)]) rmSync(path)
  leftByOlderKovo(pc.home)
  leave(pc)
  AT_PATH[name].put(pc)
  if (step === 'pending') openLabStep(pc)
  return pc
}
const hasNoRecord = pc =>
  assert.deepEqual(
    [pc.starts, existsSync(recordPath(pc.home, pc.project)), existsSync(startedIn(pc))],
    [[], false, false],
  )

/** The answer asks the user about this lab, and nothing has started. `runs`: its containers run. */
function asksUser(pc, command, { data, envelope, stdout }, name, runs = false) {
  assert.equal(envelope.status, command === 'status' ? 'ok' : 'needs_human', stdout)
  const why = `its first start did not end, ${runs ? 'its containers run, ' : ''}and Kovo did not write down where the path led`
  const { to, link } = AT_PATH[name]
  for (const text of [
    `whether the lab of ${pc.shop} still belongs to the folder at that path: ${why}`,
    `It leads to ${join(pc.top, to)} now. Is that the app`,
    ...(link ? [`${pc.shop} is a link to ${join(pc.top, to)}`] : []),
  ])
    assert.ok(data.message.includes(text), `${data.message}\n\n${text}`)
  assert.deepEqual([data.live, data.complete], [{ kind: 'lab_folder_unclear' }, false])
  assert.equal(data.next.kind, 'needs_human')
  assert.equal(envelope.remediation[0].command, `kovo lab boot --repo ${pc.shop} --same-app --json`)
}
async function askEach(pc, commands, name, runs) {
  for (const command of commands) asksUser(pc, command, await pc.cli(command), name, runs)
}

/** The command of the question starts the lab and writes the record; from then on setup is content. */
async function bootStarts(pc, name) {
  const answer = await boot(pc, '--same-app')
  assert.equal(answer.envelope.status, 'ok', answer.stdout)
  assert.deepEqual(pc.starts.splice(0), [['boot', pc.shop]])
  assert.equal(writtenPlace(pc), join(pc.top, AT_PATH[name].to))
  const done = await pc.cli('setup')
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual(pc.starts, [])
}
async function setupBoots(pc) {
  const done = await pc.cli('setup')
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual(pc.starts, [['boot', pc.shop]])
}
/** The record of a boot job of the lab, whose process is `pid`. */
const jobOf = (pc, pid) =>
  publishJob(pc.home, labJobName(pc.shop), {
    ...{ schema: JOB_SCHEMA, pid, identity: null, startedAt: Date.now(), kind: 'running' },
    task: labBootTask(pc.shop, {
      ...{ composeFile: LAB_COMPOSE_FILE, service: null, port: null, projectId: null },
      ...{ learnBuildHosts: false, force: false },
    }),
    progress: JOB_STARTING,
  })

for (const [where, step] of Object.entries(STEPS))
  for (const name of Object.keys(AT_PATH)) {
    for (const [left, leave] of Object.entries(LEFT)) {
      const what = `${where}, a lab without any record, with ${left} in Docker and ${name} at its path`

      test(`${what}: Kovo asks the user, and a typed boot starts it`, async t => {
        const pc = await unrecorded(t, { leave, step, name })
        await askEach(pc, ['status', 'setup', 'setup', 'status'], name)
        hasNoRecord(pc)
        await bootStarts(pc, name)
      })

      test(`${what}: a boot job that was killed is not started again`, async t => {
        for (const first of ['status', 'setup']) {
          const pc = await unrecorded(t, { leave, step, name })
          jobOf(pc, spawnSync(process.execPath, ['--version']).pid)
          await askEach(pc, [first, 'setup', 'status'], name)
          hasNoRecord(pc)
          await bootStarts(pc, name)
        }
      })
    }

    test(`${where}, a lab without any record, with nothing in Docker and ${name} at its path: setup boots it`, async t => {
      const pc = await unrecorded(t, { step, name })
      assert.doesNotMatch((await pc.cli('status')).stdout, /lab_folder_unclear/)
      await setupBoots(pc)
    })

    test(`${where}, a first start whose containers still run, with ${name} at its path: Kovo asks the user, and ${AT_PATH[name].link ? 'setup stops them' : 'leaves them'}`, async t => {
      const pc = await unrecorded(t, { leave: pc => pc.labs.set(pc.project, true), step, name })
      const { link } = AT_PATH[name]
      await askEach(pc, ['status'], name, true)
      assert.equal(pc.isRunning(pc.shop), true)
      await askEach(pc, ['setup', 'setup', 'status'], name, !link)
      hasNoRecord(pc)
      assert.equal(pc.isRunning(pc.shop), !link)
      await bootStarts(pc, name)
    })
  }

for (const [where, step] of Object.entries(STEPS)) {
  const name = 'its folder, untouched'

  for (const listing of ['ps -aq', 'ps -q', 'volume ls'])
    test(`${where}: nothing starts while Docker does not answer \`${listing}\` about a lab without any record`, async t => {
      const leave = listing === 'ps -q' ? LEFT['only a stopped container'] : undefined
      const pc = await unrecorded(t, { leave, step, name })
      pc.deaf.to = listing
      for (const command of ['status', 'setup', 'status']) {
        const { data, envelope, stdout } = await pc.cli(command)
        assert.equal(envelope.status, command === 'setup' ? 'error' : 'ok', stdout)
        // Setup first sees to it that Docker does not start the lab by itself.
        const isHeldFirst = command === 'setup' && listing === 'ps -aq'
        assert.match(
          data.message,
          isHeldFirst
            ? /Docker may start the lab of .* by itself, .*: the Docker daemon is not there/
            : /did not start the lab of .*: the Docker daemon is not there/,
        )
        assert.deepEqual([data.complete, data.next.command], [false, 'kovo setup --json'])
        assert.doesNotMatch(stdout, /kovo lab boot|stopped on purpose/)
      }
      hasNoRecord(pc)
      pc.deaf.to = null
      if (leave === undefined) await setupBoots(pc)
      else await askEach(pc, ['setup'], name)
    })

  for (const isRecorded of [false, true])
    test(`${where}: a boot job that is killed while setup waits for it ${isRecorded ? 'starts again when its start is on record' : 'does not start again without a start record'}`, async t => {
      const pc = await unrecorded(t, { leave: LEFT['only a stopped container'], step, name })
      if (isRecorded) recordStart(pc.home, pc.project, pc.shop, LAB_COMPOSE_FILE)
      const waits = ['-e', 'setInterval(() => {}, 1000)']
      const options = { cwd: pc.top, env: process.env }
      const { child: job } = startForTest(t, process.execPath, waits, options)
      jobOf(pc, job.pid)
      const sleep = async () => {
        if (job.exitCode !== null || job.signalCode !== null) return
        job.kill('SIGKILL')
        await once(job, 'exit')
      }
      const setup = { cwd: pc.top, runner: async () => ok(), sleep }
      const answer = await pc.h.cli(['setup', '--json'], setup)
      assert.equal(job.signalCode, 'SIGKILL')
      if (isRecorded) {
        assert.equal(answer.data.complete, true, answer.stdout)
        assert.equal(pc.starts.length, 1)
      } else {
        asksUser(pc, 'setup', answer, name)
        hasNoRecord(pc)
        await bootStarts(pc, name)
      }
    })

  test(`${where}: a first boot that failed after its start was written down is booted again by setup`, async t => {
    const pc = await unrecorded(t, { leave: LEFT['only a stopped container'], step, name })
    recordStart(pc.home, pc.project, pc.shop, LAB_COMPOSE_FILE)
    assert.doesNotMatch((await pc.cli('status')).stdout, /lab_folder_unclear/)
    await setupBoots(pc)
  })

  for (const [left, leave] of Object.entries(LEFT)) {
    /** The folder there is not the one of the last start, which is on record. */
    const asksAboutFolder = async (pc, commands) => {
      for (const command of commands) {
        const { data, envelope, stdout } = await pc.cli(command)
        assert.equal(envelope.status, command === 'status' ? 'ok' : 'needs_human', stdout)
        assert.match(data.message, /The folder at \S+ is not the one the lab was started with/)
        assert.deepEqual(data.live, { kind: 'lab_folder_unclear' })
        assert.equal(envelope.remediation[0].command, `kovo lab boot --repo ${pc.shop} --json`)
      }
      assert.deepEqual(pc.starts, [])
      const booted = await boot(pc)
      assert.equal(booted.envelope.status, 'ok', booted.stdout)
      assert.deepEqual(pc.starts, [['boot', pc.shop]])
    }

    test(`${where}: with ${left} of a first boot that failed, and a folder made anew at its path, Kovo asks the user`, async t => {
      const pc = await unrecorded(t, { leave, step, name })
      recordStart(pc.home, pc.project, pc.shop, LAB_COMPOSE_FILE)
      AT_PATH['a folder made anew'].put(pc)
      await asksAboutFolder(pc, ['status', 'setup', 'status'])
    })
  }

  test(`${where}: a first boot that failed and left nothing in Docker is booted again with a folder made anew`, async t => {
    const pc = await unrecorded(t, { step, name })
    recordStart(pc.home, pc.project, pc.shop, LAB_COMPOSE_FILE)
    AT_PATH['a folder made anew'].put(pc)
    await setupBoots(pc)
  })

  test(`${where}: the volume of the app's folder alone, which a boot makes before it starts, holds back no first boot`, async t => {
    const leave = pc => pc.volumes.set(pc.project, `${pc.project}_kovo-app-folder`)
    await setupBoots(await unrecorded(t, { leave, step, name }))
  })

  test(`${where}: after kovo lab down setup boots the lab that it left off`, async t => {
    const pc = await unrecorded(t, { leave: LEFT['only a volume'], step, name })
    LEFT['only a stopped container'](pc)
    await askEach(pc, ['setup'], name)
    const down = await pc.cli('lab', 'down', '--repo', pc.shop)
    assert.equal(down.envelope.status, 'ok', down.stdout)
    assert.deepEqual([pc.labs.size, pc.volumes.size], [0, 0])
    await setupBoots(pc)
  })
}

for (const isSame of [true, false])
  test(`the lab step of setup, a lab with a full record whose containers are gone and whose volume is there: ${isSame ? 'setup boots it' : 'with another folder at its path Kovo asks the user'}`, async t => {
    const pc = await finished(t)
    pc.labs.delete(pc.project)
    LEFT['only a volume'](pc)
    const state = JSON.parse(readFileSync(pc.stateFile, 'utf8'))
    for (const open of ['lab_boot', 'ready']) state.steps[open] = { status: 'pending' }
    writeFileSync(pc.stateFile, JSON.stringify(state))
    if (isSame) return setupBoots(pc)
    AT_PATH['a folder made anew'].put(pc)
    const asked = await pc.cli('setup')
    assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
    assert.match(asked.data.message, /The folder at \S+ is not the one the lab was started with/)
    assert.deepEqual(pc.starts, [])
    assert.equal((await boot(pc)).envelope.status, 'ok')
    assert.deepEqual(pc.starts, [['boot', pc.shop]])
  })

for (const [where, step] of Object.entries(STEPS))
  for (const [left, leave] of Object.entries(LEFT))
    test(`${where}: with ${left} of a lab with a full record, and another folder at its path, setup and status ask the user`, async t => {
      const pc = await finished(t)
      pc.labs.delete(pc.project)
      leave(pc)
      AT_PATH['a folder made anew'].put(pc)
      if (step === 'pending') openLabStep(pc)
      for (const command of ['status', 'setup', 'setup', 'status']) {
        const { data, envelope, stdout } = await pc.cli(command)
        assert.equal(envelope.status, command === 'setup' ? 'needs_human' : 'ok', stdout)
        assert.match(data.message, /The folder at \S+ is not the one the lab was started with/)
        assert.deepEqual([data.live, data.complete], [{ kind: 'lab_folder_unclear' }, false])
        assert.equal(envelope.remediation[0].command, `kovo lab boot --repo ${pc.shop} --json`)
      }
      assert.deepEqual(pc.starts, [])
      // Its own folder is back: it comes back by itself.
      rmSync(pc.shop, { recursive: true })
      renameSync(`${pc.shop}-before`, pc.shop)
      const back = await pc.cli('setup')
      assert.equal(back.data.complete, true, back.stdout)
      assert.equal(pc.starts.length, 1)
    })

test('a restore that has begun already does not start a lab without any record either', async t => {
  for (const leave of Object.values(LEFT)) {
    const pc = await unrecorded(t, { leave, step: 'done', name: 'a link to another app' })
    const compose = async args => (args.includes('stop') ? ok() : assert.fail(args.join(' ')))
    const result = await labRestore(
      {
        ...{ cwd: pc.shop, now: () => 0, sleep: async () => {}, platform: 'linux', env: {} },
        runner: async () => ok(),
      },
      {
        ...{ repo: pc.shop, home: pc.home, engine: { ...pc.engine, compose } },
        onProgress: () => {},
        rpc: async method => assert.fail(method),
        enableLocalLab: async () => assert.fail('nothing to start'),
      },
    )
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    assert.ok(result.hint.includes(`whether the lab of ${pc.shop} still belongs`), result.hint)
    hasNoRecord(pc)
  }
})
