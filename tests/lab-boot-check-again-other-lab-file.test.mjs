/**
 * An app whose lab file has another name is booted with `kovo lab boot --compose-file <file>`. While that boot runs, every command
 * that asks about the lab gets the answer of the job, whatever lab file it names. Every `kovo lab boot` that Kovo prints then and
 * after the boot failed names that lab file, so it works as printed. The real CLI, jobs and setup state run; the boot itself is a fake.
 */
import assert from 'node:assert/strict'
import { mkdirSync, renameSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const OTHER = '.kovo/other.yml'
const USUAL = '.kovo/lab.compose.yml'
const failure = {
  ...{ kind: 'failed', stage: 'build', fixBy: 'compose_file', services: [], blockedHosts: [] },
  ...{ hint: 'The build failed. Fix it, then retry `kovo lab boot --json`.', fixes: [] },
  ...{ baseImageRegistries: [], credentialChecks: [], buildHosts: { kind: 'not_built' } },
}

/** An app with these lab files. `boots`: the lab file of every boot that began; `ends`: how the next ones end, null while they run. */
async function app(t, ...files) {
  const h = harness(t)
  /** A file from before setup started: setup takes it for finished. */
  const isOld = file => utimesSync(join(h.repo, file), 1, 1)
  const write = file => {
    mkdirSync(join(h.repo, '.kovo'), { recursive: true })
    writeFileSync(join(h.repo, file), 'services:\n  web:\n    image: web:1\n')
  }
  const world = { boots: [], ends: null }
  const { spawnJob } = h.setup
  h.setup.spawnJob =
    (ctx, deps) =>
    async (...job) => {
      if (world.ends !== null) return spawnJob(ctx, deps)(...job)
      world.boots.push(job[2].composeFile)
      return process.pid
    }
  h.setup.labBoot = async (_ctx, input) => {
    world.boots.push(input.composeFile)
    return world.ends
  }
  let now = Date.now()
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const run = (...args) => h.cli(args, clock)
  const setup = () => run('setup', '--json', '--skip-model-key', '--app-current')
  const name = labJobName(h.repo)
  // Setup stands at its lab step.
  world.ends = { kind: 'lab_file_missing', path: join(h.repo, USUAL) }
  assert.equal((await setup()).envelope.status, 'lab_file_needed')
  Object.assign(world, { boots: [], ends: null })
  for (const file of files) write(file)
  /** The running boot ends like this, and nobody has read it. */
  const ends = result =>
    publishJob(h.home, name, { ...readJob(h.home, name), kind: 'finished', result })
  /** Its process is gone. */
  const dies = () =>
    publishJob(h.home, name, { ...readJob(h.home, name), identity: 'another process' })
  return { ...h, world, isOld, run, setup, ends, dies }
}

/** Every `kovo lab boot` in an answer, as the arguments of a call. */
function printed({ envelope, stdout }) {
  const inFixes = envelope.remediation.map(({ command }) => command)
  const inNext = [envelope.data.next?.command]
  const inText = [...stdout.matchAll(/`(kovo lab boot[^`]*)`/g)].map(([, command]) => command)
  const all = [...inFixes, ...inNext, ...inText].filter(one => one?.startsWith('kovo lab boot'))
  return [...new Set(all)].map(command => command.split(' ').slice(1))
}
const isRunning = ({ envelope }) => envelope.data.job?.kind === 'running'

for (const files of [[OTHER], [OTHER, USUAL]]) {
  const what = files.length === 1 ? 'the only lab file' : 'one of two lab files'

  test(`a boot with another lab file is waited for, and any call of it is about that boot: ${what}`, async t => {
    const { world, run, repo, home } = await app(t, ...files)
    const first = await run('lab', 'boot', '--json', '--compose-file', OTHER)
    assert.ok(isRunning(first), first.stdout)
    // The boot has come to the containers, and noted what it starts.
    recordStart(home, labProjectName(repo), repo, OTHER)
    const asks = [
      ['lab', 'boot', '--json', '--compose-file', OTHER],
      ['lab', 'boot', '--json'],
      ['lab', 'boot', '--json', '--compose-file', '.kovo/slip.yml'],
    ]
    for (const args of asks) {
      const again = await run(...args)
      assert.ok(isRunning(again), `${args.join(' ')}: ${again.stdout}`)
      assert.deepEqual(
        again.envelope.remediation.map(({ command }) => command),
        ['kovo wait --json'],
      )
    }
    // Also when the file is gone by now.
    rmSync(join(repo, OTHER))
    assert.ok(isRunning(await run('lab', 'boot', '--json')))
    assert.deepEqual(world.boots, [OTHER])
  })

  test(`what Kovo prints after a boot with another lab file failed boots that one again: ${what}`, async t => {
    const { world, run, setup, ends } = await app(t, ...files)
    await run('lab', 'boot', '--json', '--compose-file', OTHER)
    ends(failure)
    const read = await run('lab', 'boot', '--json')
    assert.equal(read.envelope.status, 'lab_boot_failed', read.stdout)
    world.ends = failure
    for (const [who, answer] of Object.entries({
      boot: read,
      status: await run('status', '--json'),
      setup: await setup(),
    })) {
      const commands = printed(answer)
      assert.ok(commands.length > 0, `${who}: ${answer.stdout}`)
      for (const args of commands) {
        world.boots = []
        const again = await run(...args)
        assert.equal(
          again.envelope.status,
          'lab_boot_failed',
          `${who}, ${args.join(' ')}: ${again.stdout}`,
        )
        assert.deepEqual(world.boots, [OTHER], `${who}: ${args.join(' ')}`)
      }
    }
  })

  test(`setup goes on with the lab file of a boot whose process was killed: ${what}`, async t => {
    const { world, run, dies, isOld } = await app(t, ...files)
    files.forEach(isOld)
    await run('lab', 'boot', '--json', '--compose-file', OTHER)
    dies()
    const status = await run('status', '--json')
    assert.equal(status.data.job?.kind, 'crashed', status.stdout)
    const { command } = status.envelope.remediation[0]
    assert.equal(command, 'kovo setup --json')
    world.boots = []
    await run(...command.split(' ').slice(1))
    assert.deepEqual(world.boots, [OTHER])
  })

  test(`setup does not boot such a lab file by itself while somebody writes it: ${what}`, async t => {
    const { world, run, setup, ends } = await app(t, ...files)
    await run('lab', 'boot', '--json', '--compose-file', OTHER)
    ends(failure)
    await run('lab', 'boot', '--json')
    world.boots = []
    const asks = await setup()
    assert.match(asks.data.message, /Setup did not boot the lab on its own/)
    assert.deepEqual(printed(asks), [['lab', 'boot', '--compose-file', OTHER, '--json']])
    assert.deepEqual(world.boots, [])
  })
}

test('a boot with the usual lab file is the word from then on', async t => {
  const { world, run } = await app(t, OTHER, USUAL)
  world.ends = failure
  await run('lab', 'boot', '--json', '--compose-file', OTHER)
  for (const args of [
    ['lab', 'boot', '--json'],
    ['lab', 'boot', '--json', '--compose-file', USUAL],
  ]) {
    const usual = await run(...args)
    assert.deepEqual(printed(usual), [['lab', 'boot', '--json']])
    assert.deepEqual(printed(await run('status', '--json')), [['lab', 'boot', '--json']])
  }
})

test('without a job, a slip in the name still changes nothing and names the lab file of the last boot', async t => {
  const { world, run } = await app(t, OTHER)
  world.ends = failure
  await run('lab', 'boot', '--json', '--compose-file', OTHER)
  world.boots = []
  for (const flags of [[], ['--compose-file', '.kovo/slip.yml']]) {
    const slip = await run('lab', 'boot', '--json', ...flags)
    assert.equal(slip.envelope.status, 'usage', slip.stdout)
    assert.deepEqual(printed(slip), [['lab', 'boot', '--compose-file', OTHER, '--json']])
  }
  assert.deepEqual(world.boots, [])
})

for (const [what, prepare] of [
  ['no `.kovo/`', () => {}],
  ['a file in place of `.kovo/`', dir => writeFileSync(dir, '')],
])
  test(`status and setup still answer after a boot with a lab file in the app root: ${what}`, async t => {
    const { world, run, setup, ends, repo } = await app(t)
    rmSync(join(repo, '.kovo'), { recursive: true, force: true })
    prepare(join(repo, '.kovo'))
    writeFileSync(join(repo, 'compose.yml'), 'services: {}\n')
    await run('lab', 'boot', '--json', '--compose-file', 'compose.yml')
    ends(failure)
    const read = await run('lab', 'boot', '--json', '--compose-file', 'compose.yml')
    assert.equal(read.envelope.status, 'lab_boot_failed', read.stdout)
    world.ends = failure
    const status = await run('status', '--json')
    assert.notEqual(status.envelope.status, 'error', status.stdout)
    assert.ok(status.envelope.remediation.length > 0, status.stdout)
    const again = await setup()
    assert.equal(again.envelope.status, 'lab_boot_failed', again.stdout)
    assert.ok(again.envelope.remediation.length > 0, again.stdout)
  })

/** The app folder is moved away, and this one with the same lab files is at its path. */
function anotherFolder({ repo }, isLink) {
  renameSync(repo, `${repo}-before`)
  const at = isLink ? `${repo}-other` : repo
  mkdirSync(join(at, '.kovo'), { recursive: true })
  for (const file of [OTHER, USUAL]) writeFileSync(join(at, file), 'services: {}\n')
  if (isLink) symlinkSync(at, repo)
  return at
}

test('the question whether a folder is still the same app names the lab file asked for, else the one of the last start', async t => {
  for (const [asked, started] of [
    [[], OTHER],
    [['--compose-file', OTHER], USUAL],
  ]) {
    const pc = await app(t, OTHER, USUAL)
    const { world, run, repo, home } = pc
    const project = labProjectName(repo)
    recordStart(home, project, repo, started)
    // An older Kovo did not write down where the path led.
    const mark = { ino: '1', born: null, real: null, labFile: started }
    writeFileSync(join(home, 'labs', `${project}.started-in`), JSON.stringify(mark))
    anotherFolder(pc, false)
    world.ends = failure
    // As a terminal shows it.
    const question = await run('lab', 'boot', ...asked)
    const boot = ['lab', 'boot', '--repo', repo, '--compose-file', OTHER, '--same-app', '--json']
    assert.equal(question.code, 0, question.stderr)
    assert.match(question.stderr, /Is that the app this lab was started with\?/)
    const commands = question.stderr.match(/kovo lab boot[^`\n]*?--same-app(?: --json)?/g)
    assert.deepEqual([...new Set(commands)], [`kovo ${boot.slice(0, -1).join(' ')}`])
    assert.deepEqual(world.boots, [])
    await run(...boot)
    assert.deepEqual(world.boots, [OTHER])
  }
})

test('the command for the folder that a path leads to now names the lab file of that folder', async t => {
  const pc = await app(t, OTHER, USUAL)
  const { run, repo, home } = pc
  recordStart(home, labProjectName(repo), repo, USUAL)
  const other = anotherFolder(pc, true)
  recordStart(home, labProjectName(other), other, OTHER)
  const refused = await run('lab', 'boot', '--json')
  assert.equal(refused.envelope.status, 'lab_boot_failed', refused.stdout)
  assert.deepEqual(printed(refused), [
    ['lab', 'boot', '--repo', other, '--compose-file', OTHER, '--json'],
  ])
})
