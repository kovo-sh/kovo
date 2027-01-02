/**
 * Kovo remembers the lab file of the last `kovo lab boot --compose-file <file>`, and of the last start: setup boots it, and printed
 * commands name it. Only a file at a place that a boot accepts, inside `.kovo/`, may become that. The real CLI, jobs, setup state and
 * the check of the boot run; past that check the boot is a fake.
 */
import assert from 'node:assert/strict'
import { mkdirSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { labFileOf } from '../packages/cli/src/lab-state.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const ROOT_FILE = 'compose.yml'
const OTHER = '.kovo/other.yml'
const USUAL_BOOT = 'kovo lab boot --json'
const OTHER_BOOT = `kovo lab boot --compose-file ${OTHER} --json`
const FAILURE = {
  ...{ kind: 'failed', stage: 'build', fixBy: 'compose_file', services: [], blockedHosts: [] },
  ...{ hint: 'The build failed.', fixes: [], baseImageRegistries: [], credentialChecks: [] },
  buildHosts: { kind: 'not_built' },
}

/** An app at the lab step of setup, with the usual lab file, one beside it and one in the app root. `boots`: what the fake boot got. */
async function app(t) {
  const h = harness(t)
  const world = {
    boots: [],
    restores: 0,
    ends: { kind: 'lab_file_missing', path: LAB_COMPOSE_FILE },
  }
  h.setup.labBoot = async (_ctx, input) => {
    world.boots.push(input.composeFile)
    return world.ends
  }
  h.setup.labRestore = async () => {
    world.restores++
    return FAILURE
  }
  const cli = (...args) =>
    h.cli([...args, '--json'], { runner: async () => ({ code: 0, stdout: '', stderr: '' }) })
  const setupStep = () => cli('setup', '--skip-model-key', '--app-current')
  assert.equal((await setupStep()).envelope.status, 'lab_file_needed')
  Object.assign(world, { boots: [], ends: FAILURE })
  mkdirSync(join(h.repo, '.kovo'), { recursive: true })
  for (const file of [LAB_COMPOSE_FILE, OTHER, ROOT_FILE]) {
    writeFileSync(join(h.repo, file), 'services:\n  web:\n    image: web:1\n')
    // From before setup began: setup leaves a lab alone whose files changed since.
    utimesSync(join(h.repo, file), 1, 1)
  }
  /** `kovo lab boot` with the check of the real boot. */
  const refusedBoot = async file => {
    const fake = h.setup.labBoot
    h.setup.labBoot = labBoot
    const answer = await cli('lab', 'boot', '--compose-file', file)
    h.setup.labBoot = fake
    return answer
  }
  const project = labProjectName(h.repo)
  /** What a Kovo writes down for a boot with this file, unchecked. */
  const remember = file => {
    mkdirSync(join(h.home, 'labs'), { recursive: true })
    writeFileSync(join(h.home, 'labs', `${project}.lab-file`), file)
  }
  return { ...h, world, cli, setupStep, refusedBoot, remember, project }
}

/** Every `kovo lab boot` in an answer. */
function bootsIn({ envelope, stdout }) {
  const inText = [...stdout.matchAll(/`(kovo lab boot[^`]*)`/g)].map(([, command]) => command)
  const all = [
    ...envelope.remediation.map(({ command }) => command),
    envelope.data.next?.command,
    ...inText,
  ]
  return [...new Set(all.filter(command => command?.startsWith('kovo lab boot')))]
}

/** Setup boots this file, and then setup and status name it. */
async function assertLabFile({ world, cli, setupStep, home, repo }, file, command) {
  assert.equal(labFileOf(home, repo), file)
  world.boots = []
  const booted = await setupStep()
  assert.deepEqual(world.boots, [file], booted.stdout)
  assert.deepEqual(bootsIn(booted), [command], booted.stdout)
  const status = await cli('status')
  assert.deepEqual(bootsIn(status), [command], status.stdout)
}

for (const [what, file] of [
  ['in the app root', () => ROOT_FILE],
  ['in the app root, by its whole path', repo => join(repo, ROOT_FILE)],
  ['reached through `.kovo/..`', () => `.kovo/../${ROOT_FILE}`],
  ['that is a link in the app root to one inside `.kovo/`', () => 'link.yml'],
])
  test(`after a refused boot with a lab file ${what}, the usual one is the lab file`, async t => {
    const pc = await app(t)
    symlinkSync(join('.kovo', 'other.yml'), join(pc.repo, 'link.yml'))
    const refused = await pc.refusedBoot(file(pc.repo))
    assert.equal(refused.envelope.status, 'lab_boot_failed', refused.stdout)
    assert.match(refused.data.message, /is outside \S+\/\.kovo\. Write the lab compose file to /)
    assert.deepEqual(bootsIn(refused), [USUAL_BOOT], refused.stdout)
    await assertLabFile(pc, LAB_COMPOSE_FILE, USUAL_BOOT)
  })

test('a refused boot leaves the lab file that Kovo remembers, and its commands name that one', async t => {
  const pc = await app(t)
  await pc.cli('lab', 'boot', '--compose-file', OTHER)
  assert.deepEqual(bootsIn(await pc.refusedBoot(ROOT_FILE)), [OTHER_BOOT])
  await assertLabFile(pc, OTHER, OTHER_BOOT)
})

for (const [what, file] of [
  ['a second one', () => OTHER],
  ['by its whole path', repo => join(repo, OTHER)],
  ['through `..` that stays inside', () => '.kovo/sub/../other.yml'],
])
  test(`a lab file inside \`.kovo/\` is remembered: ${what}`, async t => {
    const pc = await app(t)
    await pc.cli('lab', 'boot', '--compose-file', file(pc.repo))
    await assertLabFile(pc, OTHER, OTHER_BOOT)
  })

test('a link inside `.kovo/` to a file of the app is remembered, as a boot accepts it', async t => {
  const pc = await app(t)
  symlinkSync(join('..', ROOT_FILE), join(pc.repo, '.kovo', 'link.yml'))
  await pc.cli('lab', 'boot', '--compose-file', '.kovo/link.yml')
  await assertLabFile(pc, '.kovo/link.yml', 'kovo lab boot --compose-file .kovo/link.yml --json')
})

test('a restore that fails names the second lab file inside `.kovo/`', async t => {
  const pc = await app(t)
  pc.remember(OTHER)
  recordStart(pc.home, pc.project, pc.repo, OTHER)
  writeLabRecord(pc.home, pc.project, {
    ...{ projectId: '00000000-0000-4000-8000-0000000000ca', origin: 'http://web:3000' },
    ...{ hostPorts: [], database: { kind: 'none' } },
    restore: {
      ...{ args: ['-p', pc.project], override: '{"services":{}}', service: 'web', network: 'n' },
      ...{ alias: 'a', root: pc.repo, copied: false, composeFile: OTHER },
    },
  })
  // The lab's container is there and does not run.
  pc.setup.labEngine = () => ({
    docker: async args => ({
      ...{ code: 0, stderr: '' },
      stdout: args[0] === 'ps' && args.includes('-aq') ? 'web-1\n' : '',
    }),
  })
  const restored = await pc.setupStep()
  assert.deepEqual([pc.world.restores, pc.world.boots], [1, []], restored.stdout)
  assert.deepEqual(bootsIn(restored), [OTHER_BOOT], restored.stdout)
  assert.deepEqual(bootsIn(await pc.cli('status')), [OTHER_BOOT])
})

for (const [what, file] of [
  ['in the app root', () => ROOT_FILE],
  ['by its whole path', repo => join(repo, ROOT_FILE)],
]) {
  test(`what an older Kovo remembered of a refused boot is ignored: ${what}`, async t => {
    const pc = await app(t)
    pc.remember(file(pc.repo))
    await assertLabFile(pc, LAB_COMPOSE_FILE, USUAL_BOOT)
  })

  test(`a refused file that the last start wrote down is ignored: ${what}`, async t => {
    const pc = await app(t)
    recordStart(pc.home, pc.project, pc.repo, file(pc.repo))
    assert.equal(labFileOf(pc.home, pc.repo), LAB_COMPOSE_FILE)
    // The refused entry of the last boot does not hide a good one of the last start.
    pc.remember(file(pc.repo))
    recordStart(pc.home, pc.project, pc.repo, OTHER)
    assert.equal(labFileOf(pc.home, pc.repo), OTHER)
  })
}

test('the question whether a folder is still the same app does not name a refused file', async t => {
  const pc = await app(t)
  // An older Kovo did not write down where the path led, and the folder there now is another one.
  const mark = { file: '1', born: null, real: null, labFile: LAB_COMPOSE_FILE }
  mkdirSync(join(pc.home, 'labs'), { recursive: true })
  writeFileSync(join(pc.home, 'labs', `${pc.project}.started-in`), JSON.stringify(mark))
  const question = await pc.cli('lab', 'boot', '--compose-file', ROOT_FILE)
  assert.equal(question.envelope.status, 'needs_human', question.stdout)
  assert.deepEqual(bootsIn(question), [`kovo lab boot --repo ${pc.repo} --same-app --json`])
  assert.deepEqual(pc.world.boots, [])
})
