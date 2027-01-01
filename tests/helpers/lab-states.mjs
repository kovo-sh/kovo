/**
 * What can become of a lab between two commands, each on its own or in a drawn order: its restore is killed at a step, this user cannot
 * read one of its files, another folder takes the place of its own. Then every command that says how labs are is asked. It names what it
 * may not read and never fails for it, says at most one thing of one lab, and a lab that it calls running is one that Kovo can use.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  renameSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { halfLabChecks } from '../../packages/cli/src/doctor-checks.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../../packages/cli/src/lab-boot.mjs'
import { markStoppedByDown, recordStart } from '../../packages/cli/src/lab-folders.mjs'
import { labNow } from '../../packages/cli/src/lab-now.mjs'
import { readLabRecord, writeLabRecord } from '../../packages/cli/src/lab-record.mjs'
import { firstUnreadable } from '../../packages/cli/src/private-file.mjs'
import { labJobName } from '../../packages/cli/src/setup-jobs.mjs'
import { loadSetupState, saveSetupState } from '../../packages/cli/src/setup-state.mjs'
import { SYSTEMS } from './kovo-machines.mjs'
import { labComputer, recordLab } from './lab-computer.mjs'
import { withJobs } from './lab-jobs.mjs'
import { numbers } from './lab-orders.mjs'
import { contextOf } from './two-dockers.mjs'

/** The steps of a restore, and the moment between the end of its job and the end of its mark. */
export const KILLS = [
  'before it begins',
  'once it has begun',
  'once its containers run',
  'once Kovo is on its network',
  'once its end is written',
]
const JOB = 'the record of its job'
/** What Kovo writes of a lab, by the end of the name; `.of-a-later-kovo` is of a kind that no Kovo knows yet. */
export const FILES = [
  JOB,
  ...['.json', '.started-in', '.folder', '.stopped-by-down', '.restarts', '.swaps', '.entry.json'],
  ...['.standing.json', '.lab-file', '.mounts.json', '.net.json', '.seeded', '.of-a-later-kovo'],
]
const HELPERS = ['kovo-egress', 'kovo-ext']
/** Those that speak of every lab, and those about one or that only look. */
const [OF_ALL, MORE] = [
  ['up', 'setup', 'status', 'down'],
  ['lab boot', 'lab stop', 'lab down', 'doctor'],
]
const COMMANDS = [...OF_ALL, ...MORE]

/** Setup is finished for `shop`; `app` and `zoo` have labs too, and Kovo reaches each of them. */
async function computer(t) {
  const pc = await labComputer(t, SYSTEMS.Linux.make)
  pc.labs.remove(pc.deskProject)
  // Of the lab that an older Kovo started there is nothing left to say.
  for (const name of readdirSync(join(pc.home, 'labs')))
    if (name.startsWith(pc.deskProject)) rmSync(join(pc.home, 'labs', name))
  const [app, zoo] = ['app', 'zoo'].map(name => join(pc.homedir, name))
  for (const repo of [app, zoo]) recordStart(pc.home, pc.lab(repo), repo, LAB_COMPOSE_FILE)
  const repos = [pc.shop, app, zoo]
  const record = (repo, project) => {
    recordLab(pc.home, repo)
    const made = readLabRecord(pc.home, project)
    const services = Object.fromEntries(HELPERS.map(name => [name, {}]))
    const restore = { ...made.restore, override: JSON.stringify({ services }) }
    writeLabRecord(pc.home, project, { ...made, restore })
  }
  const { up } = pc.labs
  // As a boot does it: of a lab that was removed there is no record.
  pc.labs.up = project => {
    up(project)
    const repo = repos.find(one => labProjectName(one) === project)
    if (!existsSync(join(pc.home, 'labs', `${project}.json`))) record(repo, project)
  }
  for (const repo of repos) {
    const project = labProjectName(repo)
    record(repo, project)
    pc.labs.helpers.set(project, HELPERS)
    pc.labs.up(project)
  }
  const state = loadSetupState(pc.home, 0)
  const { start: done } = state.steps
  const steps = { ...state.steps, app: done, model_key: done, lab_boot: done, ready: done }
  saveSetupState(pc.home, { ...state, steps, app: { kind: 'repo', path: pc.shop } })
  /** The labs on whose networks Kovo is. */
  pc.world.joined = new Set(repos.map(labProjectName))
  const { cli } = pc
  withJobs(pc)
  // The boot of a lab starts Kovo, and does not wait for the labs that come back then.
  pc.world.setup.enableLocalLab = async () => {
    await cli(...ARGS.up())
    return { kind: 'enabled' }
  }
  const { spawnJob } = pc.world.setup
  // A pause of a job is none here: nothing that it waits for takes time.
  pc.world.setup.spawnJob = (ctx, deps) => spawnJob({ ...ctx, sleep: () => delay(2) }, deps)
  const isWhole = project => {
    const on = pc.labs.look(project).filter(({ state: { Status } }) => Status === 'running')
    return ['always', ...HELPERS].every(name => on.some(one => one.name === name))
  }
  const isUsable = repo => {
    const project = labProjectName(repo)
    return isWhole(project) && pc.world.joined.has(project)
  }
  pc.world.setup.labLive = async (_ctx, _engine, _home, repo) => {
    if (readLabRecord(pc.home, labProjectName(repo)) === null) return { kind: 'unrecorded' }
    return isUsable(repo) ? { kind: 'live' } : { kind: 'down', reason: 'Kovo does not reach it.' }
  }
  return { pc, repos, isUsable }
}

const ARGS = {
  up: () => ['up', '--no-wait', '--json'],
  setup: () => ['setup', '--json'],
  status: () => ['status', '--json'],
  down: () => ['down', '--json'],
  'lab boot': repo => ['lab', 'boot', '--repo', repo, '--json'],
  'lab stop': repo => ['lab', 'stop', '--app-folder', repo, '--json'],
  'lab down': repo => ['lab', 'down', '--repo', repo, '--json'],
}

/**
 * What an answer says of a lab, each thing once: these exclude each other.
 * @param {string} text @param {string} repo @returns {string[]}
 */
function claims(text, repo) {
  const about = text.split(/(?<=\.)\s+(?=The lab|Kovo|No|The folder|\[kovo\]|Stopped|Once)|\n/)
  const of = about.filter(one => one.includes(repo))
  const has = (...words) => of.some(one => words.some(word => one.includes(word)))
  return Object.entries({
    runs: has('The lab is healthy'),
    starts: has('is starting again in the background', 'The next `kovo up` or'),
    waits: has('has not started yet', 'until its turn'),
    'comes back': has('still has to come back', 'starts it as a whole by itself'),
    'stays off': has(
      ...[
        'did not start the lab of',
        'does not start the lab of',
        'did not start it by itself',
        'could not bring back',
      ],
      'stays off',
    ),
  }).flatMap(([claim, isSaid]) => (isSaid ? [claim] : []))
}

/**
 * @param {{ seed: number, isRoot?: boolean, steps?: { kill?: string, restarts?: boolean, unread?: string, replace?: boolean }[] }} what
 *   `steps`: what becomes of the labs, `restarts`: and the computer restarts after that, and the commands are asked after it, each on a computer of its own (of many steps one of `MORE` after each); without them both are drawn
 * @returns {Promise<string>} the story
 */
export async function drawStates(t, { seed, isRoot = false, steps = null }) {
  if (steps !== null) {
    await Promise.all(
      steps.flatMap((step, i) =>
        [...OF_ALL, ...(steps.length > 2 ? [MORE[i % MORE.length]] : MORE)].map(command =>
          play(t, { seed, isRoot, rounds: [{ ...step, command }] }),
        ),
      ),
    )
    return ''
  }
  return play(t, { seed, isRoot, rounds: null })
}

async function play(t, { seed, isRoot, rounds }) {
  const next = numbers(seed)
  const pick = list => list[Math.floor(next() * list.length)]
  const { pc, repos, isUsable } = await computer(t)
  // A job that still starts labs in turn when a check has failed ends then.
  t.after(() => {
    for (const repo of repos)
      for (const ending of FILES)
        if (existsSync(file(repo, ending))) chmodSync(file(repo, ending), 0o600)
    for (const repo of repos) rmSync(file(repo, '.waits-for-turn'), { force: true })
  })
  const look = { engineOf: () => pc.labs.engine, labLive: pc.world.setup.labLive }
  const story = []
  /** Kovo stopped it because of its folder: that is for good, and only a boot starts it. */
  const givenUp = new Set()
  const drawRound = () => ({
    command: pick(COMMANDS),
    ...[
      { kill: pick(KILLS), restarts: next() < 0.5 },
      ...(isRoot ? [] : [{ unread: pick(FILES) }]),
      { replace: true },
      {},
    ][Math.floor(next() * (isRoot ? 3 : 4))],
  })
  const file = (repo, ending) =>
    ending === JOB
      ? join(pc.home, 'run', `${labJobName(repo)}.json`)
      : join(pc.home, 'labs', `${labProjectName(repo)}${ending}`)
  const run = async (command, repo) => {
    if (command === 'down') pc.world.joined.clear()
    if (command === 'doctor') {
      const rows = await halfLabChecks(contextOf(pc), pc.home, look)
      return { status: 'ok', said: rows.map(({ detail, hint }) => `${detail} ${hint}`).join('\n') }
    }
    const { envelope } = await pc.cli(...ARGS[command](repo))
    const { data, warnings = [], status } = envelope
    const text = [data.message, ...warnings.map(({ message }) => message)].join('\n')
    return { status, said: text, envelope }
  }
  for (const { command, kill, restarts, unread, replace } of rounds ??
    Array.from({ length: 4 }, drawRound)) {
    const repo = rounds === null ? pick(repos) : repos[2]
    /** Puts right again what became of the lab. */
    let mend = () => {}
    story.push(
      `${restarts ? 'and a restart ' : ''}${[kill, unread, replace && 'another folder'].find(Boolean) ?? 'nothing'} of ${repo}, then ${command}`,
    )
    if (kill !== undefined) {
      await run('down')
      pc.world.starts = `killed ${kill}`
      pc.world.onlyOf = repo
      await pc.cli(...ARGS.up())
      delete pc.world.starts
      if (kill === KILLS.at(-1)) {
        // The job was killed right after it had written its end.
        markStoppedByDown(pc.home, labProjectName(repo), repo)
        utimesSync(file(repo, '.stopped-by-down'), new Date(0), new Date(0))
      }
      if (restarts) pc.labs.restart()
    } else if (next() < 0.7) await run('down')
    // Kovo itself is on for the command, whatever `kovo down` did to the labs.
    if (['status', 'doctor', 'down'].includes(command) && !pc.world.on)
      await pc.cli('up', '--no-wait', '--json')
    if (unread !== undefined) {
      const path = file(repo, unread)
      mkdirSync(dirname(path), { recursive: true })
      const isNew = !existsSync(path)
      if (isNew) writeFileSync(path, '{}')
      chmodSync(path, 0)
      mend = () =>
        isNew ? rmSync(path, { force: true }) : existsSync(path) && chmodSync(path, 0o600)
    }
    if (replace) {
      renameSync(repo, `${repo}-before`)
      mkdirSync(join(repo, '.kovo'), { recursive: true })
      writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  always:\n    image: web:2\n')
      mend = () => {
        rmSync(repo, { recursive: true })
        renameSync(`${repo}-before`, repo)
      }
    }
    const wasOn = pc.labs.runs(labProjectName(repo))
    const { status, said, envelope } = await run(command, repo)
    const why = `seed ${seed}\n${story.join('\n')}\n${said}`
    assert.doesNotMatch(said, /EACCES/, why)
    for (const one of repos) {
      const about = claims(said, one)
      assert.ok(about.length <= 1, `${about.join(' and ')} of ${one}\n${why}`)
    }
    if (unread !== undefined) {
      // A lab can be stopped without that file, and then is.
      // `kovo down` speaks of the labs that it stops, and writes their mark anew: then this user may read it.
      const isDone =
        (command === 'lab stop' && status === 'ok') ||
        (command === 'down' && !wasOn) ||
        firstUnreadable([file(repo, unread)]) === null
      assert.ok(isDone || said.includes(file(repo, unread)), `the file is not named\n${why}`)
      const isAboutIt = command.startsWith('lab') || (repo === pc.shop && command !== 'up')
      // Setup asks whether its own lab is to run that the user has stopped.
      const asks = command === 'setup' && existsSync(file(pc.shop, '.stopped-by-user'))
      if (!isAboutIt) assert.equal(status, asks ? 'needs_human' : 'ok', why)
    }
    // Every job has ended by now.
    const promised = command === 'up' ? envelope.data.labs : []
    const isSaidToRun = command === 'lab boot' && status === 'ok' ? [repo] : promised
    for (const one of isSaidToRun) assert.ok(isUsable(one), `Kovo does not reach ${one}\n${why}`)
    // Setup brings back what was cut off, too.
    if (
      command === 'setup' &&
      kill !== undefined &&
      existsSync(file(repo, '.json')) &&
      !existsSync(file(repo, '.stopped-by-user'))
    )
      assert.ok(isUsable(repo) || givenUp.has(repo), `setup did not bring back ${repo}\n${why}`)
    for (const one of repos) {
      const now = await labNow(contextOf(pc), look, pc.home, one, { reach: 'always' })
      assert.equal(
        now.kind === 'runs',
        isUsable(one) && now.kind !== 'held',
        `${one}: ${now.kind}\n${why}`,
      )
    }
    // A boot of the other folder makes the lab that one's.
    if (replace && command === 'lab boot') rmSync(`${repo}-before`, { recursive: true })
    else mend()
    for (const one of repos)
      if (said.includes(`topped the lab of ${one} and kept its data`)) givenUp.add(one)
    if (command === 'lab boot') givenUp.delete(repo)
    rmSync(join(pc.home, 'run', `${labJobName(repo)}.json`), { force: true })
    // Whatever it was, the next start of Kovo brings back what has to come back.
    const last = await pc.cli(...ARGS.up())
    assert.equal(last.envelope.status, 'ok', last.said)
    for (const one of last.envelope.data.labs)
      assert.ok(isUsable(one), `${one} did not come back\n${why}\n${last.said}`)
    for (const one of repos.filter(
      lab =>
        existsSync(file(lab, '.json')) &&
        !existsSync(file(lab, '.stopped-by-user')) &&
        !givenUp.has(lab),
    ))
      assert.ok(isUsable(one), `${one} stayed off\n${why}\n${last.said}`)
  }
  return story.join('; ')
}
