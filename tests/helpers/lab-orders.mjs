/**
 * Commands about labs in a drawn order, some of them two at a time, or the second one while the labs of the first one still start or wait
 * for their turn. After each, every lab is on or off as the last command about it said, and what the command said is true. Of two labs
 * whose folders lie one inside the other, one is on at most. Between them the computer may restart, the folder of a lab that waits may be
 * replaced, and there may be a record that this user cannot read. The job that starts labs in turn pauses after each look, whatever happens.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { LAB_COMPOSE_FILE, labProjectName } from '../../packages/cli/src/lab-boot.mjs'
import { JOB_POLL_MS, readJob, runningJobs } from '../../packages/cli/src/background-job.mjs'
import { hasTurn } from '../../packages/cli/src/lab-folders.mjs'
import { isStartingLabs, runningLabJobs } from '../../packages/cli/src/lab-stop.mjs'
import { labsNowWarnings, waitingLabs } from '../../packages/cli/src/lab-now.mjs'
import { isMarkedOff } from '../../packages/cli/src/runtime/own-machine.mjs'
import { labJobName } from '../../packages/cli/src/setup-job-poll.mjs'
import { setupLogFile } from '../../packages/cli/src/setup-log.mjs'
import { withJobProcesses } from './lab-job-process.mjs'

/** Numbers below 1, the same for the same seed (mulberry32). @param {number} seed */
export function numbers(seed) {
  let at = seed
  return () => {
    at = (at + 0x6d2b79f5) | 0
    let x = Math.imul(at ^ (at >>> 15), 1 | at)
    x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296
  }
}

/**
 * How each command leaves a lab. `waits`: `kovo down` stopped it; `off`: the user did; `gone`: it was removed.
 * `tried`: it has to come back, and a restore of it has failed since, so only `kovo up` makes the next one.
 * @type {Record<string, (stand: string, is: { named: boolean, chosen: boolean, before: string }) => string[]>}
 */
const LEAVES = {
  up: stand => [stand === 'waits' || stand === 'tried' ? 'on' : stand],
  down: stand => [stand === 'on' ? 'waits' : stand],
  setup: (stand, { chosen }) => [stand === 'waits' || (chosen && stand === 'gone') ? 'on' : stand],
  'lab stop': (stand, { named }) => [named && stand !== 'gone' ? 'off' : stand],
  'lab down': (stand, { named }) => [named ? 'gone' : stand],
  'lab boot': (stand, { named }) => [named ? 'on' : stand],
}
const KINDS = Object.keys(LEAVES)
/** What it does to the lab is said where it is done. */
LEAVES.replace = stand => [stand]
/** One that was being started may have come so far, or has to come back. */
LEAVES.restart = (stand, { before }) =>
  stand === 'on' && before !== 'on' ? ['on', 'waits'] : [stand]

/** The computer restarts: no job of Kovo's goes on, and Docker starts what has a restart policy. */
async function restart(pc) {
  const atWork = () => runningJobs(pc.home, Date.now())
  for (const name of atWork()) process.kill(readJob(pc.home, name).pid, 'SIGKILL')
  while (atWork().length > 0) await delay(5)
  pc.labs.restart()
  return { envelope: { status: 'ok', data: {} }, said: 'the computer restarted' }
}

/**
 * Another folder takes the place of this lab's, while it waits behind another one; else nothing is done.
 * @returns {{ isSure: boolean, ranOn: boolean, putBack: () => void } | null} `isSure`: its turn had not come before that; `ranOn`: Docker
 *   had started something of it
 */
function replaceFolder(pc, repo) {
  const lab = waitingLabs({ now: Date.now }, pc.home).find(one => one.repo === repo)
  if (lab?.kind !== 'waits' || lab.before === null) return null
  renameSync(repo, `${repo}-before`)
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  always:\n    image: web:2\n')
  const isBehind = runningLabJobs(pc.home, Date.now()).includes(labJobName(lab.before))
  return {
    isSure: isBehind && hasTurn(pc.home, labProjectName(repo)),
    ranOn: pc.labs.runs(labProjectName(repo)),
    putBack: () => {
      rmSync(repo, { recursive: true })
      renameSync(`${repo}-before`, repo)
    },
  }
}

/** The record of the job of an app that this Kovo does not know, as `sudo kovo lab boot` leaves it: this user cannot read it. */
function unreadableRecord(pc) {
  const path = join(pc.home, 'run', `${labJobName(join(pc.homedir, 'fresh'))}.json`)
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, '{}\n')
  chmodSync(path, 0)
  return () => rmSync(path)
}

/** What the job that starts labs in turn did, for each second of its own time: it looks twice in one. */
function eachSecond(pc) {
  const most = { looks: 0, docker: 0, lines: 0 }
  const logged = () => {
    const file = setupLogFile(pc.home)
    return existsSync(file) ? readFileSync(file, 'utf8').split(' lab_turn=').length - 1 : 0
  }
  let [lines, last] = [0, { ms: 0, looks: 0, docker: 0, lines: 0 }]
  const onPause = ({ ms, rounds, docker }) => {
    const [all, before] = [logged(), last]
    last = { ms, looks: rounds, docker, lines: all - lines }
    lines = all
    assert.equal(ms, JOB_POLL_MS)
    for (const what of Object.keys(most))
      most[what] = Math.max(most[what], before[what] + last[what])
  }
  return { most, onPause }
}

const argsOf = ({ kind, repo }) =>
  ({
    up: ['up', '--no-wait', '--json'],
    down: ['down', '--json'],
    setup: ['setup', '--json'],
    'lab stop': ['lab', 'stop', '--app-folder', repo, '--json'],
    'lab down': ['lab', 'down', '--repo', repo, '--json'],
    'lab boot': ['lab', 'boot', '--repo', repo, '--json'],
  })[kind]

/**
 * @param {any} pc a computer with the labs `shop`, which setup is for, and `others`, all on but for `off`
 * @param {number} seed @param {number} steps
 * @param {{ pair?: string[], off?: string[], startMs?: number }} [more] `pair`: two of them, one inside the other. With it, commands come
 *   while labs start or wait for their turn, and the computer restarts then
 * @returns {Promise<Record<string, number>>} what was drawn, and the most that the job that starts labs in turn did in one second
 */
export async function drawOrders(t, pc, seed, steps, more = {}) {
  const { pair = null, off = [], startMs = 120 } = more
  const next = numbers(seed)
  const pick = list => list[Math.floor(next() * list.length)]
  const { most, onPause } = eachSecond(pc)
  withJobProcesses(t, pc, () => Math.floor(next() * startMs), onPause)
  const repos = [pc.shop, ...pc.others]
  const drawn = { commands: 0, whileSomeWait: 0, whileOneStarts: 0, restarts: 0, refused: 0 }
  const met = { replaced: 0, unreadable: 0, waitsHalfOn: 0 }
  /** @type {(() => void) | null} */
  let takeAway = null
  /** The computer has just restarted: Docker has started apps without what Kovo runs beside them. */
  let isHalfOn = false
  const isPaired = repo => pair?.includes(repo) === true
  const beside = repo => pair.find(one => one !== repo)
  let stands = new Map(repos.map(repo => [repo, [off.includes(repo) ? 'off' : 'on']]))
  const isUp = ({ kind }) => kind === 'up' || kind === 'setup'
  /** `first`: how the labs were before the command before this one, when that one may still be at work. */
  const after = ({ kind, repo }, from, first = from) =>
    new Map(
      repos.map(one => {
        const stand = is => LEAVES[kind](is, { ...about, before: is })
        const about = { named: one === repo, chosen: one === pc.shop }
        const was = first.get(one)
        const ends = from
          .get(one)
          .flatMap(is =>
            kind === 'restart'
              ? LEAVES.restart(is, { before: was.every(before => before === 'on') ? 'on' : was[0] })
              : stand(is),
          )
        if (!isPaired(one)) return [one, [...new Set(ends)]]
        const around = [...from.get(beside(one)), ...first.get(beside(one))]
        const isTaken = around.some(is => is === 'on' || is === 'waits')
        // One that comes back gives way to the other one, for good; with two commands its start may only have failed.
        if (isUp({ kind }) && from.get(one).includes('waits') && isTaken)
          ends.push('off', ...(from === first ? [] : ['waits']))
        // It still waited when somebody booted the other one.
        const isOvertaken =
          kind === 'lab boot' && repo === beside(one) && first.get(one).includes('waits')
        if (isOvertaken && from !== first) ends.push('off')
        return [one, [...new Set(ends)]]
      }),
    )
  const either = (some, others) =>
    new Map(repos.map(repo => [repo, [...new Set([...some.get(repo), ...others.get(repo)])]]))
  const story = []
  for (let step = 0; step < steps; step++) {
    if (pair !== null && next() < 0.4) {
      if (takeAway === null) takeAway = unreadableRecord(pc)
      else takeAway = void takeAway() ?? null
    }
    met.unreadable += Number(takeAway !== null)
    const drawOne = () => {
      const kind = pick(KINDS)
      return { kind, repo: kind.startsWith('lab') ? pick(repos) : null }
    }
    const commands = Array.from({ length: next() < 0.5 ? 2 : 1 }, drawOne)
    // Every other step is made for the wait: labs come back, and the next command comes before all of them are there.
    const isForWait = pair !== null && next() < 0.5
    const someWait = [...stands.values()].some(ends => ends.includes('waits'))
    if (isForWait)
      commands.splice(
        0,
        2,
        ...(someWait || isHalfOn
          ? [{ kind: 'up', repo: null }, drawOne()]
          : [{ kind: next() < 0.5 ? 'down' : 'restart', repo: null }]),
      )
    const inARow = pair !== null && commands.length === 2 && (isForWait || next() < 0.5)
    if (inARow && next() < 0.25) commands[1] = { kind: 'restart', repo: null }
    else if (inARow && next() < 0.35)
      commands[1] = { kind: 'replace', repo: pick(pc.others.filter(repo => !isPaired(repo))) }
    drawn.commands += commands.length
    drawn.restarts += Number(commands.at(-1).kind === 'restart')
    isHalfOn = commands.at(-1).kind === 'restart'
    story.push(
      commands
        .map(({ kind, repo }) => [kind, repo?.split('/').at(-1)].filter(Boolean).join(' '))
        .join(inARow ? ', then ' : ' & '),
    )
    const before = stands
    const { on, engine } = pc.world
    const isHalfOff = on ? !engine : !isMarkedOff({ homedir: pc.homedir })
    const pause = Math.floor(next() * 250)
    /** @type {ReturnType<typeof replaceFolder>} */
    let replaced = null
    const run = command => {
      if (command.kind === 'restart') return restart(pc)
      if (command.kind !== 'replace') return pc.cli(...argsOf(command))
      replaced = replaceFolder(pc, command.repo)
      const said = replaced === null ? 'no folder was replaced' : `${command.repo} was replaced`
      return { envelope: { status: 'ok', data: {} }, said }
    }
    const answers = []
    if (inARow) {
      answers.push(await run(commands[0]))
      await delay(pause)
      const waiting = waitingLabs({ now: Date.now }, pc.home)
      drawn.whileSomeWait += Number(waiting.some(({ kind }) => kind === 'waits'))
      const halfOn = waiting.filter(({ repo }) => pc.labs.runs(labProjectName(repo)))
      met.waitsHalfOn += Number(halfOn.length > 0)
      const look = { engineOf: () => pc.labs.engine, labLive: pc.world.setup.labLive }
      const told = await labsNowWarnings({ now: Date.now, platform: pc.platform }, look, pc.home, {
        skip: [],
      })
      for (const { repo } of halfOn)
        assert.ok(
          !told.some(({ message }) => message.startsWith(`The lab of ${repo} has not started`)),
        )
      drawn.whileOneStarts += Number(runningLabJobs(pc.home, Date.now()).length > 0)
      answers.push(await run(commands[1]))
    } else
      answers.push(
        ...(await Promise.all(
          commands.map(async (command, i) => {
            if (i > 0) await delay(pause)
            return run(command)
          }),
        )),
      )
    while (isStartingLabs(pc.home, Date.now())) await delay(10)
    replaced?.putBack()
    met.replaced += Number(replaced?.isSure === true)
    const [one, other] = commands
    const orders = !other
      ? [[one]]
      : inARow
        ? [[one, other]]
        : [
            [one, other],
            [other, one],
          ]
    const why = [`seed ${seed}`, ...story, ...answers.map(({ said }) => said)].join('\n')
    const isOnNow = repo => pc.labs.runs(labProjectName(repo))
    const statusOf = command => answers[commands.indexOf(command)].envelope.status
    // One that says it failed has promised nothing. That may be because of the other, or because two before it left Kovo off by halves.
    const failed = commands.filter(command => !['ok', 'needs_human'].includes(statusOf(command)))
    // A boot beside a lab that runs, or that has begun to start, is refused. One that waits is in nobody's way.
    const isRefused = ({ kind, repo }) =>
      kind === 'lab boot' && isPaired(repo) && (other || before.get(beside(repo)).includes('on'))
    for (const command of failed.filter(isRefused)) {
      drawn.refused++
      const isLast = command === commands.at(-1) && (inARow || !other)
      if (isLast) assert.ok(isOnNow(beside(command.repo)), `refused beside nothing\n${why}`)
    }
    const isSure = (!other || inARow) && !isHalfOff
    if (isSure)
      assert.deepEqual(
        failed.filter(command => !isRefused(command)),
        [],
        why,
      )
    // Setup asks before it starts a lab that the user has stopped.
    const asks =
      commands.some(({ kind }) => kind === 'setup') &&
      (before.get(pc.shop).includes('off') || (one.kind === 'lab stop' && one.repo === pc.shop))
    for (const command of commands.filter(one => statusOf(one) === 'needs_human'))
      assert.ok(command.kind === 'setup' && (asks || other), why)
    const tried = (command, from, first) => {
      const then = after(command, from, first)
      return failed.includes(command) ? either(from, then) : then
    }
    const ends = orders.map(order =>
      order.reduce((from, command, i) => tried(command, from, i > 0 ? before : from), before),
    )
    stands = ends.reduce(either)
    // Its turn came with another folder there, so Kovo did not start it, and it still has to come back. One that ran with that folder
    // the start of any other lab stops for good.
    if (replaced !== null)
      stands.set(other.repo, [
        ...['waits', ...(replaced.ranOn ? ['off'] : [])],
        ...(replaced.isSure ? [] : ['on', 'tried']),
      ])
    // Of a first boot that `kovo down` ended there can be nothing to bring back yet, and then it says so.
    const isGivenUp = repo =>
      answers.some(({ said }) =>
        said.includes(`lab of ${repo}. Its containers and data were kept. To start it again, run`),
      )
    for (const repo of repos.filter(isGivenUp)) stands.get(repo).push('gone')
    // A command that found Kovo's machine off turns it off again, also under a `kovo up` that came at the same time.
    const isOffAgain =
      other &&
      !inARow &&
      answers.some(({ said }) => said.includes('was off before, and is off again'))
    for (const repo of isOffAgain ? repos : [])
      if (before.get(repo).includes('waits')) stands.get(repo).push('waits')
    // Of a stop and a removal at the same time, the stop can be the one that is remembered.
    const ofOne = one.repo !== null && one.repo === other?.repo && !inARow
    if (ofOne && [one.kind, other.kind].sort().join() === 'lab down,lab stop')
      stands.get(one.repo).push('off')
    // One that was removed setup boots only when it knows that its files are finished, and says so.
    const isLeft = answers.some(({ said }) =>
      said.includes('Setup did not boot the lab on its own'),
    )
    const isRemoved = commands.some(({ kind, repo }) => kind === 'lab down' && repo === pc.shop)
    if (isLeft && (isRemoved || before.get(pc.shop).includes('gone')))
      stands.get(pc.shop).push('gone')
    for (const repo of repos) {
      const isOn = isOnNow(repo)
      const fits = stands.get(repo).filter(stand => (stand === 'on') === isOn)
      assert.notDeepEqual(
        fits,
        [],
        `${repo} is ${isOn ? 'on' : 'off'}, not ${stands.get(repo)}\n${why}`,
      )
      stands.set(repo, fits)
    }
    if (pair !== null) {
      assert.ok(!pair.every(isOnNow), `both of a pair are on\n${why}`)
      // Of two that come back, one does.
      if (
        !other &&
        isUp(one) &&
        failed.length === 0 &&
        pair.some(repo => before.get(repo).join() === 'waits')
      )
        assert.ok(pair.some(isOnNow), `neither of a pair came back\n${why}`)
    }
    for (const [i, { envelope }] of answers.entries()) {
      const { kind, repo } = commands[i]
      if (envelope.status !== 'ok' || isOffAgain) continue
      // What another command did to it at the same time, that one says.
      const isFree = lab =>
        commands.every(
          ({ kind: by, repo: of }, j) =>
            j === i || (of !== lab && !['down', 'restart'].includes(by)),
        )
      const promised = kind === 'up' ? envelope.data.labs : kind === 'lab boot' ? [repo] : []
      // One of a pair may give way, or start once the other one is stopped: `kovo up` cannot know.
      const isKept = lab => isFree(lab) && !(kind === 'up' && isPaired(lab))
      for (const lab of promised.filter(isKept))
        assert.deepEqual(stands.get(lab), ['on'], `${lab} was promised\n${why}`)
      if (kind !== 'up' || other) continue
      const waited = repos.filter(lab =>
        before.get(lab).some(is => is === 'waits' || is === 'tried'),
      )
      // One that was being started when the computer restarted runs, and is brought back as a whole.
      const mayCome = lab => waited.includes(lab) || (drawn.restarts > 0 && isOnNow(lab))
      assert.deepEqual(
        promised.filter(lab => !mayCome(lab)),
        [],
        why,
      )
      const surely = waited.filter(lab => before.get(lab).length === 1)
      assert.deepEqual(
        surely.filter(lab => !promised.includes(lab)),
        [],
        why,
      )
    }
  }
  takeAway?.()
  if (pair === null) return drawn
  // Two looks in a second, each about one lab at most: it is started, or the log says why not, and Docker stops what runs of it.
  assert.ok(most.lines <= 2, `${most.lines} lines in the log in one second\n${story.join('\n')}`)
  assert.ok(most.docker <= 2 * 8, `Docker was asked ${most.docker} times in one second`)
  assert.ok(most.looks <= 2 * 8, `${most.looks} looks at the jobs in one second`)
  return {
    ...drawn,
    ...met,
    looksInASecond: most.looks,
    dockerInASecond: most.docker,
    linesInASecond: most.lines,
  }
}
