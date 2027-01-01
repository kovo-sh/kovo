/**
 * Commands about labs in a drawn order, some of them two at a time, or the second one while the labs of the first one still start or wait
 * for their turn. After each, every lab is on or off as the last command about it said, and what the command said is true. Of two labs
 * whose folders lie one inside the other, one is on at most. Between them the computer may restart.
 */
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { labProjectName } from '../../packages/cli/src/lab-boot.mjs'
import { readJob, runningJobs } from '../../packages/cli/src/background-job.mjs'
import { isStartingLabs, runningLabJobs } from '../../packages/cli/src/lab-stop.mjs'
import { waitingLabs } from '../../packages/cli/src/labs-after-restart.mjs'
import { isMarkedOff } from '../../packages/cli/src/runtime/own-machine.mjs'
import { withJobProcesses } from './lab-job-process.mjs'

/** Numbers below 1, the same for the same seed (mulberry32). @param {number} seed */
function numbers(seed) {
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
 * @type {Record<string, (stand: string, is: { named: boolean, chosen: boolean, before: string }) => string[]>}
 */
const LEAVES = {
  up: stand => [stand === 'waits' ? 'on' : stand],
  down: stand => [stand === 'on' ? 'waits' : stand],
  setup: (stand, { chosen }) => [stand === 'waits' || (chosen && stand === 'gone') ? 'on' : stand],
  'lab stop': (stand, { named }) => [named && stand !== 'gone' ? 'off' : stand],
  'lab down': (stand, { named }) => [named ? 'gone' : stand],
  'lab boot': (stand, { named }) => [named ? 'on' : stand],
}
const KINDS = Object.keys(LEAVES)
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
 * @returns {Promise<Record<'commands' | 'whileSomeWait' | 'whileOneStarts' | 'restarts' | 'refused', number>>} what was drawn
 */
export async function drawOrders(t, pc, seed, steps, more = {}) {
  const { pair = null, off = [], startMs = 120 } = more
  const next = numbers(seed)
  const pick = list => list[Math.floor(next() * list.length)]
  withJobProcesses(t, pc, () => Math.floor(next() * startMs))
  const repos = [pc.shop, ...pc.others]
  const drawn = { commands: 0, whileSomeWait: 0, whileOneStarts: 0, restarts: 0, refused: 0 }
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
        ...(someWait ? [{ kind: 'up', repo: null }, drawOne()] : [{ kind: 'down', repo: null }]),
      )
    const inARow = pair !== null && commands.length === 2 && (isForWait || next() < 0.5)
    if (inARow && next() < 0.25) commands[1] = { kind: 'restart', repo: null }
    drawn.commands += commands.length
    drawn.restarts += Number(commands[1]?.kind === 'restart')
    story.push(
      commands
        .map(({ kind, repo }) => [kind, repo?.split('/').at(-1)].filter(Boolean).join(' '))
        .join(inARow ? ', then ' : ' & '),
    )
    const before = stands
    const { on, engine } = pc.world
    const isHalfOff = on ? !engine : !isMarkedOff({ homedir: pc.homedir })
    const pause = Math.floor(next() * 250)
    const run = command => (command.kind === 'restart' ? restart(pc) : pc.cli(...argsOf(command)))
    const answers = []
    if (inARow) {
      answers.push(await run(commands[0]))
      await delay(pause)
      const waiting = waitingLabs({ now: Date.now }, pc.home)
      drawn.whileSomeWait += Number(waiting.some(({ kind }) => kind === 'waits'))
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
      const waited = repos.filter(lab => before.get(lab).includes('waits'))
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
  return drawn
}
