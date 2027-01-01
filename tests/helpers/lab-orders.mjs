/**
 * Commands about three labs in a drawn order, some of them two at a time. After each, every lab is on or off as the last command about it
 * said, and what the command said is true.
 */
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { labProjectName } from '../../packages/cli/src/lab-boot.mjs'
import { runningLabJobs } from '../../packages/cli/src/lab-stop.mjs'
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
 * @type {Record<string, (stand: string, is: { named: boolean, chosen: boolean }) => string[]>}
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

const argsOf = ({ kind, repo }) =>
  ({
    up: ['up', '--no-wait', '--json'],
    down: ['down', '--json'],
    setup: ['setup', '--json'],
    'lab stop': ['lab', 'stop', '--app-folder', repo, '--json'],
    'lab down': ['lab', 'down', '--repo', repo, '--json'],
    'lab boot': ['lab', 'boot', '--repo', repo, '--json'],
  })[kind]

/** @param {any} pc a computer with the labs `shop`, which setup is for, `app` and `zoo`, all on @param {number} seed @param {number} steps */
export async function drawOrders(t, pc, seed, steps) {
  const next = numbers(seed)
  const pick = list => list[Math.floor(next() * list.length)]
  withJobProcesses(t, pc, () => Math.floor(next() * 120))
  const repos = [pc.shop, pc.app, pc.zoo]
  let stands = new Map(repos.map(repo => [repo, ['on']]))
  const after = ({ kind, repo }, from) =>
    new Map(
      repos.map(one => {
        const is = { named: one === repo, chosen: one === pc.shop }
        return [one, [...new Set(from.get(one).flatMap(stand => LEAVES[kind](stand, is)))]]
      }),
    )
  const either = (some, others) =>
    new Map(repos.map(repo => [repo, [...new Set([...some.get(repo), ...others.get(repo)])]]))
  const story = []
  for (let step = 0; step < steps; step++) {
    const commands = Array.from({ length: next() < 0.5 ? 2 : 1 }, () => {
      const kind = pick(KINDS)
      return { kind, repo: kind.startsWith('lab') ? pick(repos) : null }
    })
    story.push(
      commands
        .map(({ kind, repo }) => [kind, repo?.split('/').at(-1)].filter(Boolean).join(' '))
        .join(' & '),
    )
    const before = stands
    const { on, engine } = pc.world
    const isHalfOff = on ? !engine : !isMarkedOff({ homedir: pc.homedir })
    const pause = Math.floor(next() * 250)
    const answers = await Promise.all(
      commands.map(async (command, i) => {
        if (i > 0) await delay(pause)
        return pc.cli(...argsOf(command))
      }),
    )
    while (runningLabJobs(pc.home, Date.now()).length > 0) await delay(10)
    const [one, other] = commands
    const orders = other
      ? [
          [one, other],
          [other, one],
        ]
      : [[one]]
    const why = [`seed ${seed}`, ...story, ...answers.map(({ said }) => said)].join('\n')
    const statusOf = command => answers[commands.indexOf(command)].envelope.status
    // One that says it failed has promised nothing. That may be because of the other, or because two before it left Kovo off by halves.
    const failed = commands.filter(command => !['ok', 'needs_human'].includes(statusOf(command)))
    if (!other && !isHalfOff) assert.deepEqual(failed, [], why)
    // Setup asks before it starts a lab that the user has stopped.
    const asks =
      commands.some(({ kind }) => kind === 'setup') && before.get(pc.shop).includes('off')
    for (const command of commands.filter(one => statusOf(one) === 'needs_human'))
      assert.ok(command.kind === 'setup' && (asks || other), why)
    const tried = (command, from) =>
      failed.includes(command) ? either(from, after(command, from)) : after(command, from)
    const ends = orders.map(order => order.reduce((from, command) => tried(command, from), before))
    stands = ends.reduce(either)
    // Of a first boot that `kovo down` ended there can be nothing to bring back yet, and then it says so.
    const isGivenUp = repo =>
      answers.some(({ said }) =>
        said.includes(`lab of ${repo}. Its containers and data were kept. To start it again, run`),
      )
    for (const repo of repos.filter(isGivenUp)) stands.get(repo).push('gone')
    for (const repo of repos) {
      const isOn = pc.labs.runs(labProjectName(repo))
      const fits = stands.get(repo).filter(stand => (stand === 'on') === isOn)
      assert.notDeepEqual(
        fits,
        [],
        `${repo} is ${isOn ? 'on' : 'off'}, not ${stands.get(repo)}\n${why}`,
      )
      stands.set(repo, fits)
    }
    for (const [i, { envelope }] of answers.entries()) {
      const { kind, repo } = commands[i]
      if (envelope.status !== 'ok') continue
      // What another command did to it at the same time, that one says.
      const isFree = lab =>
        commands.every(({ kind: by, repo: of }, j) => j === i || (of !== lab && by !== 'down'))
      const promised = kind === 'up' ? envelope.data.labs : kind === 'lab boot' ? [repo] : []
      for (const lab of promised.filter(isFree))
        assert.deepEqual(stands.get(lab), ['on'], `${lab} was promised\n${why}`)
      if (kind !== 'up' || other) continue
      const waited = repos.filter(lab => before.get(lab).includes('waits'))
      assert.deepEqual(
        promised.filter(lab => !waited.includes(lab)),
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
}
