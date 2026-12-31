// The words of a wait that Kovo itself does not limit: its Docker, or its VM, stops the labs in it before it ends, or launches a
// container of a lab that is to stop. The user hears
// since when, what goes on, and, once it takes longer than the containers' own stop times allow, how to end it by force and what
// that costs. The stop script (`linux-lab-shutdown.mjs`) writes those times down before it stops the first lab, because Docker
// cannot say them any more once a container has stopped or Docker itself is ending.
import { commandLineOrNull } from './linux-host.mjs'

/** Docker's documented stop time of a container that sets none of its own (`docker stop --time`). */
export const DOCKER_DEFAULT_SECONDS = 10

/**
 * @typedef {{ kind: 'unknown' } | { kind: 'known', seconds: number, unlimited: boolean }} StopTimes the stop times of the containers
 *   that ran when the stop began. `seconds`: all together, so also a stop of one after the other ends within it. `unlimited`: one
 *   of them has a negative stop time, for which Docker waits without end
 */

/** @param {string} text a line per container: its `.Config.StopTimeout` as JSON @returns {StopTimes} */
export function readStopTimes(text) {
  const lines = text.split('\n').filter(line => line !== '')
  if (!lines.every(line => /^(null|-?\d+)$/.test(line))) return { kind: 'unknown' }
  const times = lines.map(line => (line === 'null' ? DOCKER_DEFAULT_SECONDS : Number(line)))
  const seconds = times.filter(time => time > 0).reduce((sum, time) => sum + time, 0)
  return { kind: 'known', seconds, unlimited: times.some(time => time < 0) }
}

/** The time of day, with the day when that is not today's. @param {number} ms @param {number} now */
export function clock(ms, now) {
  const [then, today] = [new Date(ms), new Date(now)]
  const day = then.toDateString() === today.toDateString() ? {} : /** @type {const} */ ({ day: 'numeric', month: 'short' })
  return then.toLocaleString('en-GB', { ...day, hour: '2-digit', minute: '2-digit' })
}

/**
 * One line about a stop that goes on, without its period.
 * @param {{ what: string, since: number, doing: string, times: StopTimes, force: string }} stop `what` stops, in words after "waiting
 *   for"; `doing`: what it does now; `force`: the command that ends it at once
 * @param {number} now
 */
export function stopLine({ what, since, doing, times, force }, now) {
  const line = `waiting for ${what} since ${clock(since, now)}: ${doing}`
  if (times.kind === 'known' && now - since <= times.seconds * 1_000) return line
  const endless = times.kind === 'known' && times.unlimited ? ', and one has no limit' : ''
  const why = times.kind === 'known'
    ? `That is longer than the stop times of its containers add up to (${times.seconds} s${endless})`
    : 'Docker does not say how long its containers may take'
  return `${line}. ${why}. To end it by force, run \`${force}\`: what an app or a database in it has not saved by then is lost`
}

/**
 * One line about a start that goes on, without its period. Nothing says how long a start may take: past `usualMs`, which is no
 * limit, the line has the way out too.
 * @param {{ what: string, since: number, doing: string, usualMs: number, force: string }} start `what` starts, in words after
 *   "waiting for"; `force`: the command that ends it at once, after which it starts once more
 * @param {number} now
 */
export function startLine({ what, since, doing, usualMs, force }, now) {
  const line = `waiting for ${what} since ${clock(since, now)}: ${doing}`
  if (now - since <= usualMs) return line
  return `${line}. That takes longer than usual, which can be right for labs with many containers. To end it by force, run ` +
    `\`${force}\`: it then starts once more, and what an app or a database in it has not saved by then is lost`
}

/** How long the launch of one container usually takes at most. No limit: the {@link launchLine} has the way out from then on. */
const USUAL_LAUNCH_MS = 60_000

/**
 * One line about the launch of a container that a stop of a lab waits for, without its period.
 * @param {{ container: string, since: number, answers: boolean, force: () => Promise<string | null> }} launch `answers`: Kovo can ask
 *   how far it is; `force`: the command that ends the engine, and the launch with it, or null when Kovo does not know it
 * @param {number} now
 */
export async function launchLine({ container, since, answers, force }, now) {
  const line = `waiting for Kovo's Docker to start ${container} since ${clock(since, now)}: `
    + `it starts the labs again that ran when it stopped, one container at a time${answers ? '' : ', but it does not answer'}`
  if (now - since <= USUAL_LAUNCH_MS) return line
  const slow = `${line}. That takes longer than usual for one container`
  const command = await force()
  return command === null ? slow : `${slow}. To end it by force, run \`${command}\`: that ends Kovo's Docker with every lab in it, `
    + 'and what an app or a database there has not saved by then is lost'
}

/**
 * The Kovo command in process `pid`. Only its leading words: what follows can be an address with a password in it.
 * @param {Parameters<typeof commandLineOrNull>[0]} ctx @param {number} pid
 */
async function commandOf(ctx, pid) {
  const args = ((await commandLineOrNull(ctx, String(pid))) ?? '').split('\0')
  const script = args.findIndex(arg => arg.endsWith('/kovo.mjs'))
  if (script < 0) return `another command of Kovo (process ${pid})`
  const rest = args.slice(script + 1)
  const end = rest.findIndex(arg => !/^[a-z][a-z-]*$/.test(arg))
  return `\`${['kovo', ...rest.slice(0, end < 0 ? rest.length : end)].join(' ')}\` (process ${pid})`
}

/**
 * One line about the command that holds the turn, without its period.
 * @param {Parameters<typeof commandLineOrNull>[0]} ctx @param {import('../setup-lock.mjs').LockRecord} owner
 * @param {string} what it works on @param {string | null} stop the {@link stopLine} of what it waits for @param {number} now
 */
export async function turnLine(ctx, owner, what, stop, now) {
  const since = clock(Date.parse(owner.startedAt), now)
  const line = `waiting for ${await commandOf(ctx, owner.pid)}, which has been working on ${what} since ${since}`
  return stop === null ? line : `${line}. It is ${stop}`
}

/**
 * Say a line as progress when it is another one than before: a wait asks again every second or minute.
 * @param {{ notice(event: import('./linux.mjs').RuntimeNotice): void }} ctx
 */
export function sayChanges(ctx) {
  let said = ''
  return (/** @type {string} */ label) => {
    if (label !== said) ctx.notice({ kind: 'progress', label, step: 0, total: null })
    said = label
  }
}
