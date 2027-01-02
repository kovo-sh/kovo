// What the server itself says about a start that does not become healthy: why it refused, or that it is still at work on its database.
//
// A server that refused ends with an error whose `code` names the reason (`REFUSALS`), and Node writes
// that error to the server's log. The log can also hold a one-time token, so only the sentence of such an error ever leaves this file.
//
// A server that refused does not become healthy by waiting, so the wait of `kovo up` and `kovo upgrade` ends with it. Docker would start
// it again and again, each time with a new copy or change that fills the disk, and a start that waits its turn at Docker is not begun
// anew by the next `docker compose up`. So Kovo stops the server: the next command starts it at once.
//
// Kovo stops every new server that failed before it says how the database is (`stack-back.mjs`): one that goes on trying could still change
// it. Only a server that is changing the database has not failed, however long that takes ({@link databaseWork}): that one stays on. One
// that Docker started again by itself has: its start before ended, so its next try gets no more than the usual time.
import { redactText } from './fix-prompt.mjs'
import { dockerFailure, runStackDocker } from './stack-engine.mjs'
import { SERVICES, writeState } from './stack-files.mjs'
import { capital, CliError, readState } from './util.mjs'

/** The errors of `src/server/storage/store-before-migration.ts` and `store-session.ts` with which a server refuses its database. */
const REFUSALS = ['NO_ROOM_FOR_COPY', 'NO_ROOM_FOR_CHANGE', 'NO_ROOM_FOR_LOG', 'SCHEMA_DOWNGRADE_REFUSED']

/** The word of `store-before-migration.ts` while it changes the database, as one line of JSON. */
const CHANGE = 'DATABASE_CHANGE'

/** @typedef {ReturnType<typeof import('./stack-engine.mjs').resolveStackConfig>} StackConfig */

/** @param {StackConfig} config */
const serverContainer = ({ project }) => `${project}-${SERVICES[0]}-1`

/**
 * The sentence of the first refusal in what the server wrote to stderr. Node prints an uncaught error as `Name: sentence`, its stack and
 * its fields, all of these indented; the `code` of the error itself, not of its cause, is indented by two.
 * @param {string} log @returns {string | null}
 */
function refusalIn(log) {
  /** @type {string | null} */
  let sentence = null
  for (const line of log.split(/\r?\n/)) {
    const code = /^ {2}code: '(\w+)',?$/.exec(line)?.[1]
    if (code !== undefined && REFUSALS.includes(code) && sentence !== null) return redactText(sentence, { max: Number.POSITIVE_INFINITY })
    if (!line.startsWith('  ')) sentence = /^\w+: (.+)$/.exec(line)?.[1] ?? null
  }
  return null
}

/**
 * @returns {Promise<{ Running: boolean, Restarting: boolean, StartedAt: string, Health?: { Status: string } } | null>} null: Docker did not
 *   say
 */
async function serverState(ctx, config) {
  const res = await runStackDocker(ctx, config, ['inspect', '--format', '{{json .State}}', '--type', 'container', serverContainer(config)])
  if (res.code !== 0) return null
  try {
    return JSON.parse(String(res.stdout))
  } catch {
    // The caller waits on, as it does for a server that says nothing.
    return null
  }
}

/**
 * Has the health check of its image not passed once since the server started, as right after a restart of the computer? Then it has begun
 * no scan. @param {object} ctx @param {StackConfig} config
 */
export const isStillStarting = async (ctx, config) => (await serverState(ctx, config))?.Health?.Status === 'starting'

/** Has the server ended since a command started it, so that Docker started it again by itself? null: Docker did not say */
async function hasRestarted(ctx, config) {
  // A start by a command, or by a Docker that was itself started again, sets the count back to 0.
  const res = await runStackDocker(ctx, config, ['inspect', '--format', '{{json .RestartCount}}', '--type', 'container', serverContainer(config)])
  const count = /^\d+$/.exec(String(res.stdout).trim())?.[0]
  return res.code !== 0 || count === undefined ? null : Number(count) > 0
}

/** Everything the server wrote to stderr since then; null: Docker did not say. @param {string} since */
async function serverLog(ctx, config, since) {
  const log = await runStackDocker(ctx, config, ['logs', '--since', since, serverContainer(config)])
  return log.code === 0 ? String(log.stderr ?? '') : null
}

/**
 * How far the change of the database is, by the last word about it; null: none is under way.
 * @param {string} log of one start of the server @returns {string | null}
 */
function changeIn(log) {
  /** @type {string | null} */
  let how = null
  for (const line of log.split(/\r?\n/)) {
    if (!line.startsWith(`{"code":"${CHANGE}"`)) continue
    let word
    try {
      word = JSON.parse(line)
    } catch {
      // Cut off: the word before it still holds.
      continue
    }
    if (word.stage === 'over') how = null
    if (word.stage === 'copy') how = 'it saves a copy of the database before it changes it'
    if (word.stage === 'change') how = `it is at step ${Number(word.step)} of ${Number(word.of)} of the change`
  }
  return how === null ? null : `the new server is still at work on Kovo's database, and ${how}`
}

/**
 * Is the server changing its database now? Its own word and the state of its container tell.
 * @typedef {{ kind: 'at_work', how: string } | { kind: 'tries_again' } | { kind: 'not_at_work' } | { kind: 'stopped' }
 *   | { kind: 'unknown' }} DatabaseWork
 *   `how`: a clause, the same for every command; `tries_again`: it changes the database, but it has failed before and Docker started it
 *   again, which can go on for ever; `stopped`: it does not run, and Docker does not start it by itself; `unknown`:
 *   Docker did not say
 * @param {object} ctx @param {StackConfig} config @returns {Promise<DatabaseWork>}
 */
export async function databaseWork(ctx, config) {
  const now = await serverState(ctx, config)
  if (now === null) return { kind: 'unknown' }
  // Ended in the middle of it, maybe: SQLite drops a change that was cut off.
  if (now.Restarting) return { kind: 'not_at_work' }
  if (!now.Running) return { kind: 'stopped' }
  const log = await serverLog(ctx, config, now.StartedAt)
  if (log === null) return { kind: 'unknown' }
  const how = changeIn(log)
  if (how === null) return { kind: 'not_at_work' }
  const again = await hasRestarted(ctx, config)
  if (again === null) return { kind: 'unknown' }
  return again ? { kind: 'tries_again' } : { kind: 'at_work', how }
}

/**
 * For a call that waits for the server: looks whether that is at work on its database, and tells it when that changes. A job
 * (`ctx.onDatabaseWork`), and a person's command without a `--timeout` of theirs, wait for the end of that work, however long it takes.
 * @param {object} ctx `onDatabaseWork`: hears `how` of {@link DatabaseWork}, and null once it is over
 * @param {StackConfig} config @param {{ json?: boolean, timeout?: string }} flags
 * @returns {() => Promise<boolean>} whether the call has to wait on because of it
 */
export function followWork(ctx, config, flags) {
  const waitsOn = ctx.onDatabaseWork !== undefined || (!flags.json && flags.timeout === undefined)
  // An agent's call only has to know at its end (`unhealthyError`).
  if (!waitsOn && flags.json) return async () => false
  const inTerminal = (/** @type {string | null} */ how) => {
    if (how !== null) ctx.err(`[kovo] ${capital(how)}.${waitsOn ? ' Nothing has failed: Kovo waits until that is over.' : ''}`)
  }
  const tell = ctx.onDatabaseWork ?? inTerminal
  /** @type {string | null} */
  let told = null
  return async () => {
    const work = await databaseWork(ctx, config)
    const how = work.kind === 'at_work' ? work.how : null
    if (how !== told) tell(how)
    told = how
    return waitsOn && how !== null
  }
}

/**
 * Called right before `docker compose up`. The answer asks whether a server that started since then has refused, and why. Docker's own
 * time of the start tells: the log also has the starts from before, whose reason may be gone by now.
 * @param {object} ctx @param {StackConfig} config @returns {Promise<() => Promise<string | null>>}
 */
export async function watchRefusal(ctx, config) {
  if (refusalBefore(config.home) !== null) writeState(config.home, { refusal: null })
  const before = await serverState(ctx, config)
  /** @type {string | null} */
  let since = null
  return async () => {
    const now = await serverState(ctx, config)
    if (now === null || (since === null && now.StartedAt === before?.StartedAt)) return null
    since ??= now.StartedAt
    if (now.Running && !now.Restarting && now.StartedAt === since) return null
    const log = await serverLog(ctx, config, since)
    return log === null ? null : refusalIn(log)
  }
}

/**
 * Why the last start failed, for `kovo status`; null when it did not, or for another reason.
 * @param {string} home @returns {string | null}
 */
export const refusalBefore = home => readState(home).refusal ?? null

/**
 * Stop the server after a start that failed. Docker does not start it again by itself, and the next command of this Kovo does at once.
 * @param {object} ctx @param {StackConfig} config
 * @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', reason: string }>} `reason`: a clause without its period
 */
export async function stopFailedServer(ctx, config) {
  const res = await runStackDocker(ctx, config, ['stop', serverContainer(config)])
  return res.code === 0 ? { kind: 'stopped' } : { kind: 'failed', reason: dockerFailure('`docker stop`', res).message.replace(/\.$/, '') }
}

/** A server that refused. After an update, `orLabsAsBefore` in `stack-back.mjs` adds how to use the version before again. */
export class RefusedError extends CliError {
  /** @param {string} refusal @param {StackConfig} config @param {boolean} isStopped */
  constructor(refusal, config, isStopped) {
    const now = isStopped ? 'Kovo stopped the server, so that it does not try again and again. ' : ''
    super(`Kovo's server did not start. ${refusal}`, { hint: `${now}Once this is solved, run the same command again.` })
    this.config = config
    this.isStopped = isStopped
  }
}

/** @param {object} ctx @param {StackConfig} config @param {string} refusal @returns {Promise<RefusedError>} */
export async function refusedError(ctx, config, refusal) {
  writeState(config.home, { refusal, versionBefore: null })
  const { kind } = await stopFailedServer(ctx, config)
  return new RefusedError(refusal, config, kind === 'stopped')
}
