// Which scans the running Kovo server has not finished, and which of them an upgrade would interrupt.
import { redactText } from './fix-prompt.mjs'
import { checkHealth, listWorkspace, normalizeServerUrl, resolveConnection, RpcError } from './rpc.mjs'
import { machineOf } from './runtime/own-machine.mjs'
import { databaseWork, isStillStarting } from './server-refusal.mjs'
import { ownDockerOff } from './sandbox-stop.mjs'
import { isScanAtWork } from './scan-record.mjs'
import {
  engineHome, ManagedEngineError, readContainerSessionToken, runStackDocker, stackRuntime, UsersDockerDownError,
} from './stack-engine.mjs'
import { stackServer } from './stack-owner.mjs'
import { kovoCommand } from './user-command.mjs'
import { assertNever, CliError, isNonTerminalRunStatus, isQuestion, readState, stackConnection } from './util.mjs'

/**
 * @typedef {{ id: string, status: string, work: 'under_way' | 'none' | 'untold' }} OpenRun `work`: what a restart of the server cuts off.
 *   `under_way`: also the last work of a scan that is paused, and a retest of one that has ended; `none`: the scan only waits for a
 *   person, and is the same after a restart; `untold`: an older server, which says "paused" in both cases
 */

/**
 * The runs that have not ended or still have work under way. An older server does not say (`openRuns`), and a refusal would then
 * stop every first upgrade from it: there its newest runs must do. A run they leave out is interrupted, never misdirected.
 * @returns {OpenRun[]}
 */
export function activeRuns(workspace) {
  if (workspace.openRuns !== null) {
    return workspace.openRuns.map(({ id, status, sendsRequests }) =>
      ({ id, status, work: sendsRequests === false && isNonTerminalRunStatus(status) ? 'none' : 'under_way' }))
  }
  const seen = new Map()
  for (const run of [...workspace.recentRuns, ...workspace.projects.map(p => p?.latestRun)]) {
    if (!run || typeof run.id !== 'string' || !isNonTerminalRunStatus(run.status)) continue
    seen.set(run.id, { id: run.id, status: run.status, work: run.status === 'running' ? 'under_way' : 'untold' })
  }
  return [...seen.values()]
}

/**
 * @typedef {ReturnType<typeof import('./stack-engine.mjs').resolveStackConfig>} StackConfig
 * @typedef {Awaited<ReturnType<typeof checkHealth>>} Health
 * @typedef {{ kind: 'none', forwards: boolean } | Exclude<import('./stack-owner.mjs').StackServer, { kind: 'none' }>
 *   | { kind: 'unknown', reason: string }} ServerLook what Docker says about the container of the server. `forwards`: the address can hang
 *   up although no server is there, as Kovo's own machine forwards the port; `reason`: a clause without its period
 */

/** Docker's word on the server. It starts Kovo's own Docker when that is off. @param {StackConfig} config @returns {Promise<ServerLook>} */
async function askDocker(ctx, config) {
  const docker = (/** @type {string[]} */ args) => runStackDocker(ctx, config, args)
  const server = await stackServer(docker, { home: await engineHome(ctx, config), project: config.project })
  return server.kind === 'none' ? { kind: 'none', forwards: machineOf((await stackRuntime(ctx, config)).engine) !== null } : server
}

/** {@link askDocker} for a command that only looks: it starts nothing. @param {StackConfig} config @returns {Promise<ServerLook>} */
async function lookAtServer(ctx, config) {
  try {
    return (await ownDockerOff(ctx, config.home)) ? { kind: 'none', forwards: true } : await askDocker(ctx, config)
  } catch (error) {
    if (!(error instanceof CliError) || isQuestion(error)) throw error
    // Without a Docker there is no container.
    if (error instanceof UsersDockerDownError || (error instanceof ManagedEngineError && error.result.kind === 'missing'))
      return { kind: 'none', forwards: true }
    return { kind: 'unknown', reason: clause(error) }
  }
}

/** Is it Kovo's server that answers, well or not? @param {Health} health */
const speaks = health => health.ok || health.degraded

/**
 * Does the server surely not run? Its container tells. Where Docker has none, a server can still run without it: then nobody may listen.
 * @param {ServerLook} look @param {Health} health
 */
const isOff = (look, { status, error }) => look.kind === 'off' ||
  (look.kind === 'none' && status === 0 && (error === 'ECONNREFUSED' || (error === 'ECONNRESET' && look.forwards)))

/** What Docker says about a server that does not answer, as a sentence. @param {ServerLook} look */
function dockerSays(look) {
  switch (look.kind) {
    case 'up': {
      const again = look.restarts === 0 ? '' : `, and that Docker has started it again ${look.restarts} times`
      return `Docker says that the container of the server runs since ${look.startedAt}${again}.`
    }
    case 'off':
      return look.restarting
        ? 'Docker says that the server ends at each start, and that it starts it again and again.'
        : 'Docker says that the container of the server does not run.'
    case 'none':
      return 'Docker has no container of the server.'
    case 'unknown':
      return `Docker did not say whether the server runs: ${look.reason}.`
    default:
      return assertNever(look, 'look at the server')
  }
}

/**
 * Why Kovo's server surely does not run, as a sentence; null when it runs, or may run. Kovo's own Docker starts for it, and the server
 * with that. Throws when Docker does not say.
 * @param {object} ctx @param {StackConfig} config @returns {Promise<string | null>}
 */
export async function whyServerOff(ctx, config) {
  const health = await checkHealth(ctx, config)
  if (speaks(health)) return null
  const look = await askDocker(ctx, config)
  return isOff(look, health) ? dockerSays(look) : null
}

/** The session in the container of the local stack; undefined: nobody could read it. @param {StackConfig} config */
async function containerSession(ctx, config) {
  try {
    return await readContainerSessionToken(ctx, config)
  } catch (error) {
    if (isQuestion(error)) throw error
    return undefined
  }
}

/**
 * Which scans has the server not finished (running, queued, waiting, paused, budget-paused)? None when it surely does not run; any
 * other server is asked, however its `/health` is. An insecure or malformed session.json throws, as everywhere else in the CLI.
 * Session: `session` > KOVO_TOKEN > saved session.json for this URL > the container's local session (local stack).
 * @param {object} ctx @param {StackConfig} config @param {{ url?: string }} [flags] @param {string} [session]
 * @returns {Promise<ScansSeen>}
 */
export async function detectActiveScans(ctx, config, flags = {}, session) {
  let conn
  try {
    conn = flags.url ? { url: normalizeServerUrl(flags.url), origin: normalizeServerUrl(flags.url) } : { url: config.url, origin: config.origin }
  } catch (error) {
    return notChecked(error)
  }
  const health = await checkHealth(ctx, conn, { timeoutMs: 3_000 })
  const look = speaks(health) ? null : await lookAtServer(ctx, config)
  if (look !== null && isOff(look, health)) return NO_SCANS
  let token = session ?? resolveConnection(ctx, { url: conn.url, home: config.home }).token
  if (!token && !flags.url) token = await containerSession(ctx, config)
  const scans = !token && health.status === 0
    ? notChecked(`Kovo does not answer at ${conn.url}: ${health.error}`)
    : await listActiveScans(ctx, conn, token)
  // What the server itself says about its scans comes first, also when it is not well.
  if (scans.checked) return scans
  // Another program can answer at the address of a server that does not run.
  if (health.ok && (await lookAtServer(ctx, config)).kind === 'off') return NO_SCANS
  if (scans.wantsSignIn) return scans
  const isElsewhere = !speaks(health) && (health.status !== 0 || HUNG_UP.includes(health.error))
  return { ...scans, look, isCutOff: isElsewhere || look?.kind === 'unknown' }
}

/** Nobody takes the connection, or what takes it only forwards it. */
const HUNG_UP = ['ECONNREFUSED', 'ECONNRESET']

/**
 * @typedef {{ checked: true, active: OpenRun[] }
 *   | { checked: false, reason: string, wantsSignIn: boolean, look: ServerLook | null, isCutOff: boolean, active: [] }} ScansSeen
 *   `checked: false`: nobody could say, so a scan may run; `reason`: a clause without its period; `wantsSignIn`: the server answers, and
 *   a sign-in is what it lacks; `look`: what Docker says about a server that does not answer; `isCutOff`: a start of Kovo can bring back
 *   what this lacked: the session in the container, the port of the dashboard, or Docker. Else the server itself gives no answer
 */

/**
 * @typedef {ScansSeen & { kept: import('./lab-news.mjs').LabNews[] }} ScansRefused `active`: without the scans that the command keeps;
 *   `kept`: what its answer says of those
 */

/** @type {ScansSeen} */
const NO_SCANS = { checked: true, active: [] }

/** @param {any} error */
const clause = error => redactText(error?.message ?? error, { max: 200 }).replace(/\.$/, '')

/** @param {any} error @returns {ScansSeen} */
const notChecked = (error, wantsSignIn = false) => ({
  ...{ checked: false, reason: clause(error), wantsSignIn, look: null, isCutOff: wantsSignIn, active: [] },
})

/**
 * The scans that have not finished, from a server that may run.
 * @param {object} ctx @param {{ url: string, origin: string }} conn @param {string | undefined} token @returns {Promise<ScansSeen>}
 */
export async function listActiveScans(ctx, conn, token) {
  if (!token) return notChecked('not signed in', true)
  try {
    return { checked: true, active: activeRuns(await listWorkspace(ctx, { ...conn, token })) }
  } catch (error) {
    return notChecked(error, error instanceof RpcError && error.failure.kind === 'gate' && error.failure.status === 401)
  }
}

/** Nobody could say whether a scan runs, so the command did nothing. */
export class UncheckedScansError extends CliError {
  /** @param {string} message @param {object} options @param {Extract<ScansSeen, { checked: false }>} seen */
  constructor(message, options, { isCutOff }) {
    super(message, options)
    this.isCutOff = isCutOff
  }
}

/** The command that goes on with a scan that waits for a person. @param {OpenRun} run @returns {string[]} */
function goOnWith({ id, status }) {
  switch (status) {
    case 'paused':
      return ['runs', 'resume', id]
    case 'budget_paused':
      return ['runs', 'inspect', id] // names the line that raises its budget
    case 'waiting':
    case 'queued':
      return ['login', '--run', id] // the dashboard, where a person approves what it may scan
    default:
      return assertNever(/** @type {never} */ (status), 'state of a scan that waits')
  }
}

/** `kovo wait` ends at once for the last work of a scan that is paused or over. @param {OpenRun} run */
const canWaitFor = ({ status }) => status === 'running' || status === 'waiting'

/** Why this scan stops the command, and how that ends. @param {OpenRun} run @param {(args: string[]) => string} line */
function whyInTheWay(run, line) {
  const { id, work } = run
  switch (work) {
    case 'under_way':
      return canWaitFor(run)
        ? `Wait for ${id} with ${line(['wait', id])}.`
        : `The last work of ${id} ends by itself: try again in a moment.`
    case 'untold':
      return `This older server does not say whether ${id} still has work under way.`
    case 'none':
      return `Going back can put back an older copy of the database, without what ${id} did since.`
    default:
      return assertNever(work, 'work of a scan')
  }
}

/**
 * What the server says about its scans now. @param {object} ctx @param {StackConfig} config @param {{ url?: string }} flags
 * @param {(run: OpenRun) => boolean} isKept whether the command leaves this scan as it is @param {string} [session]
 * @returns {Promise<{ scans: ScansSeen, kept: OpenRun[] }>} `scans`: without those that are `kept`
 */
async function sortScans(ctx, config, flags, isKept, session) {
  const seen = await detectActiveScans(ctx, config, flags, session)
  if (!seen.checked) return { scans: seen, kept: [] }
  // A `kovo scan` that has made its run approves the scope itself, in a moment.
  const isStarting = (/** @type {OpenRun} */ { id, status }) => status === 'waiting' && isScanAtWork(config.home, id)
  const runs = seen.active.map(run => (isStarting(run) ? { ...run, work: /** @type {const} */ ('under_way') } : run))
  return { scans: { ...seen, active: runs.filter(run => !isKept(run)) }, kept: runs.filter(isKept) }
}

/** A command for the server of this call. @returns {(args: string[]) => string} */
const commandFor = (ctx, flags) => args => kovoCommand([
  ...args, ...['dir', 'url'].flatMap(name => (flags[name] ? [`--${name}`, flags[name]] : [])), ...(flags.json ? ['--json'] : []),
], ctx)

/** {@link commandFor} as a sentence names it. @returns {(args: string[]) => string} */
const lineFor = (ctx, flags) => args => `\`${commandFor(ctx, flags)(args)}\``

const named = (/** @type {OpenRun} */ { id, status }) => `${id} (${status})`

/** What the answer says of the scans that stay. @param {OpenRun[]} kept @param {(args: string[]) => string} line */
function keptNews(kept, line) {
  const ways = kept.map(run => `${named(run)} with ${line(goOnWith(run))}`).join(', ')
  return ways ? [{ code: 'scans_kept', message: `Kovo keeps each scan that only waits: go on afterwards with ${ways}.` }] : []
}

/** Is the server still changing its database? No scan runs before that is over. @param {StackConfig} config */
const changesDatabase = async (ctx, config) => ['at_work', 'tries_again'].includes((await databaseWork(ctx, config)).kind)

/**
 * Does Docker show that a server which did not name its scans has none to cut off? It has no container that runs, and then another program
 * answers at its address; or the server is still at its start. Any other one that runs may have a scan, as for `kovo upgrade`. When
 * Docker does not answer either, the start brings that back first, and then it looks again.
 * @param {StackConfig} config @param {Extract<ScansSeen, { checked: false }>} seen
 */
async function hasNoScan(ctx, config, seen) {
  if ((await lookAtServer(ctx, config)).kind !== 'up') return true
  return (await changesDatabase(ctx, config)) || (seen.look !== null && (await isStillStarting(ctx, config)))
}

/**
 * Before a start of Kovo puts a new server in the place of the one that runs: ask the user when that would cut off a scan, unless
 * `--force`. It asks as {@link refuseWhileScanning}, but a paused scan of an older server, which does not say whether its last work is
 * over, is kept: after a restart of the computer every scan is paused. The session in its container is the one that holds.
 * @param {object} ctx @param {StackConfig} config @param {{ dir?: string, json?: boolean, force?: boolean }} flags
 * @param {StartLines} lines @returns {Promise<import('./lab-news.mjs').LabNews[]>} what the answer says of the scans that stay
 * @typedef {{ again: string, now: string }} StartLines `again`: the command that goes on once the scan is over; `now`: the one that does
 *   not wait for that, and ends the scan
 */
export async function askBeforeNewServer(ctx, config, flags, { again, now }) {
  const { bind, port } = readState(config.home)
  // The new server can get another address than the one that runs.
  const running = port ? { ...config, bind, port, ...stackConnection({ bind, port }) } : config
  const { scans, kept } = await sortScans(ctx, running, {}, run => run.work !== 'under_way', await containerSession(ctx, running))
  const line = lineFor(ctx, flags)
  const isFree = scans.checked ? scans.active.length === 0 : await hasNoScan(ctx, config, scans)
  if (isFree || flags.force) return keptNews(kept, line)
  const ids = scans.active.map(({ id }) => id)
  const [why, how] = scans.checked
    ? [`a scan is at work on it (${ids.join(', ')})`, scans.active.map(run => whyInTheWay(run, line)).join(' ')]
    : [`it could not check whether a scan is at work on it (${scans.reason})`,
        scans.wantsSignIn ? `Sign in with ${line(['login'])}.` : `${scans.look === null ? '' : `${dockerSays(scans.look)} `}Wait a moment.`]
  const waits = scans.active.filter(canWaitFor)
    .map(({ id }) => ({ code: 'next_step', message: `Wait until ${id} is over`, command: commandFor(ctx, flags)(['wait', id]) }))
  const message = `Kovo left its server as it is, because ${why}. ${how} Then \`${again}\` goes on. ` +
    `To go on at once, which ends a scan at work: \`${now}\`.`
  /** @type {{ status: 'needs_human', remediation: { code: string, message: string, command: string }[] }} */
  const asks = {
    status: 'needs_human',
    remediation: [
      ...waits,
      { code: 'next_step', message: 'Then go on', command: again },
      { code: 'next_step', message: 'Only to end the scan: go on at once', command: now },
    ],
  }
  throw scans.checked ? new CliError(message, asks) : new UncheckedScansError(message, asks, scans)
}

/**
 * Refuse a command that would end scans at work, unless `--force`. A server that nobody could ask counts as one with scans, but for
 * one that says it is still changing its database: no scan runs before that is over.
 * @param {object} ctx @param {object} config @param {{ url?: string, dir?: string, json?: boolean, force?: boolean }} flags
 * @param {{ verb: string, doing: string, does: string, keeps: boolean, say: (line: string) => void }} words the command, as in "upgrade",
 *   "upgrading" and "Upgrading restarts Kovo"; `keeps`: a scan that only waits is the same afterwards, so it does not stop the command
 * @param {ScansRefused | null} [earlier] what this said before a download: a scan can have started or gone on since. It stands when the
 *   server cannot be asked now, as one that the download has just started with its Docker
 * @returns {Promise<ScansRefused>}
 */
export async function refuseWhileScanning(ctx, config, flags, { verb, doing, does, keeps, say }, earlier = null) {
  const { scans, kept } = await sortScans(ctx, config, flags, run => keeps && run.work === 'none')
  if (earlier?.checked && !scans.checked) return earlier
  const line = lineFor(ctx, flags)
  if (scans.active.length) {
    if (!flags.force) {
      const what = scans.active.some(run => run.work !== 'none')
        ? 'Active scan(s) in progress — wait until they finish or re-run with --force, which interrupts them'
        : `Unfinished scan(s) — to ${verb} all the same, re-run with --force`
      throw new CliError(what, {
        hint: `${scans.active.length} run(s) ${scans.active.map(named).join(', ')}. ${does}. ` +
          scans.active.map(run => whyInTheWay(run, line)).join(' '),
      })
    }
    say(`[kovo] --force: ${doing} with ${scans.active.length} active scan(s); they will be interrupted.`)
  } else if (!scans.checked) {
    if (await changesDatabase(ctx, config)) return { checked: true, active: [], kept: [] }
    if (!flags.force) {
      const fix = scans.wantsSignIn
        ? 'Run `kovo login` (or set KOVO_TOKEN) so the CLI can check'
        : `${scans.look === null ? '' : `${dockerSays(scans.look)} `}Run the same command again in a moment`
      throw new UncheckedScansError(`Could not check for active scans (${scans.reason}) — refusing to restart a running Kovo`, {
        hint: `${fix}, or re-run with --force to ${verb} anyway.`,
      }, scans)
    }
    say(`[kovo] --force: ${doing} without an active-scan check (${scans.reason}); any running scan will be interrupted.`)
  }
  return { ...scans, kept: keptNews(kept, line) }
}
