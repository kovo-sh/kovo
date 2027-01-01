// Which scans the running Kovo server has not finished: an upgrade and a restart of the sandbox would end them.
import { redactText } from './fix-prompt.mjs'
import { checkHealth, listWorkspace, normalizeServerUrl, resolveConnection } from './rpc.mjs'
import { machineOf } from './runtime/own-machine.mjs'
import { databaseWork } from './server-refusal.mjs'
import { ownDockerOff } from './sandbox-stop.mjs'
import {
  engineHome, ManagedEngineError, readContainerSessionToken, runStackDocker, stackRuntime, UsersDockerDownError,
} from './stack-engine.mjs'
import { stackServerRuns } from './stack-owner.mjs'
import { CliError, isNonTerminalRunStatus, isQuestion } from './util.mjs'

/**
 * The runs that have not ended or still have work under way. An older server does not say (`openRuns`), and a refusal would then
 * stop every first upgrade from it: there its newest runs must do. A run they leave out is interrupted, never misdirected.
 */
export function activeRuns(workspace) {
  if (workspace.openRuns !== null) return workspace.openRuns.map(({ id, status }) => ({ id, status }))
  const seen = new Map()
  for (const run of [...workspace.recentRuns, ...workspace.projects.map(p => p?.latestRun)]) {
    if (run && typeof run.id === 'string' && isNonTerminalRunStatus(run.status)) seen.set(run.id, { id: run.id, status: run.status })
  }
  return [...seen.values()]
}

/**
 * Nobody serves that address. Kovo's own machine can forward the port also while no server runs in it, and then hangs up.
 * @param {Awaited<ReturnType<typeof checkHealth>>} health
 */
async function nobodyListens(ctx, config, { status, error }) {
  if (status !== 0) return false
  return error === 'ECONNREFUSED' || (error === 'ECONNRESET' && machineOf((await stackRuntime(ctx, config)).engine) !== null)
}

/**
 * Does the Kovo server surely not run? Only when nobody listens at its address and its container does not run, or ended and waits for
 * Docker to start it again. A server that is slow, or that says it is not well, runs.
 * @param {object} ctx @param {ReturnType<typeof import('./stack-engine.mjs').resolveStackConfig>} config
 * @param {{ url: string, origin: string }} conn @returns {Promise<boolean>}
 */
async function serverIsOff(ctx, config, conn) {
  const health = await checkHealth(ctx, conn, { timeoutMs: 3_000 })
  try {
    if (!(await nobodyListens(ctx, config, health))) return false
    // The look at the container would start Kovo's own Docker.
    if (await ownDockerOff(ctx, config.home)) return true
    const docker = (/** @type {string[]} */ args) => runStackDocker(ctx, config, args)
    return !(await stackServerRuns(docker, { home: await engineHome(ctx, config), project: config.project }))
  } catch (error) {
    if (!(error instanceof CliError) || isQuestion(error)) throw error
    // Without a Docker there is no container.
    return error instanceof UsersDockerDownError || (error instanceof ManagedEngineError && error.result.kind === 'missing')
  }
}

/**
 * Which scans has the server not finished (running, queued, waiting, paused, budget-paused)? None when it surely does not run; any
 * other server is asked, however its `/health` is. An insecure or malformed session.json throws, as everywhere else in the CLI.
 * Session: KOVO_TOKEN > saved session.json for this URL > the container's local session (local stack).
 * @returns {Promise<ScansSeen>}
 */
export async function detectActiveScans(ctx, config, flags = {}) {
  let conn
  try {
    conn = flags.url ? { url: normalizeServerUrl(flags.url), origin: normalizeServerUrl(flags.url) } : { url: config.url, origin: config.origin }
  } catch (error) {
    return notChecked(error)
  }
  if (await serverIsOff(ctx, config, conn)) return { checked: true, active: [] }
  let token = resolveConnection(ctx, { url: conn.url, home: config.home }).token
  if (!token && !flags.url) {
    try {
      token = await readContainerSessionToken(ctx, config)
    } catch (error) {
      if (isQuestion(error)) throw error
      token = undefined
    }
  }
  return listActiveScans(ctx, conn, token)
}

/**
 * @typedef {{ checked: true, active: { id: string, status: string }[] } | { checked: false, reason: string, active: [] }} ScansSeen
 *   `checked: false`: nobody could say, so a scan may run; `reason`: a clause without its period
 */

/** @param {any} error @returns {ScansSeen} */
const notChecked = error => ({ checked: false, reason: redactText(error?.message ?? error, { max: 200 }).replace(/\.$/, ''), active: [] })

/**
 * The scans that have not finished, from a server that may run.
 * @param {object} ctx @param {{ url: string, origin: string }} conn @param {string | undefined} token @returns {Promise<ScansSeen>}
 */
export async function listActiveScans(ctx, conn, token) {
  if (!token) return { checked: false, reason: 'not signed in', active: [] }
  try {
    return { checked: true, active: activeRuns(await listWorkspace(ctx, { ...conn, token })) }
  } catch (error) {
    return notChecked(error)
  }
}

/**
 * Refuse a command that would end scans at work, unless `--force`. A server that nobody could ask counts as one with scans, but for
 * one that says it is still changing its database: no scan runs before that is over.
 * @param {object} ctx @param {object} config @param {{ url?: string, force?: boolean }} flags
 * @param {{ verb: string, doing: string, does: string, say: (line: string) => void }} words the command, as in "upgrade", "upgrading"
 *   and "Upgrading restarts Kovo"
 * @returns {Promise<ScansSeen>}
 */
export async function refuseWhileScanning(ctx, config, flags, { verb, doing, does, say }) {
  const scans = await detectActiveScans(ctx, config, flags)
  if (scans.active.length) {
    if (!flags.force) {
      throw new CliError('Active scan(s) in progress — wait until they finish or re-run with --force', {
        hint: `${scans.active.length} run(s) ${scans.active.map(r => `${r.id} (${r.status})`).join(', ')}. ${does} and interrupts them.`,
      })
    }
    say(`[kovo] --force: ${doing} with ${scans.active.length} active scan(s); they will be interrupted.`)
  } else if (!scans.checked) {
    if ((await databaseWork(ctx, config)).kind === 'at_work') return { checked: true, active: [] }
    if (!flags.force) {
      throw new CliError(`Could not check for active scans (${scans.reason}) — refusing to restart a running Kovo`, {
        hint: `Run \`kovo login\` (or set KOVO_TOKEN) so the CLI can check, or re-run with --force to ${verb} anyway.`,
      })
    }
    say(`[kovo] --force: ${doing} without an active-scan check (${scans.reason}); any running scan will be interrupted.`)
  }
  return scans
}
