// Which scans the running Kovo server has not finished: an upgrade and a restart of the sandbox would end them.
import { redactText } from './fix-prompt.mjs'
import { checkHealth, listWorkspace, normalizeServerUrl, resolveConnection } from './rpc.mjs'
import { readContainerSessionToken } from './stack-engine.mjs'
import { isNonTerminalRunStatus, isQuestion } from './util.mjs'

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
 * Ask the running server whether any scan has not finished (running, queued, waiting, paused, budget-paused).
 * A stopped stack reports `{ reachable: false }`, and an unauthenticated/failed lookup reports
 * `{ checked: false, reason }`. An insecure or malformed session.json throws, as everywhere else in the CLI.
 * Session: KOVO_TOKEN > saved session.json for this URL > the container's local session (local stack).
 */
export async function detectActiveScans(ctx, config, flags = {}) {
  let conn
  try {
    conn = flags.url ? { url: normalizeServerUrl(flags.url), origin: normalizeServerUrl(flags.url) } : { url: config.url, origin: config.origin }
  } catch (error) {
    return { reachable: false, checked: false, reason: redactText(error?.message ?? error, { max: 200 }), active: [] }
  }
  const health = await checkHealth(ctx, conn, { timeoutMs: 3_000 })
  if (!health.ok) return { reachable: false, checked: true, reason: 'not running', active: [] }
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
 * The scans that have not finished, from a server that answers.
 * @param {object} ctx @param {{ url: string, origin: string }} conn @param {string | undefined} token
 * @returns {Promise<{ reachable: true, checked: boolean, reason?: string, active: { id: string, status: string }[] }>}
 */
export async function listActiveScans(ctx, conn, token) {
  if (!token) return { reachable: true, checked: false, reason: 'not signed in', active: [] }
  try {
    const workspace = await listWorkspace(ctx, { ...conn, token })
    return { reachable: true, checked: true, active: activeRuns(workspace) }
  } catch (error) {
    return { reachable: true, checked: false, reason: redactText(error?.message ?? error, { max: 200 }), active: [] }
  }
}
