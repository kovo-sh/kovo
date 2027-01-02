// @ts-check
// Every dashboard link that a person gets is made here. A browser that is not signed in cannot open the bare address, so a link signs in
// once, and one about a run then opens that run: the server takes only the token out of the address. It is for an answer alone. What is
// written to a file or a log holds the bare address, never this.
import { redactText } from './fix-prompt.mjs'
import { everyRun, listWorkspace, mintPairingLink, RpcError } from './rpc.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {{ url: string, expiresAt: string | null, ttlSeconds: number | null }} MintedLink null: it lives until the server restarts
 * @typedef {{ dashboardLink: { url: string, expiresAt: string | null } | null, address: string }} ShownLink `address`: for a sentence or
 *   a line, the link with how long it works; or, when none could be made (`dashboardLink` is null), the command that makes one
 */

/**
 * A link that signs in once and opens the run, or without one the start page.
 * @param {any} ctx @param {any} conn @param {string | null} runId
 * @param {() => Promise<string | null>} [startToken] the server's start token, for when it makes no link
 * @returns {Promise<MintedLink>}
 */
export async function mintDashboardLink(ctx, conn, runId, startToken = async () => null) {
  /** @type {MintedLink} */
  let minted
  try {
    minted = await mintPairingLink(ctx, conn, runId)
  } catch (error) {
    // No server would take a link with the start token either.
    if (error instanceof RpcError && error.failure.kind === 'unreachable') throw error
    const token = await startToken()
    if (token === null) throw error
    const start = new URL('/', conn.origin)
    start.searchParams.set('bootstrap', token)
    minted = { url: start.href, expiresAt: null, ttlSeconds: null }
  }
  if (runId === null) return minted
  const link = new URL(minted.url)
  link.pathname = `/runs/${runId}`
  return { ...minted, url: link.href }
}

/**
 * How long a link works, in the server's own numbers: "works once, for 24 hours, until 2 Dec, 09:05 GMT+1".
 * @param {MintedLink} link
 */
export function linkTerms({ expiresAt, ttlSeconds }) {
  const minutes = (ttlSeconds ?? 0) / 60
  const life = minutes === 0 ? '' : minutes % 60 === 0 ? `, for ${minutes / 60} hours` : `, for ${Math.round(minutes)} minutes`
  const at = new Date(expiresAt ?? Number.NaN)
  if (Number.isNaN(at.getTime())) return `works once${life}`
  const until = at.toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' })
  return `works once${life}, until ${until}`
}

/**
 * The link for an answer that has something else to say too: that stands, whether a link can be made or not.
 * @param {any} ctx @param {any} conn @param {string | null} runId @returns {Promise<ShownLink>}
 */
export async function dashboardLink(ctx, conn, runId) {
  try {
    const link = await mintDashboardLink(ctx, conn, runId)
    const { url, expiresAt } = link
    return { dashboardLink: { url, expiresAt }, address: `${url} (this link ${linkTerms(link)})` }
  } catch (error) {
    const command = kovoCommand(['login', ...(runId === null ? [] : ['--run', runId])])
    // Not even the reason may hold the bare address.
    const said = String(error instanceof Error ? error.message : error).replaceAll(conn.url, 'Kovo').replaceAll(conn.origin, 'Kovo')
    const reason = redactText(said).replace(/\.$/, '')
    return { dashboardLink: null, address: `run \`${command}\` for a link (none could be made now: ${reason})` }
  }
}

/** The last sentence about a run that is over. @param {ShownLink} link */
export const openResults = ({ address }) => ` Open the full results: ${address}.`
/** The last sentence about a run that is not. @param {ShownLink} link */
export const openScan = ({ address }) => ` Open this scan in the dashboard: ${address}.`
/** The line of a terminal. @param {ShownLink} link */
export const viewLine = ({ address }) => `View      : ${address}`

/**
 * Refuse a run that the server does not have, and name those it has.
 * @param {any} ctx @param {any} conn @param {string} runId
 */
export async function assertKnownRun(ctx, conn, runId) {
  const { recentRuns } = await listWorkspace(ctx, conn)
  const isIt = (/** @type {{ id: string }} */ run) => run.id === runId
  if (recentRuns.some(isIt) || (await everyRun(ctx, conn, recentRuns)).some(isIt)) return
  if (recentRuns.length === 0) throw new CliError(`Kovo has no run "${runId}", and no other run yet.`, { hint: 'kovo scan --help' })
  const named = recentRuns.map(({ id, status, projectName }) => `${id} (${[status, projectName].filter(Boolean).join(', ')})`)
  throw new CliError(`Kovo has no run "${runId}". Its newest runs: ${named.join('; ')}.`, { hint: 'kovo runs list --json' })
}
