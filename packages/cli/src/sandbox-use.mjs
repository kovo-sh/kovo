// What Kovo asks about the sandbox before it restarts it: whether a scan needs it, and whether it can limit containers.
import { detectActiveScans, listActiveScans } from './active-scans.mjs'
import { askEngineLimits } from './container-limits.mjs'
import { redactText } from './fix-prompt.mjs'
import { labEngine } from './lab-engine.mjs'
import { checkHealth, resolveConnection } from './rpc.mjs'
import { resolveStackConfig } from './stack-engine.mjs'

/**
 * What runs in the sandbox, for a runtime that wants to stop the engine: the Kovo server says whether a scan has not finished.
 * A server that does not answer runs none. @param {object} ctx @param {string} home
 * @returns {Promise<import('./runtime/linux.mjs').SandboxUse>}
 */
export async function sandboxUse(ctx, home) {
  const config = resolveStackConfig(ctx, home)
  const found = await detectActiveScans(ctx, config)
  if (!found.checked) return { project: config.project, scans: { kind: 'unknown', reason: found.reason ?? 'no answer' } }
  return { project: config.project, scans: scanUse(found.active) }
}

/** @param {{ id: string }[]} active @returns {import('./runtime/linux.mjs').ScanUse} */
const scanUse = active => (active.length === 0 ? { kind: 'none' } : { kind: 'unfinished', ids: active.map(run => run.id) })

const HEALTH_TIMEOUT_MS = 3_000

/**
 * The scans that the restart of a sick sandbox interrupts. It asks the Kovo server only, never the engine: that is what does not
 * work, and the caller holds its start lock. A server that says Docker is down (`degraded`) still knows its scans, and one that
 * does not answer proves nothing.
 * @param {object} ctx @param {string} home @returns {Promise<import('./runtime/linux.mjs').ScanUse>}
 */
export async function interruptedScans(ctx, home) {
  try {
    const { url, origin } = resolveStackConfig(ctx, home)
    const health = await checkHealth(ctx, { url, origin }, { timeoutMs: HEALTH_TIMEOUT_MS })
    if (!health.ok && !health.degraded) return { kind: 'unknown', reason: 'the Kovo server did not answer' }
    const found = await listActiveScans(ctx, { url, origin }, resolveConnection(ctx, { url, home }).token)
    return found.checked ? scanUse(found.active) : { kind: 'unknown', reason: found.reason ?? 'no answer' }
  } catch (error) {
    // Settings or a session file that cannot be read: no reason to leave the sandbox as it is.
    return { kind: 'unknown', reason: redactText(error?.message ?? error).replace(/\.$/, '') }
  }
}

/**
 * Does the Kovo server, which runs in the sandbox, reach Docker there? True only when it says so: its `/health` asks Docker.
 * @param {object} ctx @param {string} home @returns {Promise<boolean>}
 */
export async function serverReachesDocker(ctx, home) {
  try {
    const { url, origin } = resolveStackConfig(ctx, home)
    return (await checkHealth(ctx, { url, origin }, { timeoutMs: HEALTH_TIMEOUT_MS })).ok
  } catch {
    // Settings that cannot be read: nobody says that Docker answers.
    return false
  }
}

/** The container limits the engine Kovo drives reports now. @param {object} ctx @param {string} home */
export const engineLimits = (ctx, home) => askEngineLimits(labEngine(ctx, home).docker)
