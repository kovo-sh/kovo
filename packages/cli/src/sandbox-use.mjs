// What setup asks about the sandbox before it restarts the engine: whether a scan needs it, and whether it can limit containers.
import { askEngineLimits } from './container-limits.mjs'
import { labEngine } from './lab-engine.mjs'
import { detectActiveScans, resolveStackConfig } from './stack.mjs'

/**
 * What runs in the sandbox, for a runtime that wants to stop the engine: the Kovo server says whether a scan has not finished.
 * A server that does not answer runs none. @param {object} ctx @param {string} home
 * @returns {Promise<import('./runtime/linux.mjs').SandboxUse>}
 */
export async function sandboxUse(ctx, home) {
  const config = resolveStackConfig(ctx, home)
  const found = await detectActiveScans(ctx, config)
  if (!found.checked) return { project: config.project, scans: { kind: 'unknown', reason: found.reason ?? 'no answer' } }
  const ids = found.active.map(run => run.id)
  return { project: config.project, scans: ids.length === 0 ? { kind: 'none' } : { kind: 'unfinished', ids } }
}

/** The container limits the engine Kovo drives reports now. @param {object} ctx @param {string} home */
export const engineLimits = (ctx, home) => askEngineLimits(labEngine(ctx, home).docker)
