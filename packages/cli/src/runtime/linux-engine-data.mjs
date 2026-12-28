// The data of Kovo's rootless Docker when the engine does not start: is it the data's fault? A failed start alone never says so.
// The proof is that the same engine ends again on the data, and answers on an empty folder. Only then is the data kept under
// another name; the user is told, and the next setup makes a new, empty sandbox.
import { join } from 'node:path'
import { engineEnded, tryEngineOn } from './linux-engine.mjs'
import { exists, linuxPaths, listDir, rootRunner, shQuote } from './linux-host.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */

/** The names {@link setDataAside} gives. */
export const KEPT_DATA = /^data\.kept-/

/** The folders of data that were set aside. @param {RuntimeCtx} ctx @returns {Promise<string[]>} */
export async function keptDataFolders(ctx) {
  const { root } = linuxPaths(ctx.homedir)
  return (await listDir(ctx, root)).filter(name => KEPT_DATA.test(name)).map(name => join(root, name))
}

/**
 * The command that deletes a folder of engine data. Its files belong to the users of containers: only a user namespace like the
 * engine's, or root, can delete them.
 * @param {Pick<RuntimeCtx, 'exec' | 'fs' | 'homedir' | 'env'>} ctx @param {string} path @returns {Promise<string>}
 */
export async function removeDataCommand(ctx, path) {
  const { rootlesskit } = linuxPaths(ctx.homedir)
  if (await exists(ctx, rootlesskit)) return `${shQuote(rootlesskit)} rm -rf ${shQuote(path)}`
  return (await rootRunner(ctx)).command(`rm -rf ${shQuote(path)}`)
}

/** dockerd is root in its user namespace, so its empty folder goes the same way as its data. @param {RuntimeCtx} ctx */
async function removeTrial(ctx) {
  const p = linuxPaths(ctx.homedir)
  const rm = await ctx.exec(p.rootlesskit, ['rm', '-rf', p.trialData], { env: ctx.env })
  if (rm.code !== 0) ctx.log(`linux runtime: could not delete ${p.trialData}: ${rm.stderr.trim()}`)
}

/**
 * Is it proven that the engine, which was just started and did not answer, cannot start on its data?
 * @param {RuntimeCtx} ctx @param {{ user: string, uid: string }} ident @param {string} mode how it was started
 * @returns {Promise<boolean>}
 */
export async function refusesData(ctx, ident, mode) {
  const p = linuxPaths(ctx.homedir)
  // An engine that still runs may only be slow with much data.
  if ((await listDir(ctx, p.dataRoot)).length === 0 || !(await engineEnded(ctx, mode))) return false
  try {
    // On the data once more, now that nothing else of Kovo's runs: another command may have started the engine at the same time.
    if ((await tryEngineOn(ctx, ident, p.dataRoot)) !== 'ended') return false
    await removeTrial(ctx)
    const empty = await tryEngineOn(ctx, ident, p.trialData)
    await removeTrial(ctx)
    return empty === 'answers'
  } catch (error) {
    ctx.log(`linux runtime: could not find out whether the engine's data is damaged: ${error?.message ?? error}`)
    return false
  }
}

/**
 * Keep the data of the stopped engine under a new name. The install record goes first: without it the next setup looks at what
 * is left, and either finds this data again or a sandbox that is gone.
 * @param {RuntimeCtx} ctx @returns {Promise<string>} the new name
 */
export async function setDataAside(ctx) {
  const p = linuxPaths(ctx.homedir)
  const kept = join(p.root, `data.kept-${new Date().toISOString().replace(/[:.]/g, '-')}`)
  await ctx.fs.rm(p.manifest, { recursive: true, force: true })
  await ctx.fs.rename(p.dataRoot, kept)
  ctx.log(`linux runtime: engine data kept as ${kept}`)
  return kept
}
