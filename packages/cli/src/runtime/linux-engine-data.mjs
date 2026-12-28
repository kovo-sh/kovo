// The data of Kovo's rootless Docker when the engine does not start: is it the data's fault? A failed start alone never says so.
// The proof is that the same engine ends again on the data, and answers on an empty folder. Only then is the data kept under
// another name; the user is told, and the next setup makes a new, empty sandbox.
import { basename, join } from 'node:path'
import { engineEnded, tryEngineOn } from './linux-engine.mjs'
import { engineRunsOn, stopSideEngines } from './linux-engine-folder.mjs'
import { exists, linuxPaths, listDir, rootRunner, shQuote } from './linux-host.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */

/** The names of what is set aside: {@link setDataAside}, {@link keepOldTrial}. */
const KEPT_DATA = /^data\.kept-/
const TRIAL_SUFFIX = '-trial'
/** `trialData` of `linuxPaths`: a trial that was cut off or used leaves it, and only the next trial gives it another name. */
const TRIAL_DATA = 'trial-data'

/** Is this name in the engine's folder one of data that Kovo keeps but does not use? @param {string} name */
export const isKeptData = name => name === TRIAL_DATA || KEPT_DATA.test(name)

/** What a folder of {@link keptDataFolders} holds, in words for the user. @param {string} path */
export const keptDataWords = path =>
  basename(path) === TRIAL_DATA || path.endsWith(TRIAL_SUFFIX)
    ? "a folder of Kovo's Docker from a check that was cut off"
    : "data that Kovo's Docker could not start with"

/** The folders of data that were set aside, and what a trial left. @param {RuntimeCtx} ctx @returns {Promise<string[]>} */
export async function keptDataFolders(ctx) {
  const { root } = linuxPaths(ctx.homedir)
  return (await listDir(ctx, root)).filter(isKeptData).sort().map(name => join(root, name))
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

/** What dockerd itself makes in `volumes` at its first start. */
const EMPTY_VOLUMES = Object.freeze(['metadata.db', 'backingFsBlockDev'])

/** The names in `path`; none when it is missing. Unlike `listDir`, a folder that cannot be read is an error, not an empty one. */
async function namesIn(ctx, path) {
  try {
    return await ctx.fs.readdir(path)
  } catch (error) {
    if (error?.code === 'ENOENT') return []
    throw error
  }
}

/** A new name for a folder that is set aside. @param {RuntimeCtx} ctx @param {string} [suffix] */
const keptName = (ctx, suffix = '') =>
  join(linuxPaths(ctx.homedir).root, `data.kept-${new Date().toISOString().replace(/[:.]/g, '-')}${suffix}`)

/**
 * Make room for a trial. A folder that is there is from a trial that was cut off, and nobody knows what its engine was used
 * for since: it is kept and named like damaged data, never deleted.
 * @param {RuntimeCtx} ctx
 */
async function keepOldTrial(ctx) {
  const { trialData } = linuxPaths(ctx.homedir)
  if ((await namesIn(ctx, trialData)).length === 0) return
  await stopSideEngines(ctx)
  const kept = keptName(ctx, TRIAL_SUFFIX)
  await ctx.fs.rename(trialData, kept)
  ctx.log(`linux runtime: the folder of a cut-off check is kept as ${kept}`)
}

/**
 * Delete the folder of the trial that just ended, unless an engine still runs on it or something was made in it. dockerd is
 * root in its user namespace, so the folder goes the same way as its data.
 * @param {RuntimeCtx} ctx
 */
async function removeTrial(ctx) {
  const p = linuxPaths(ctx.homedir)
  const containers = await namesIn(ctx, join(p.trialData, 'containers'))
  const volumes = (await namesIn(ctx, join(p.trialData, 'volumes'))).filter(name => !EMPTY_VOLUMES.includes(name))
  if (containers.length + volumes.length > 0 || (await engineRunsOn(ctx, p.trialData))) {
    ctx.log(`linux runtime: ${p.trialData} was used, so it stays`)
    return
  }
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
    // On the data once more, now that nothing else of Kovo's runs.
    if ((await tryEngineOn(ctx, ident, p.dataRoot)) !== 'ended') return false
    // dockerd also ends at once when another engine has the data open (one whose pidfile is lost): then the data is fine.
    if (await engineRunsOn(ctx, p.dataRoot)) {
      ctx.log(`linux runtime: another engine runs on ${p.dataRoot}`)
      return false
    }
    await keepOldTrial(ctx)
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
  const kept = keptName(ctx)
  await ctx.fs.rm(p.manifest, { recursive: true, force: true })
  await ctx.fs.rename(p.dataRoot, kept)
  ctx.log(`linux runtime: engine data kept as ${kept}`)
  return kept
}
