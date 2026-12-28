// The data of Kovo's rootless Docker when the engine does not start: is it the data's fault? A failed start alone never says so.
// The proof is that the same engine ends again on the data, and answers on an empty folder. Only then, and only when no process
// has the data open, is it kept under another name; the user is told, and the next setup makes a new, empty sandbox.
// The callers hold the turn of the engine's start (`start-turn.mjs`), so no other command of Kovo's starts one meanwhile.
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { engineEnded, tryEngineOn } from './linux-engine.mjs'
import { exists, linuxPaths, listDir, realPath, rootRunner, shQuote } from './linux-host.mjs'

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
    // On the data once more, now that nothing else of Kovo's runs.
    if ((await tryEngineOn(ctx, ident, p.dataRoot)) !== 'ended') return false
    await removeTrial(ctx)
    // A name no engine had before: one that answers from there was started here, just now.
    const empty = await tryEngineOn(ctx, ident, join(p.trialData, randomUUID()))
    await removeTrial(ctx)
    return empty === 'answers'
  } catch (error) {
    ctx.log(`linux runtime: could not find out whether the engine's data is damaged: ${error?.message ?? error}`)
    return false
  }
}

/**
 * What `read` finds under /proc/<pid>; null when it is closed to this user or the process has ended. One that ended and is not
 * collected yet has no mounts (EINVAL) and no open files.
 * @template T @param {Promise<T>} read @returns {Promise<T | null>}
 */
async function fromProc(read) {
  try {
    return await read
  } catch (error) {
    if (['ENOENT', 'EACCES', 'EPERM', 'ESRCH', 'EINVAL'].includes(error?.code)) return null
    throw error
  }
}

/** Does `text` name one of `folders`, or something in it? `data.kept-…` is not in `data`. @param {string | null} text */
const namesFolder = (text, folders) =>
  text !== null && folders.some(folder => text.split(folder).slice(1).some(rest => rest === '' || /^[/\0\s,:]/.test(rest)))

/**
 * A live process that uses the engine's data: its command line names the folder (dockerd), it has a file of it open or works in
 * it, or it has something of it mounted (a container). The kernel shows this user all of that for every process in a user
 * namespace of theirs, and rootless Docker with its containers runs in one: a process whose files are closed to this user is
 * not the engine's.
 * @param {RuntimeCtx} ctx @returns {Promise<string | null>} its pid; null when there is none
 */
async function dataUser(ctx) {
  const p = linuxPaths(ctx.homedir)
  const folders = [...new Set([realPath(p.dataRoot), p.dataRoot, join(p.rootAsGiven, 'data')])]
  // The way mountinfo writes a space.
  const mounted = folders.map(folder => folder.replaceAll(' ', '\\040'))
  const pids = (await ctx.fs.readdir('/proc')).filter(name => /^\d+$/.test(name))
  if (pids.length === 0) throw new Error('/proc lists no process')
  for (const pid of pids) {
    const at = `/proc/${pid}`
    if (namesFolder(await fromProc(ctx.fs.readFile(`${at}/cmdline`, 'utf8')), folders)) return pid
    if (namesFolder(await fromProc(ctx.fs.readFile(`${at}/mountinfo`, 'utf8')), mounted)) return pid
    const files = (await fromProc(ctx.fs.readdir(`${at}/fd`))) ?? []
    for (const link of [`${at}/cwd`, ...files.map(fd => `${at}/fd/${fd}`)])
      if (namesFolder(await fromProc(ctx.fs.readlink(link)), folders)) return pid
  }
  return null
}

/**
 * Keep the data of the stopped engine under a new name, unless a process still uses it or that cannot be told. The install record
 * goes first: without it the next setup looks at what is left, and either finds this data again or a sandbox that is gone.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'kept', path: string } | { kind: 'left', reason: string }>} `left`: nothing
 *   was moved
 */
export async function setDataAside(ctx) {
  const p = linuxPaths(ctx.homedir)
  try {
    const pid = await dataUser(ctx)
    if (pid !== null) return { kind: 'left', reason: `process ${pid} still uses ${p.dataRoot}` }
  } catch (error) {
    return { kind: 'left', reason: `could not find out whether a process still uses ${p.dataRoot}: ${error?.message ?? error}` }
  }
  const kept = join(p.root, `data.kept-${new Date().toISOString().replace(/[:.]/g, '-')}`)
  await ctx.fs.rm(p.manifest, { recursive: true, force: true })
  await ctx.fs.rename(p.dataRoot, kept)
  ctx.log(`linux runtime: engine data kept as ${kept}`)
  return { kind: 'kept', path: kept }
}
