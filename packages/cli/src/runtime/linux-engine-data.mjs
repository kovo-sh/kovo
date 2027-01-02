// The data of Kovo's rootless Docker when the engine does not start: is it the data's fault? A failed start alone never says so.
// The proof is that the same engine ends again on the data, and answers on an empty folder. Only then, and only when no process
// has the data open, is it kept under another name; the user is told, and the next setup makes a new, empty sandbox.
import { basename, join } from 'node:path'
import { lockHolder } from '../setup-lock.mjs'
import { engineEnded, tryEngineOn } from './linux-engine.mjs'
import { engineRunsOn } from './linux-engine-folder.mjs'
import { stopSideEngines } from './linux-engine-stop.mjs'
import { commandLine, exists, linuxPaths, listDir, realPath, RESUME_COMMAND, shQuote } from './linux-host.mjs'
import { terminalRunner } from './linux-root-runner.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */

/** The names of what is set aside: {@link setDataAside}, {@link keepTrial}. */
const KEPT_DATA = /^data\.kept-/
const TRIAL_SUFFIX = '-trial'
/** `trialData` of `linuxPaths`: a trial that was cut off leaves it, and only the next trial gives it another name. */
const TRIAL_DATA = 'trial-data'

/** Is this name in the engine's folder one of data that Kovo keeps but does not use? @param {string} name */
export const isKeptData = name => name === TRIAL_DATA || KEPT_DATA.test(name)

/** What a folder of {@link keptDataFolders} holds, in words for the user. @param {string} path */
export const keptDataWords = path =>
  basename(path) === TRIAL_DATA || path.endsWith(TRIAL_SUFFIX)
    ? "a folder of Kovo's Docker from a check that was cut off"
    : "data that Kovo's Docker could not start with"

/**
 * Every folder of data that was set aside and the trial's, also one that is in use: for the holder of the start lock, once the
 * engine has ended.
 * @param {RuntimeCtx} ctx @returns {Promise<string[]>}
 */
export async function sideDataFolders(ctx) {
  const { root } = linuxPaths(ctx.homedir)
  return (await listDir(ctx, root)).filter(isKeptData).sort().map(name => join(root, name))
}

/**
 * The folders of data that nothing uses any more: what was set aside, and what a trial left. Not one that an engine of Kovo's
 * serves, and not the trial's while another command holds the start lock: its check may be using it. The lock is read before the
 * folders: a check that takes it later first tries the engine on its data, so a trial folder seen now is from an earlier one.
 * @param {RuntimeCtx} ctx @returns {Promise<string[]>}
 */
export async function keptDataFolders(ctx) {
  const { engineLock, trialData } = linuxPaths(ctx.homedir)
  const checking = lockHolder(engineLock, process.pid, 'held') !== null
  const unused = []
  for (const folder of await sideDataFolders(ctx))
    if (!(checking && folder === trialData) && !(await engineRunsOn(ctx, folder))) unused.push(folder)
  return unused
}

/**
 * The command that deletes a folder of engine data. Its files belong to the users of containers: only a user namespace like the
 * engine's, or root, can delete them.
 * @param {Pick<RuntimeCtx, 'exec' | 'fs' | 'homedir' | 'env'>} ctx @param {string} path @returns {Promise<string>}
 */
export async function removeDataCommand(ctx, path) {
  const { rootlesskit } = linuxPaths(ctx.homedir)
  if (await exists(ctx, rootlesskit)) return `${shQuote(rootlesskit)} rm -rf ${shQuote(path)}`
  return (await terminalRunner(ctx)).command(`rm -rf ${shQuote(path)}`)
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
 * Keep what is in the trial folder under a name like that of damaged data, so that the user is told of it and a purge deletes it.
 * @param {RuntimeCtx} ctx
 */
async function keepTrial(ctx) {
  const { trialData } = linuxPaths(ctx.homedir)
  await stopSideEngines(ctx)
  const kept = keptName(ctx, TRIAL_SUFFIX)
  await ctx.fs.rename(trialData, kept)
  ctx.log(`linux runtime: the folder of a check is kept as ${kept}`)
}

/**
 * Make room for a trial. A folder that is there is from a trial that was cut off, and nobody knows what its engine was used
 * for since: it is never deleted.
 * @param {RuntimeCtx} ctx
 */
async function keepOldTrial(ctx) {
  if ((await namesIn(ctx, linuxPaths(ctx.homedir).trialData)).length > 0) await keepTrial(ctx)
}

/**
 * Delete the folder of the trial that just ended, or keep it ({@link keepTrial}) when an engine still runs on it or something was
 * made in it. dockerd is root in its user namespace, so the folder goes the same way as its data.
 * @param {RuntimeCtx} ctx
 */
async function removeTrial(ctx) {
  const p = linuxPaths(ctx.homedir)
  const containers = await namesIn(ctx, join(p.trialData, 'containers'))
  const volumes = (await namesIn(ctx, join(p.trialData, 'volumes'))).filter(name => !EMPTY_VOLUMES.includes(name))
  if (containers.length + volumes.length > 0 || (await engineRunsOn(ctx, p.trialData))) return keepTrial(ctx)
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

/**
 * The command line of `pid`; null when it has ended. The kernel shows it to everyone, unless `/proc` hides other users: then what
 * that process does with the data cannot be told.
 * @param {RuntimeCtx} ctx @param {string} pid @returns {Promise<string | null>}
 */
async function shownCommandLine(ctx, pid) {
  try {
    return await commandLine(ctx, pid)
  } catch (error) {
    if (['ENOENT', 'ESRCH'].includes(error?.code)) return null
    throw new Error(`process ${pid} is hidden from this user (${error?.code ?? error})`)
  }
}

/** Does `text` name one of `folders`, or something in it? `data.kept-…` is not in `data`. @param {string | null} text */
const namesFolder = (text, folders) =>
  text !== null && folders.some(folder => text.split(folder).slice(1).some(rest => rest === '' || /^[/\0\s,:]/.test(rest)))

/**
 * A live process that uses the engine's data: its command line names the folder (dockerd), it has a file of it open or works in
 * it, or it has something of it mounted (a container). The kernel shows this user all of that for every process in a user
 * namespace of theirs, and rootless Docker with its containers runs in one: a process whose files are closed to this user is
 * not the engine's. That holds only while the kernel names every process: a `/proc` that hides some is an error.
 * @param {RuntimeCtx} ctx @returns {Promise<string | null>} its pid; null when there is none
 */
async function dataUser(ctx) {
  const p = linuxPaths(ctx.homedir)
  const folders = [...new Set([realPath(p.dataRoot), p.dataRoot, join(p.rootAsGiven, 'data')])]
  // The way mountinfo writes a space.
  const mounted = folders.map(folder => folder.replaceAll(' ', '\\040'))
  const pids = (await ctx.fs.readdir('/proc')).filter(name => /^\d+$/.test(name))
  // `hidepid=2` leaves the processes of other users out, and the first process is always another user's.
  if (!pids.includes('1')) throw new Error('/proc does not list every process')
  for (const pid of pids) {
    const at = `/proc/${pid}`
    if (namesFolder(await shownCommandLine(ctx, pid), folders)) return pid
    if (namesFolder(await fromProc(ctx.fs.readFile(`${at}/mountinfo`, 'utf8')), mounted)) return pid
    const files = (await fromProc(ctx.fs.readdir(`${at}/fd`))) ?? []
    for (const link of [`${at}/cwd`, ...files.map(fd => `${at}/fd/${fd}`)])
      if (namesFolder(await fromProc(ctx.fs.readlink(link)), folders)) return pid
  }
  return null
}

/** @typedef {{ kind: 'left', reason: string, fix: string }} LeftData nothing was moved; `fix`: what the user does about it */

/**
 * Keep the data of the stopped engine under a new name, unless a process still uses it or that cannot be told. The install record
 * goes first: without it the next setup looks at what is left, and either finds this data again or a sandbox that is gone.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'kept', path: string } | LeftData>}
 */
export async function setDataAside(ctx) {
  const p = linuxPaths(ctx.homedir)
  const kept = keptName(ctx)
  try {
    const pid = await dataUser(ctx)
    if (pid !== null) {
      const fix = `End process ${pid} (\`ps -p ${pid} -f\` shows what it is) or restart this computer. The next setup then sets the ` +
        'data aside'
      return { kind: 'left', reason: `process ${pid} still uses it`, fix }
    }
  } catch (error) {
    const fix = 'Restart this computer, so that nothing uses the data any more, and then set it aside with ' +
      `\`mv ${shQuote(p.dataRoot)} ${shQuote(kept)}\`. The next setup makes a new, empty sandbox`
    return { kind: 'left', reason: `Kovo could not find out whether a process still uses it: ${error?.message ?? error}`, fix }
  }
  await ctx.fs.rm(p.manifest, { recursive: true, force: true })
  await ctx.fs.rename(p.dataRoot, kept)
  ctx.log(`linux runtime: engine data kept as ${kept}`)
  return { kind: 'kept', path: kept }
}

/**
 * The engine's data was damaged and is set aside: what the user has to know.
 * @param {RuntimeCtx} ctx @param {string} kept its new name @param {string} tail the end of the engine's log
 * @returns {Promise<Extract<import('./linux.mjs').InstallResult, { kind: 'blocked' }>>}
 */
export async function keptDataResult(ctx, kept, tail) {
  return {
    kind: 'blocked',
    reason: `The data of Kovo's Docker is now kept as ${kept}, with any earlier runs and test accounts in it. Run setup again to ` +
      'make a new, empty sandbox. Docker starts without that data, but not with it. If you do not need it, delete it with ' +
      `\`${await removeDataCommand(ctx, kept)}\`. Last log lines:\n${tail.trim()}`,
    remediation: [{ title: 'Run setup again to make a new, empty sandbox', command: RESUME_COMMAND }],
  }
}

/**
 * The engine's data is damaged and stays where it is: why, and what the user does. All of it is in the reason, because a command
 * that only needs the engine shows nothing else; the log comes last, where a long text is cut.
 * @param {RuntimeCtx} ctx @param {LeftData} left @param {string} tail the end of the engine's log
 * @returns {Extract<import('./linux.mjs').InstallResult, { kind: 'blocked' }>}
 */
export function leftDataResult(ctx, { reason, fix }, tail) {
  return {
    kind: 'blocked',
    reason: `Kovo's rootless Docker did not start with its data in ${linuxPaths(ctx.homedir).dataRoot}, but it starts without it. ` +
      `Kovo left the data in place, with any earlier runs and test accounts in it, because ${reason}. ${fix}. ` +
      `Last log lines:\n${tail.trim()}`,
    remediation: [{ title: 'Do what the message says about the data, then run setup again', command: RESUME_COMMAND }],
  }
}
