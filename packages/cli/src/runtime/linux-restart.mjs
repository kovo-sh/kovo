// A computer restart is asked for once: when it happened and the problem is still there, another one cannot help, and setup
// says what is wrong instead. Two ways to know that it happened: the computer started after the file that needs the restart
// last changed, or, when no file shows it, after Kovo asked (remembered with the boot it asked in).
import { join } from 'node:path'
import { exists, linuxPaths, readOrNull } from './linux-host.mjs'

const BOOT_ID = '/proc/sys/kernel/random/boot_id'

/** @typedef {Pick<import('./linux.mjs').RuntimeCtx, 'homedir'> & { fs: Pick<import('./linux.mjs').RuntimeFs,
 *   'access' | 'mkdir' | 'readFile' | 'rm' | 'writeFile'> }} AskCtx
 * @typedef {'limits' | 'sandbox-files'} RestartReason what the restart is for: each one is asked for on its own
 */

/**
 * Did this computer start after `path` last changed? False when the start time or the file cannot be read. The change time
 * counts, not the modification time: package managers set the latter to a date from the package.
 * @param {{ fs: Pick<import('./linux.mjs').RuntimeFs, 'readFile' | 'stat'> }} ctx @param {string} path @returns {Promise<boolean>}
 */
export async function startedSinceChange(ctx, path) {
  const booted = /^btime (\d+)$/m.exec((await readOrNull(ctx, '/proc/stat')) ?? '')?.[1]
  if (booted === undefined) return false
  try {
    return Number(booted) * 1000 > (await ctx.fs.stat(path)).ctimeMs
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'EACCES') return false
    throw error
  }
}

const askedFile = (ctx, why) => join(linuxPaths(ctx.homedir).run, `restart-asked-${why}`)

/**
 * May setup ask for a restart because of `why`? Remembers that it did. False when the computer restarted since: it did not help.
 * @param {AskCtx} ctx @param {RestartReason} why @returns {Promise<boolean>}
 */
export async function mayAskRestart(ctx, why) {
  const boot = (await readOrNull(ctx, BOOT_ID))?.trim()
  if (!boot) return true
  const file = askedFile(ctx, why)
  const asked = (await readOrNull(ctx, file))?.trim()
  if (asked) return asked === boot
  await ctx.fs.mkdir(linuxPaths(ctx.homedir).run, { recursive: true, mode: 0o700 })
  await ctx.fs.writeFile(file, `${boot}\n`)
  return true
}

/** The problem is gone, so a later one is new. @param {AskCtx} ctx @param {RestartReason} why */
export async function forgetRestart(ctx, why) {
  const file = askedFile(ctx, why)
  if (await exists(ctx, file)) await ctx.fs.rm(file, { recursive: true, force: true })
}
