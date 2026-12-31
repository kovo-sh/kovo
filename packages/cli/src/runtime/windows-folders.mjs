// Kovo's WSL distro shares nothing with Windows: no drive is attached in it, and no program of Windows starts from it. WSL's own
// default is both, writable and with the user's rights. `/etc/wsl.conf` turns them off from the next start of the distro on
// (`assets/windows/share-nothing.sh`): a new distro starts so before it gets Docker's first container, and the one of an older Kovo
// is started anew once ({@link closeFolders}). Files get in through standard input (`windows-files.mjs`). An older Kovo has only the
// drives to read its files by: `kovo upgrade --back` gives them back ({@link openFolders}).
//
// What that does not stop, by the source of WSL 3.0.5: root in the distro can still attach a drive by hand (`mount -t drvfs C: /x`,
// `src/linux/init/drvfs.cpp`). WSL's service offers the drives to its whole virtual machine over a socket of that machine, whatever a
// distro's own settings say; only `hostFileSystemAccess` in the user's `.wslconfig` ends that, for all their distros. Kovo runs nothing
// in the distro that does it, and gives no container the rights: `mount` needs CAP_SYS_ADMIN, and the seccomp profiles (Docker's, and
// Kovo's for its server) refuse to open that kind of socket (AF_VSOCK).
import { join } from 'node:path'
import { mountsIn } from './shared-folders.mjs'
import { ensureDistroDockerd, stopDistroDockerd } from './windows-engine.mjs'
import { takeHome } from './windows-files.mjs'
import { ASSETS, blocked, DISTRO, distroDir, exists, run, wslFailure } from './windows-host.mjs'

/** @typedef {import('./windows-host.mjs').RuntimeCtx} RuntimeCtx */

/** How WSL attaches a folder of Windows: over Plan 9, with virtiofs, or in WSL 1. */
const SHARES = new Set(['9p', 'virtiofs', 'drvfs'])
/** WSL's own program and the drivers of the graphics card come in the same way. They are read-only parts of Windows, no drive. */
const WSL_OWN = /^\/(?:init$|usr\/lib\/wsl\/)/
/** WSL gives a program of the distro the address by which it can start one of Windows, unless that is off (`init.cpp`). */
const LOOK = 'cat /proc/mounts; echo KOVO_INTEROP=${WSL_INTEROP:+on}; '
  // The lines that `share-nothing.sh` writes: what counts from the next start on.
  + 'echo KOVO_CLOSED=$(grep -xFA1 "[automount]" /etc/wsl.conf 2>/dev/null | grep -cxF "enabled = false")'

/** Written while the distro is known to share nothing, beside its disk: looking into the distro would start it. */
const closedMarker = ctx => join(distroDir(ctx), 'shares-nothing')

/**
 * What the distro sees of Windows now. The answer is kept for {@link setToShare}.
 * @param {RuntimeCtx} ctx @returns {Promise<import('./shared-folders.mjs').SharedFolders>}
 */
export async function sharedFolders(ctx) {
  const looked = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-c', LOOK])
  const interop = /^KOVO_INTEROP=(on)?$/m.exec(looked.stdout)
  const closed = /^KOVO_CLOSED=(\d+)$/m.exec(looked.stdout)
  if (looked.code !== 0 || interop === null || closed === null) return { kind: 'unknown', reason: wslFailure(looked) }
  const programs = interop[1] !== undefined
  const folders = mountsIn(looked.stdout).map(({ target, type }) => (SHARES.has(type) && !WSL_OWN.test(target) ? target : null))
    .filter(target => target !== null)
  if (programs || folders.length > 0) {
    await ctx.fs.rm(closedMarker(ctx), { recursive: true, force: true })
    return { kind: 'shared', folders, programs }
  }
  if (closed[1] === '0') {
    await ctx.fs.rm(closedMarker(ctx), { recursive: true, force: true })
    return { kind: 'shares_next' }
  }
  await ctx.fs.mkdir(distroDir(ctx), { recursive: true })
  await ctx.fs.writeFile(closedMarker(ctx), '')
  return { kind: 'none' }
}

/** Whether the distro may be one that an older Kovo made, which nobody has looked into yet. It starts nothing. @param {RuntimeCtx} ctx */
export const setToShare = async ctx => !(await exists(ctx, closedMarker(ctx)))

/**
 * Turn the drives and the programs of Windows off, from the next start of the distro on. Every other setting stays.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'set' } | { kind: 'failed', reason: string }>}
 */
export const shareNothing = ctx => setSharing(ctx, [])

/** @param {RuntimeCtx} ctx @param {[] | ['undo']} words of `share-nothing.sh` @returns {ReturnType<typeof shareNothing>} */
async function setSharing(ctx, words) {
  const input = await ctx.fs.readFile(join(ASSETS, 'share-nothing.sh'), 'utf8')
  const set = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', ...(words.length > 0 ? ['-s', ...words] : [])], { input })
  return set.code === 0 ? { kind: 'set' } : { kind: 'failed', reason: wslFailure(set) }
}

/**
 * Start the running distro of an older Kovo anew, without the drives. Its disk stays, and with it everything in Docker. Whether it may
 * stop now is the caller's to know (`../sandbox-folders.mjs`). Cut short anywhere, the next call finds the drives still there and does
 * it again, or finds them gone.
 * @param {RuntimeCtx} ctx @param {(ctx: RuntimeCtx) => Promise<string | null>} terminate ends the distro; answers why it still runs
 * @returns {Promise<{ kind: 'up' } | import('./windows-host.mjs').Blocked>}
 */
export async function closeFolders(ctx, terminate) {
  const set = await shareNothing(ctx)
  if (set.kind === 'failed') return blocked(`Kovo could not change the settings of its WSL distro: ${set.reason}`)
  await stopDistroDockerd(ctx)
  const runs = await terminate(ctx)
  const engine = await ensureDistroDockerd(ctx)
  return runs === null || engine.kind === 'blocked' ? engine : blocked(`Kovo could not restart its WSL distro "${DISTRO}": ${runs}`)
}

/**
 * The other way: end the distro so that its next start has the drives and the programs of Windows, as a Kovo needs it that knows of
 * nothing else, and take Kovo's own files out of the place of the drive. Its disk stays, and with it everything in Docker. Whether it
 * may stop now is the caller's to know. Cut short:
 * - before the copies are gone: this Kovo works on, and an older one would still read the files of this one;
 * - before the settings change: this Kovo gives its files again and works on, and an older one finds no file, so it starts nothing;
 * - after that: the same until the distro ends, for whatever reason; from its next start on the older one works, and this one turns the
 *   drives off again (`shares_next`, or `shared`).
 * The next call does all of it again.
 * @param {RuntimeCtx} ctx @param {string} home the Kovo home, on this computer
 * @param {(ctx: RuntimeCtx) => Promise<string | null>} terminate as for {@link closeFolders}
 * @returns {Promise<{ kind: 'open' } | { kind: 'failed', reason: string }>}
 */
export async function openFolders(ctx, home, terminate) {
  const now = await sharedFolders(ctx)
  if (now.kind === 'unknown') return { kind: 'failed', reason: now.reason }
  // First: with it, setup would never look at the distro again.
  await ctx.fs.rm(closedMarker(ctx), { recursive: true, force: true })
  // With the drives there, that path is the real folder.
  if (now.kind !== 'shared') {
    const taken = await takeHome(ctx, home)
    if (taken.code !== 0) return { kind: 'failed', reason: wslFailure(taken) }
  }
  const set = await setSharing(ctx, ['undo'])
  if (set.kind === 'failed') return set
  if (now.kind === 'shared') return { kind: 'open' }
  await stopDistroDockerd(ctx)
  const runs = await terminate(ctx)
  return runs === null ? { kind: 'open' } : { kind: 'failed', reason: runs }
}
