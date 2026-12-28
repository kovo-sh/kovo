// Kovo inside a WSL 2 distro of the user (Ubuntu on Windows): is this one, what keeps it running, how to start a Windows
// program from it, and which folders are on a Windows drive. Effects go through the injected `ctx`.
//
// Why a keeper, and why this one (microsoft/WSL, tag 3.0.5):
// - LxssUserSession.cpp `_TerminateInstanceInternal` stops a distro when `IsAnyProcessRegistered` is false, about 15 s
//   (`instanceIdleTimeout`) after the last Windows process registered for it has ended. systemd and its services are children
//   of init: nothing on Windows is registered for them, so they do not count, and neither does a process they start.
// - svccomm.cpp: every `wsl.exe` that runs a command registers, and so does the `wslhost.exe` it leaves behind. init.cpp: the
//   Linux side of that call (Relay) is a child subreaper that ends only when it has no children left. So a process detached
//   inside a `wsl.exe` call keeps the distro up for as long as it lives, and ending it is enough to undo that.
// - It must be detached there, and that call must end by itself. When `wsl.exe` is ended from outside while its own command
//   still runs, Relay ends too (init.cpp, "the control channel has been closed"), and systemd ends the Linux side of the call
//   with the service it was made from.
// - config.cpp makes `/run/WSL/1_interop`, init's own way to Windows, and util.cpp lets every user connect to it. A call through
//   it needs no terminal window and no session, so it also works from a systemd service and from a background job.
import { readFileSync } from 'node:fs'
import { commandPath, exists, identity, linuxPaths, listDir, readOrNull, realPath, run } from './linux-host.mjs'
import { wslFailure } from './windows.mjs'

/**
 * @typedef {Pick<import('./linux.mjs').RuntimeCtx, 'exec' | 'fs' | 'homedir' | 'env' | 'sleep' | 'log'>} WslCtx
 * @typedef {{ fs: { readFile(path: string, enc: 'utf8'): Promise<string> } }} FileCtx
 * @typedef {{ kind: 'not_wsl' } | { kind: 'off' } | { kind: 'runs', pids: string[] } | { kind: 'missing' }} KeeperState
 *   `off`: the user stopped Kovo (`kovo down`), so WSL may stop the distro
 * @typedef {{ kind: 'not_wsl' } | { kind: 'off' } | { kind: 'runs' } | { kind: 'started' } | { kind: 'failed', reason: string }} Kept
 * @typedef {{ root: string, point: string, type: string, options: string }} Mount
 */

const MOUNT_TABLE = '/proc/self/mountinfo'
const INIT_INTEROP = '/run/WSL/1_interop'
const SYSTEM32 = 'C:\\Windows\\System32\\'
/** A `wsl.exe` call into a distro that already runs ends within a second or two; Windows can be busy. */
const WSL_CALL_TIMEOUT_MS = 60_000
const KEEPER_POLLS = 30
const KEEPER_POLL_MS = 100

/** What the keeper runs, and the file it follows: its command line names this file, which is how Kovo knows it again. */
const KEEPER_SCRIPT = `#!/bin/sh
# Written by Kovo. Windows stops a WSL distro soon after its last window closes, and Kovo and its scans would stop with it.
# So while Kovo is on, one small process stays here: it only waits on this file. \`kovo down\` ends it.
trap '' HUP
cd /
setsid tail -f "$0" >/dev/null 2>&1 </dev/null &
`

/** @param {string} text a mountinfo table (proc_pid_mountinfo(5)) @returns {Mount[]} */
function mounts(text) {
  return text.split('\n').filter(Boolean).map(line => {
    const fields = line.split(' ').map(f => f.replace(/\\([0-7]{3})/g, (_, code) => String.fromCharCode(Number.parseInt(code, 8))))
    const end = fields.indexOf('-', 6)
    return { root: fields[3], point: fields[4], type: fields[end + 1], options: fields.slice(end + 3).join(' ') }
  })
}

/**
 * Is this the mount table of a WSL 2 distro? WSL's VM mounts its own init, from the VM's root file system, over `/init` of
 * every distro (main.cpp `MountInit`). WSL 1 has no VM and no such mount, a container has a mount table of its own without it,
 * and the name of the kernel plays no part.
 * @param {string} table
 */
export const isWsl2 = table => mounts(table).some(({ root, point }) => root === '/init' && point === '/init')

/** Does Kovo run inside a WSL 2 distro? @param {FileCtx} ctx */
export const insideWsl2 = async ctx => isWsl2((await readOrNull(ctx, MOUNT_TABLE)) ?? '')

/** {@link insideWsl2} for callers that cannot wait. */
export const insideWsl2Now = () => process.platform === 'linux' && isWsl2(readFileSync(MOUNT_TABLE, 'utf8'))

/** The name Windows has for this distro; null when WSL does not say. @param {Pick<WslCtx, 'exec' | 'env'>} ctx */
async function distroName(ctx) {
  // `\\wsl.localhost\Ubuntu\` (`\\wsl$\` in older versions). Unlike $WSL_DISTRO_NAME it is also there in a systemd service.
  const root = await run(ctx, 'wslpath', ['-w', '/'])
  return (root.code === 0 && /^\\\\wsl[^\\]*\\([^\\]+)/.exec(root.stdout.trim())?.[1]) || null
}

/**
 * Where a program of Windows' System32 folder is for this distro, else on PATH; null when Linux cannot see it.
 * @param {Pick<WslCtx, 'exec' | 'env' | 'fs'>} ctx @param {string} program relative to System32
 */
export async function windowsProgram(ctx, program) {
  const path = await run(ctx, 'wslpath', ['-u', `${SYSTEM32}${program}`])
  const file = path.stdout.trim()
  if (path.code === 0 && file.startsWith('/') && (await exists(ctx, file))) return file
  return commandPath(ctx, program.slice(program.lastIndexOf('\\') + 1))
}

/** The command line of a process; none when it has ended. @param {FileCtx} ctx @param {string} pid */
async function commandLine(ctx, pid) {
  try {
    return ((await readOrNull(ctx, `/proc/${pid}/cmdline`)) ?? '').split('\0')
  } catch (error) {
    if (/** @type {any} */ (error)?.code === 'ESRCH') return []
    throw error
  }
}

/** The keepers that run now: one, or more when two `kovo` commands started one at once. @param {WslCtx} ctx */
async function keeperPids(ctx) {
  const { wslKeeper } = linuxPaths(ctx.homedir)
  const pids = (await listDir(/** @type {any} */ (ctx), '/proc')).filter(name => /^\d+$/.test(name))
  const lines = await Promise.all(pids.map(pid => commandLine(ctx, pid)))
  return pids.filter((_, i) => lines[i][1] === '-f' && lines[i][2] === wslKeeper)
}

/** The keeper as it is, without starting it (`kovo doctor`). @param {WslCtx} ctx @returns {Promise<KeeperState>} */
export async function keeperState(ctx) {
  if (!(await insideWsl2(ctx))) return { kind: 'not_wsl' }
  const pids = await keeperPids(ctx)
  if (pids.length > 0) return { kind: 'runs', pids }
  return { kind: (await exists(ctx, linuxPaths(ctx.homedir).wslKeeperOff)) ? 'off' : 'missing' }
}

/**
 * Keep this distro running while Kovo's engine is on: start the keeper unless it runs or the user turned Kovo off. Never
 * throws: Kovo works without it for as long as a window of the distro is open.
 * @param {WslCtx} ctx @returns {Promise<Kept>}
 */
export async function keepWslUp(ctx) {
  try {
    const state = await keeperState(ctx)
    if (state.kind !== 'missing') return state.kind === 'runs' ? { kind: 'runs' } : state
    const kept = await startKeeper(ctx)
    ctx.log(`wsl: keeper ${kept.kind === 'failed' ? `failed: ${kept.reason}` : 'started'}`)
    return kept
  } catch (error) {
    return { kind: 'failed', reason: String(/** @type {any} */ (error)?.message ?? error) }
  }
}

/** @param {WslCtx} ctx @returns {Promise<{ kind: 'started' } | { kind: 'failed', reason: string }>} */
async function startKeeper(ctx) {
  const [wsl, distro] = [await windowsProgram(ctx, 'wsl.exe'), await distroName(ctx)]
  if (wsl === null) return { kind: 'failed', reason: 'this Linux cannot see the Windows program wsl.exe' }
  if (distro === null) return { kind: 'failed', reason: 'WSL did not say the name of this distro' }
  const { run: folder, wslKeeper } = linuxPaths(ctx.homedir)
  await ctx.fs.mkdir(folder, { recursive: true, mode: 0o700 })
  await ctx.fs.writeFile(wslKeeper, KEEPER_SCRIPT, { mode: 0o600 })
  const { user } = await identity(ctx)
  const env = (await exists(ctx, INIT_INTEROP)) ? { ...ctx.env, WSL_INTEROP: INIT_INTEROP } : ctx.env
  const args = ['--distribution', distro, '--user', user, '--exec', 'sh', wslKeeper]
  const call = await ctx.exec(wsl, args, { env, timeoutMs: WSL_CALL_TIMEOUT_MS })
  if (call.code !== 0) return { kind: 'failed', reason: `wsl.exe did not start it: ${wslFailure(call)}` }
  for (let i = 0; i < KEEPER_POLLS; i++) {
    if ((await keeperPids(ctx)).length > 0) return { kind: 'started' }
    await ctx.sleep(KEEPER_POLL_MS)
  }
  return { kind: 'failed', reason: 'it ended at once' }
}

/** End the keeper: the engine stops. The next engine start starts it again. @param {WslCtx} ctx */
export async function endKeeper(ctx) {
  if (!(await insideWsl2(ctx))) return
  const pids = await keeperPids(ctx)
  if (pids.length === 0) return
  const kill = await run(ctx, 'kill', ['-TERM', ...pids])
  if (kill.code !== 0) ctx.log(`wsl: could not end the keeper: ${kill.stderr.trim()}`)
}

/** The user stops Kovo: end the keeper, and let no later command start it. @param {WslCtx} ctx */
export async function turnKeeperOff(ctx) {
  if (!(await insideWsl2(ctx))) return
  const p = linuxPaths(ctx.homedir)
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  // First, so that a command running at the same time does not start it again.
  await ctx.fs.writeFile(p.wslKeeperOff, '')
  await endKeeper(ctx)
}

/** The user starts Kovo: the engine may keep the distro up again. @param {WslCtx} ctx */
export async function turnKeeperOn(ctx) {
  if (await insideWsl2(ctx)) await ctx.fs.rm(linuxPaths(ctx.homedir).wslKeeperOff, { recursive: true, force: true })
}

/** What the user can do when the keeper does not start. */
export const KEEPER_BY_HAND = 'Keep a window of it open while Kovo runs. Kovo needs Windows interop to do this itself: check that ' +
  '/etc/wsl.conf does not turn it off (`enabled=false` under `[interop]`)'

/**
 * {@link keepWslUp} for `kovo setup`, with what the user has to know about it; null when setup has said the same before.
 * @param {WslCtx} ctx @returns {Promise<string | null>}
 */
export async function keeperNews(ctx) {
  const kept = await keepWslUp(ctx)
  if (kept.kind === 'not_wsl' || kept.kind === 'off') return null
  const distro = (await distroName(ctx)) ?? 'this Linux'
  const text = kept.kind === 'failed'
    ? `Windows stops ${distro} about 15 seconds after its last window closes, and Kovo and a running scan stop with it. Kovo could ` +
      `not prevent that (${kept.reason}). ${KEEPER_BY_HAND}.`
    : `${distro} now keeps running, and using memory, while Kovo is on, also when all its windows are closed. To stop it, run ` +
      `\`kovo down\`: Windows then stops ${distro} soon after its last window closes.`
  const { run: folder, wslKeeperTold } = linuxPaths(ctx.homedir)
  if ((await readOrNull(ctx, wslKeeperTold)) === text) return null
  await ctx.fs.mkdir(folder, { recursive: true, mode: 0o700 })
  await ctx.fs.writeFile(wslKeeperTold, text)
  return text
}

/**
 * What to tell the user about an app folder on a Windows drive (`/mnt/c`); null for any other folder. WSL mounts a drive with 9p
 * under the share name `drvfs`, or with virtiofs (drvfs.cpp).
 * @param {Pick<WslCtx, 'exec' | 'env'> & FileCtx} ctx @param {string} folder @returns {Promise<string | null>}
 */
export async function windowsDriveNote(ctx, folder) {
  const table = (await readOrNull(ctx, MOUNT_TABLE)) ?? ''
  if (!isWsl2(table)) return null
  const path = realPath(folder)
  const holds = (/** @type {Mount} */ { point }) => point === '/' || path === point || path.startsWith(`${point}/`)
  // A later mount on the same folder covers an earlier one.
  const mount = mounts(table).filter(holds).reduce((best, next) => (next.point.length >= best.point.length ? next : best))
  if (mount.type !== 'virtiofs' && !(mount.type === '9p' && /(^|,)aname=drvfs(;|,|$)/.test(mount.options))) return null
  const distro = (await distroName(ctx)) ?? 'this Linux'
  return `The app is on a Windows drive (${folder}), and ${distro} reads that slowly: starting the app can take many minutes. It is ` +
    `much faster when the app is in ${distro}'s own home folder: move it there, then choose it again with ` +
    '`kovo setup --json --app-folder <new folder>`.'
}
