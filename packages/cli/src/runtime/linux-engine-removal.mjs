// Removing Kovo's own Docker on Linux: stop it for good, delete its data, then its programs. Kovo never runs sudo itself: what only
// root can delete is named for the user.
import { join } from 'node:path'
import {
  endLinger, isOurPid, kovosRuntimeDirs, kovosUnitFolders, removeRuntimeFolders, removeUnit, removeUnitFolders, stopService,
} from './linux-engine.mjs'
import { sideDataFolders } from './linux-engine-data.mjs'
import { stopEngineProcess } from './linux-engine-stop.mjs'
import { engineTurn } from './linux-engine-turn.mjs'
import { exists, linuxPaths, readOrNull, run, SERVICE_NAME, shQuote } from './linux-host.mjs'
import { kvmGroupChange } from './linux-kvm.mjs'
import { keptPackages, writeRootUninstall } from './linux-root-fixes.mjs'
import { terminalRunner } from './linux-root-runner.mjs'

/**
 * @typedef {import('./linux.mjs').RuntimeCtx} RuntimeCtx
 * @typedef {import('./linux.mjs').CleanupResult} CleanupResult
 */

/** How rootlesskit's parent process says that it could not make its user namespace: the command it was given never ran. */
const NO_USERNS = ['failed to start the child', 'failed to setup UID/GID map']

/**
 * Stop Kovo's engine for good and wait until it has ended: its data cannot be deleted under a running engine.
 * @param {RuntimeCtx} ctx @param {string[]} removed gets each path this removes
 */
export async function endEngine(ctx, removed) {
  const p = linuxPaths(ctx.homedir)
  const runtimeDirs = await kovosRuntimeDirs(ctx)
  const hasUnit = await exists(ctx, p.unit)
  const unitFolders = hasUnit || (await exists(ctx, p.unitFoldersMade)) ? await kovosUnitFolders(ctx) : []
  if (hasUnit) {
    const stop = await stopService(ctx, 'disable')
    if (stop.kind === 'failed' && stop.running) throw new Error(`the service ${SERVICE_NAME} is still running: ${stop.reason}`)
    await removeUnit(ctx)
    await run(ctx, 'systemctl', ['--user', 'daemon-reload'])
    removed.push(p.unit)
  }
  // `disable` needs the user manager, and an older Kovo deleted the unit without it: then the link is still there.
  await ctx.fs.rm(p.unitLink, { recursive: true, force: true })
  removed.push(...(await removeUnitFolders(ctx, unitFolders)))
  const pid = (await readOrNull(ctx, p.pidfile))?.trim()
  if (pid && /^\d+$/.test(pid)) {
    if (await isOurPid(ctx, pid)) await stopEngineProcess(ctx, { pid, alive: () => isOurPid(ctx, pid) })
    await ctx.fs.rm(p.pidfile, { recursive: true, force: true })
    await ctx.fs.rm(p.engineDir, { recursive: true, force: true })
    removed.push(p.pidfile)
  }
  removed.push(...(await removeRuntimeFolders(ctx, runtimeDirs)))
}

/**
 * Uninstall without --purge: stop Kovo's engine and turn it off, also for later starts of the computer. Its programs and data
 * stay, so a later install finds it stopped and starts it again on the same data.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', reason: string }>}
 */
export async function retireEngine(ctx) {
  try {
    const endTurn = await engineTurn(ctx)
    try {
      await endEngine(ctx, [])
    } finally {
      endTurn()
    }
    return { kind: 'stopped' }
  } catch (error) {
    return { kind: 'failed', reason: String(error?.message ?? error) }
  }
}

/**
 * Delete the engine's data, also what was set aside. Its image layers belong to subordinate uids, so rootlesskit deletes them
 * inside the user namespace. Lab data can be many gigabytes: there is no time limit, and `ctx.notice` says what goes on. The
 * data is moved aside first, so an engine that starts after a removal that was cut off starts empty, never on half of its data.
 * @param {RuntimeCtx} ctx
 */
async function removeEngineData(ctx) {
  const p = linuxPaths(ctx.homedir)
  const now = Date.now()
  for (const [i, path] of [p.dataRoot, ...(await sideDataFolders(ctx))].entries()) {
    if (!(await exists(ctx, path))) continue
    await ctx.fs.mkdir(p.removedData, { recursive: true, mode: 0o700 })
    await ctx.fs.rename(path, join(p.removedData, `${now}-${i}`))
  }
  if (!(await exists(ctx, p.removedData))) return
  ctx.notice({ kind: 'progress', label: "deleting the data of Kovo's sandbox, which can take several minutes", step: 1, total: 1 })
  if (!(await exists(ctx, p.rootlesskit))) return removeWithoutRootlesskit(ctx, p.removedData)
  const rm = await ctx.exec(p.rootlesskit, ['rm', '-rf', p.removedData], { env: ctx.env })
  if (rm.code === 0) return
  const said = rm.stderr.trim()
  if (!NO_USERNS.some(text => said.includes(text)))
    throw new Error(`could not delete ${p.removedData}: ${said || `rootlesskit exited ${rm.code}`}`)
  ctx.log(`linux runtime: rootlesskit cannot make a user namespace, deleting without it: ${said}`)
  await removeWithoutRootlesskit(ctx, p.removedData)
}

/**
 * rootlesskit is gone (an uninstall by an older Kovo could delete it and leave the data) or this computer denies it a user
 * namespace: the user's own files still go, and only root can delete the rest.
 */
async function removeWithoutRootlesskit(ctx, path) {
  try {
    await ctx.fs.rm(path, { recursive: true, force: true })
  } catch (error) {
    const root = await terminalRunner(ctx)
    const command = root.command(`rm -rf ${shQuote(path)}`)
    throw new Error(`could not delete ${path} (${error?.code ?? error}). Run \`${command}\` (${root.how}), then uninstall again`)
  }
}

/**
 * Stop Kovo's dockerd and remove only what Kovo installed, its programs last: when the engine or its data cannot be removed,
 * they stay for the next try. Lingering is turned off again when Kovo turned it on.
 * With `purge`, root-owned leftovers (AppArmor profiles, sysctl drop-ins) go into `~/.kovo-uninstall-root.sh` for the
 * human, and the kvm group change is named as optional. Packages Kovo's script installed are always named as optional. Kovo
 * never runs sudo itself.
 * @param {RuntimeCtx} ctx
 * @param {{ purge: boolean }} opts
 * @returns {Promise<CleanupResult>}
 */
export async function cleanup(ctx, { purge }) {
  const p = linuxPaths(ctx.homedir)
  const removed = []
  try {
    // Until the programs and the install record are gone too: a command that waited must not start an engine from them.
    const endTurn = await engineTurn(ctx)
    try {
      await endEngine(ctx, removed)
      await removeEngineData(ctx)
      if (await exists(ctx, p.root)) {
        await ctx.fs.rm(p.root, { recursive: true, force: true })
        removed.push(p.root)
      }
      removed.push(...(await endLinger(ctx)))
    } finally {
      endTurn()
    }
  } catch (error) {
    return {
      kind: 'blocked',
      reason: `Kovo could not remove its sandbox: ${error?.message ?? error}`,
      remediation: [{ title: 'Retry the uninstall', command: purge ? 'kovo uninstall --purge --json' : 'kovo uninstall --json' }],
    }
  }
  const rootFollowUp = purge ? await writeRootUninstall(ctx) : { kind: 'none', packages: await keptPackages(ctx) }
  const kvmGroup = purge ? await kvmGroupChange(ctx) : { kind: /** @type {const} */ ('none') }
  // Without purge a later purge still has to name what the admin changed.
  for (const path of [p.enableScript, p.enableEnded, ...(purge ? [p.rootLedger, p.kvmGroupAsked] : [])]) {
    if (!(await exists(ctx, path))) continue
    await ctx.fs.rm(path, { recursive: true, force: true })
    removed.push(path)
  }
  ctx.log(`linux runtime: cleanup removed ${removed.length} path(s)`)
  return { kind: 'cleaned', removed, rootFollowUp, kvmGroup }
}
