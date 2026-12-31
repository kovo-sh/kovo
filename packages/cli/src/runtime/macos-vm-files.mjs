// Kovo's Colima VM (`macos.mjs`) when Kovo's own `colima` is gone, for example because the user deleted `~/.kovo` by hand. Its
// disk is outside that folder, in `~/.colima`, next to the machines of the user's own Colima. So here Kovo looks at the files
// of its one machine and at the processes, without any program of its own. A name proves nothing: the user may have a machine called
// `kovo` too. So Kovo leaves a sign in the folder of the machine, and deletes only one that it is known to have made.
import { dirname, join } from 'node:path'
import { shQuote } from './linux-host.mjs'
import { COLIMA_PROFILE, errText, exists, firstLine, log, run } from './macos-host.mjs'

/**
 * @typedef {import('./macos-host.mjs').MacPaths} MacPaths
 * @typedef {import('./macos-host.mjs').RuntimeCtx} RuntimeCtx
 */

/** Lima starts `limactl hostagent --pidfile <Lima's folder>/<machine>/ha.pid ...`: the VM lives as long as that process. */
const IN_COMMAND = `/_lima/colima-${COLIMA_PROFILE}/`

/**
 * Everything of this one machine: the VM, its data disk, Colima's note about its disk and Colima's settings for it. The settings
 * are last: Kovo's sign is in their folder, and has to be there for a retry when another one cannot be deleted.
 */
export const machineFiles = (/** @type {MacPaths} */ paths) =>
  [paths.colimaLogDir, dirname(paths.dataDisk), paths.colimaRecord, paths.colimaProfileDir]

/** @typedef {'made' | 'found'} Origin `found`: it was there before Kovo first installed its Colima, so somebody else may have made it */
/** The file with the {@link Origin} of the machine. Colima deletes it with the machine's settings. @param {MacPaths} paths */
export const originFile = paths => join(paths.colimaProfileDir, 'kovo-origin')

/** @param {Pick<RuntimeCtx, 'fs'>} ctx @param {MacPaths} paths @returns {Promise<Origin | 'no_sign' | 'unreadable'>} */
async function origin(ctx, paths) {
  try {
    const text = (await ctx.fs.readFile(originFile(paths), 'utf8')).trim()
    return text === 'made' || text === 'found' ? text : 'unreadable'
  } catch (error) {
    return error?.code === 'ENOENT' ? 'no_sign' : 'unreadable'
  }
}

/**
 * Is Kovo known to have made the machine? Its sign says so. A machine without one, from an older Kovo, counts as Kovo's while
 * Kovo's own Colima is there, which is installed only to make it.
 * @param {Pick<RuntimeCtx, 'fs'>} ctx @param {MacPaths} paths @returns {Promise<boolean>}
 */
export async function isKovosMachine(ctx, paths) {
  const from = await origin(ctx, paths)
  return from === 'made' || (from === 'no_sign' && (await exists(ctx, paths.colima)))
}

/** Kovo's VM runs: leave the sign in it, also in one that an older Kovo made. @param {RuntimeCtx} ctx @param {MacPaths} paths */
export async function signMachine(ctx, paths) {
  if ((await origin(ctx, paths)) !== 'no_sign' || !(await isKovosMachine(ctx, paths))) return
  try {
    await ctx.fs.writeFile(originFile(paths), 'made\n')
  } catch (error) {
    log(ctx, `could not note in ${paths.colimaProfileDir} that Kovo made its VM: ${errText(error)}`)
  }
}

/**
 * Before Kovo's Colima is installed for the first time: note a machine that is there already, because Colima will use it. Throws when
 * it cannot, since a purge would then delete that machine.
 * @param {RuntimeCtx} ctx @param {MacPaths} paths
 */
export async function noteFoundMachine(ctx, paths) {
  if (await exists(ctx, paths.colima)) return
  if ((await present(ctx, paths)).length === 0 || (await origin(ctx, paths)) !== 'no_sign') return
  await ctx.fs.mkdir(paths.colimaProfileDir, { recursive: true })
  await ctx.fs.writeFile(originFile(paths), 'found\n')
}

/**
 * What to tell the user about a machine that is not known to be Kovo's; null when there is none.
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @returns {Promise<string | null>}
 */
export async function foreignMachineNote(ctx, paths) {
  const left = await present(ctx, paths)
  if (left.length === 0) return null
  return `Still on this computer: a Colima VM named "${COLIMA_PROFILE}" (${left.join(', ')}). Kovo's own VM has that name too, but ` +
    'nothing shows that Kovo made this one, so Kovo did not delete it. If Kovo ever ran in it, it holds Kovo\'s database, the saved ' +
    'key for the AI model and the sign-ins of your test accounts. If you do not need it, delete it with ' +
    `\`colima delete --profile ${COLIMA_PROFILE} --data\`; without Colima, restart this computer, which ends the VM, then run ` +
    `\`rm -rf ${left.map(shQuote).join(' ')}\`.`
}

/** What is there of the machine. A path that cannot be looked at counts as there. @returns {Promise<string[]>} */
async function present(/** @type {RuntimeCtx} */ ctx, /** @type {MacPaths} */ paths) {
  const found = await Promise.all(machineFiles(paths).map(async path => {
    try {
      await ctx.fs.access(path)
      return [path]
    } catch (error) {
      return error?.code === 'ENOENT' ? [] : [path]
    }
  }))
  return found.flat()
}

/**
 * Does the VM run? Asked of the processes of this user, because `colima` is not there to say it.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'off' } | { kind: 'unsafe', why: string }>} `why`: a clause
 */
export async function vmIsOff(ctx) {
  const listed = await run(ctx, 'ps', ['-xww', '-o', 'command='])
  // This very command is in every list.
  if (listed.code !== 0 || listed.stdout.trim() === '') {
    const said = firstLine(listed.stderr) || `exit ${listed.code}`
    return { kind: 'unsafe', why: `Kovo could not see whether its VM still runs (\`ps\`: ${said})` }
  }
  return listed.stdout.includes(IN_COMMAND) ? { kind: 'unsafe', why: "Kovo's VM still runs" } : { kind: 'off' }
}

/**
 * Delete the files of the machine that are still there.
 * @param {RuntimeCtx} ctx @param {MacPaths} paths
 * @param {{ colimaDeletedIt: boolean }} opts `colimaDeletedIt`: Colima has just ended the VM, so nothing runs from them
 * @returns {Promise<{ kind: 'removed', removed: string[] } | { kind: 'left', reason: string }>}
 */
export async function removeMachineFiles(ctx, paths, { colimaDeletedIt }) {
  const found = await present(ctx, paths)
  if (found.length === 0) return { kind: 'removed', removed: [] }
  if (!colimaDeletedIt) {
    const vm = await vmIsOff(ctx)
    if (vm.kind === 'unsafe') {
      const why = `${vm.why}, and the program that stops it is gone (${paths.colima}), so Kovo did not delete it`
      return { kind: 'left', reason: leftText(why, found, 'Restart this computer, which ends the VM, then') }
    }
  }
  for (const path of found) {
    try {
      await ctx.fs.rm(path, { recursive: true, force: true, maxRetries: 3 })
    } catch (error) {
      const why = `Kovo could not delete its VM (${errText(error)})`
      return { kind: 'left', reason: leftText(why, await present(ctx, paths), 'To delete it,') }
    }
  }
  return { kind: 'removed', removed: found }
}

/** @param {string} why @param {string[]} left @param {string} first */
const leftText = (why, left, first) =>
  `${why}. Still on this computer: ${left.join(', ')}. That is the VM with Kovo's database, the saved key for the AI model and the ` +
  `sign-ins of your test accounts. ${first} run \`kovo uninstall --purge\` again, or \`rm -rf ${left.map(shQuote).join(' ')}\`.`
