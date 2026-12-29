// Kovo's Colima VM (`macos.mjs`) when Kovo's own `colima` is gone, for example because the user deleted `~/.kovo` by hand. Its
// disk is outside that folder, in `~/.colima`, next to the machines of the user's own Colima. So here Kovo looks at the files
// of its one machine and at the processes, without any program of its own.
import { dirname } from 'node:path'
import { shQuote } from './linux-host.mjs'
import { COLIMA_PROFILE, errText, firstLine, run } from './macos-host.mjs'

/**
 * @typedef {import('./macos-host.mjs').MacPaths} MacPaths
 * @typedef {import('./macos-host.mjs').RuntimeCtx} RuntimeCtx
 */

/** Lima starts `limactl hostagent --pidfile <Lima's folder>/<machine>/ha.pid ...`: the VM lives as long as that process. */
const IN_COMMAND = `/_lima/colima-${COLIMA_PROFILE}/`

/** Everything of this one machine: the VM, its data disk, Colima's settings for it and Colima's note about its disk. */
const machineFiles = (/** @type {MacPaths} */ paths) =>
  [paths.colimaLogDir, dirname(paths.dataDisk), paths.colimaProfileDir, paths.colimaRecord]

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
  `${why}. Still on this computer: ${left.join(', ')}. That is the VM with Kovo's database, the saved OpenRouter key and the ` +
  `sign-ins of your test accounts. ${first} run \`kovo uninstall --purge\` again, or \`rm -rf ${left.map(shQuote).join(' ')}\`.`
