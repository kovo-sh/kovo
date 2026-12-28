// What Kovo set aside because it was damaged: a disk of its Linux VM (`runtime/linux-vm-disk.mjs`) or the data of its rootless
// Docker (`runtime/linux-engine-data.mjs`). It can be large, and nothing uses it any more, so it is named as long as it is there.
import { lstatSync } from 'node:fs'
import { join } from 'node:path'
import { check, engineHost, WARN } from './doctor-scan-checks.mjs'
import { keptDataFolders, removeDataCommand } from './runtime/linux-engine-data.mjs'
import { listDir, shQuote } from './runtime/linux-host.mjs'
import { KEPT_DISK } from './runtime/linux-vm-disk.mjs'
import { vmPaths } from './runtime/linux-vm.mjs'
import { sizeText } from './uninstall-docker.mjs'

/** @typedef {{ path: string, what: string, remove: string }} KeptData `what`: with its size, where this user can read that */

/** @param {object} ctx CLI context @returns {Promise<KeptData[]>} */
export async function keptData(ctx) {
  if (ctx.platform !== 'linux') return []
  const host = engineHost(ctx)
  const { vm } = vmPaths(ctx.homedir)
  const disks = (await listDir(host, vm)).filter(name => KEPT_DISK.test(name)).map(name => join(vm, name))
  const folders = await keptDataFolders(host)
  return [
    // A VM disk is a sparse file: what it takes, not how long it is.
    ...disks.map(path => ({
      path,
      what: `a damaged disk of Kovo's VM, ${sizeText(lstatSync(path).blocks * 512)}`,
      remove: `rm ${shQuote(path)}`,
    })),
    ...(await Promise.all(folders.map(async path =>
      ({ path, what: "data that Kovo's Docker could not start with", remove: await removeDataCommand(host, path) })))),
  ]
}

const KEPT = 'Kovo no longer uses it, and it may hold earlier runs and test accounts'

/**
 * Every answer of a command names what is kept.
 * @param {(status: string, message: string, data?: object, fixes?: object[], warnings?: object[]) => number} emit
 * @param {KeptData[]} kept
 */
export function withKeptData(emit, kept) {
  const more = kept.map(({ path, what, remove }) =>
    ({ code: 'kept_data', message: `Kept: ${path} (${what}). ${KEPT}. To delete it: \`${remove}\`.` }))
  return (status, message, data = {}, fixes = [], warnings = []) => emit(status, message, data, fixes, [...warnings, ...more])
}

/** The rows of `kovo doctor`; none when nothing is kept. @param {KeptData[]} kept */
export const keptDataChecks = kept =>
  kept.map(({ path, what, remove }) =>
    check('kept-data', 'Damaged sandbox data that Kovo kept', false, WARN, `${path} (${what}). ${KEPT}`, `To delete it: \`${remove}\`.`))
