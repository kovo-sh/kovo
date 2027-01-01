// The user hears once that a shutdown of this computer can cut off the database of a lab: only where the system gives the user's
// services little time and Kovo could not get more (`runtime/linux-vm-shutdown.mjs`), and only once a lab with data runs.
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { existingLabVolumes } from './lab-boot-diagnostics.mjs'
import { onKovoVm } from './lab-vm.mjs'
import { runtimeCommandContext } from './runtime/index.mjs'
import { delaysShutdown, shortStop } from './runtime/linux-vm-shutdown.mjs'

/** @typedef {import('./lab-news.mjs').Happened<'short_shutdown'>} ShutdownWarning */

/**
 * @param {object} ctx @param {import('./lab-network.mjs').LabEngine} engine @param {string} home @param {string} project of a lab that runs
 * @returns {Promise<ShutdownWarning[]>} none when there is nothing to say, or it was said before
 */
export async function shutdownWarning(ctx, engine, home, project) {
  const told = join(home, 'run', 'short-shutdown.told')
  if (!onKovoVm(ctx) || existsSync(told)) return []
  const data = await existingLabVolumes(engine, project)
  if (data.kind === 'unknown' || data.names.length === 0) return []
  const host = { ...runtimeCommandContext(ctx), env: ctx.env }
  const seconds = await shortStop(host)
  if (seconds === null || (await delaysShutdown(host))) return []
  writeFileDurable(told, '', 0o600)
  const lost = 'A database in a lab can need longer, and then loses what it has not saved.'
  return [{
    code: 'short_shutdown',
    message: `When this computer shuts down or restarts, it gives Kovo only ${seconds} seconds to stop. ${lost} ` +
      'So run `kovo down` before you shut down or restart this computer.',
    // `told` keeps every later start from looking.
    past: `Kovo found that this computer gave it only ${seconds} seconds to stop at a shutdown or a restart. ${lost} ` +
      '`kovo down` before one prevents that.',
  }]
}
