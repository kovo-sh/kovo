// `kovo lab boot --plan`: the address Kovo will open the lab at, known before the first boot. It is a pure function of
// the repo folder and the entry service + port, derived by the same helpers the boot uses, so it needs no engine and no
// lab file. The caller saves the choice (`saveLabEntry`), as a boot with these flags does.
import { labAlias, labProjectName } from './lab-boot.mjs'
import { entryOrigin } from './lab-entry.mjs'
import { CliError } from './util.mjs'

/** The service names Compose accepts. */
const COMPOSE_SERVICE = /^[A-Za-z0-9._-]+$/

/**
 * @typedef {{ kind: 'plan', service: string, port: number, origin: string }} LabPlan `origin`: what the boot reports as
 *   `data.origin` when it tests this service and port
 */

/**
 * @param {string} repo absolute host path of the app @param {string | undefined} service @param {number | null} port the
 *   port the app listens on inside its container
 * @returns {LabPlan}
 */
export function planLab(repo, service, port) {
  if (service === undefined || port === null)
    throw new CliError(
      '--plan needs the app\'s service name in the lab file and the port it listens on, e.g. '
        + '`kovo lab boot --plan --service web --port 3000 --json`.',
      { exitCode: 8 },
    )
  if (!COMPOSE_SERVICE.test(service))
    throw new CliError('--service must be a Compose service name (letters, digits, ".", "_" and "-").', { exitCode: 8 })
  return { kind: 'plan', service, port, origin: entryOrigin(labAlias(labProjectName(repo), service), port) }
}
