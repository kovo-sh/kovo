// `kovo lab boot --plan`: the address Kovo will open the lab at, known before the first boot. It is a pure function of
// the repo folder, the entry service + port and `secureAddress` in `.kovo/lab.json`, derived by the same helpers the boot uses, so it
// needs no engine and no lab file. The caller saves the choice (`saveLabEntry`), as a boot with these flags does.
import { labProjectName } from './lab-engine.mjs'
import { labOrigin, labSupabaseUrl } from './lab-own-names.mjs'
import { readAddressForm } from './lab-repo-config.mjs'
import { CliError } from './util.mjs'

/** The service names Compose accepts. */
const COMPOSE_SERVICE = /^[A-Za-z0-9._-]+$/

/**
 * @typedef {{ kind: 'plan', service: string, port: number, origin: string, supabase: { url: string } }} LabPlan
 *   `origin`: what the boot reports as `data.origin` when it tests this service and port; `supabase.url`: where the lab's
 *   Supabase answers when `.kovo/lab.json` turns it on (`lab-supabase.mjs`), for the app's browser and server code alike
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
  const address = readAddressForm(repo)
  if (address.kind === 'invalid') throw new CliError(address.reason, { exitCode: 8 })
  const naming = { project: labProjectName(repo), form: address.form }
  return { kind: 'plan', service, port, origin: labOrigin(naming, { service, port }), supabase: { url: labSupabaseUrl(naming) } }
}
