// Does all of a lab run? Docker starts an app with a restart policy again after a restart of the computer, and leaves what Kovo added to
// its lab off: the network gate, the mail catcher, the stand-ins, Supabase, Firebase. The app then answers, but reaches none of
// them, so a scan would test a broken app. `labRunning` asks Docker once, for the liveness check of setup and status (`lab-restore.mjs`)
// and for the proof they record (`live-proof.mjs`). The stop script of Kovo's Docker knows the same containers
// (`runtime/linux-lab-shutdown.mjs`).
import { EGRESS_SERVICE, readOverride, TRUST_SERVICE } from './lab-egress.mjs'
import { SEED_HASH_LABEL } from './lab-emulate.mjs'
import { LAB_EXT_SERVICE } from './lab-ext.mjs'
import { FIREBASE_SERVICE, FIRESTORE_EMULATOR_SERVICE, FIRESTORE_SERVICE } from './lab-firebase-names.mjs'
import { lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { SERVICES } from './lab-supabase-names.mjs'

/**
 * What Kovo puts into every lab: its network gate, its mail catcher and sign-in provider, and what hands out the certificates. A
 * function, like the others here: modules that this one imports may import it too.
 * @param {string} name a service's
 */
export const isInEveryLab = name =>
  [EGRESS_SERVICE, LAB_EXT_SERVICE, TRUST_SERVICE].includes(name)

/**
 * What Kovo runs in a lab only because `.kovo/lab.json` asks for it, in place of a vendor the app uses: Firebase, Supabase.
 * @param {string} name a service's
 */
export const isVendorCopy = name =>
  [FIREBASE_SERVICE, FIRESTORE_SERVICE, FIRESTORE_EMULATOR_SERVICE].includes(name) || SERVICES.some(service => service.name === name)

/**
 * The names of the services that only Kovo adds and that run as long as the lab does, each after those it needs. The rest of what it
 * adds runs once and ends. No lab file may use these names (`egressViolations`).
 */
export const helperNames = () => [
  EGRESS_SERVICE,
  LAB_EXT_SERVICE,
  FIREBASE_SERVICE,
  FIRESTORE_SERVICE,
  FIRESTORE_EMULATOR_SERVICE,
  ...SERVICES.filter(({ oneShot }) => !oneShot).map(({ name }) => name),
]

/**
 * What Kovo added to a lab, or runs in it, that has to run as long as the app does. The lab file names the stand-ins for outside
 * services, so they are known by Kovo's label on them.
 * @param {string} override as the lab's last start recorded it @returns {string[]}
 */
export function labHelpers(override) {
  const services = readOverride(override).services ?? {}
  const own = helperNames().filter(name => Object.hasOwn(services, name))
  return [
    ...own,
    ...Object.keys(services).filter(
      name => services[name]?.labels?.[SEED_HASH_LABEL] !== undefined,
    ),
  ]
}

/**
 * @typedef {{ kind: 'whole', ids: string[] } | { kind: 'part_off', off: string[] } | { kind: 'app_off', service: string }
 *   | { kind: 'unknown', reason: string }} LabRunning `whole`: the app and every helper of Kovo's run, `ids`: all that runs of the
 *   lab; `part_off`: the app runs, and these helpers do not; `unknown`: Docker did not say
 */

/**
 * @param {Pick<import('./lab-network.mjs').LabEngine, 'docker'>} engine @param {string} project
 * @param {import('./lab-record.mjs').LabRestoreSpec | null} restore null: an older Kovo did not record what the lab is made of, so
 *   only what runs is known
 * @returns {Promise<LabRunning>}
 */
export async function labRunning(engine, project, restore) {
  const format = `{{.ID}} {{.Label "${SERVICE_LABEL}"}}`
  const listed = await engine.docker([
    'ps',
    '--filter',
    `label=${PROJECT_LABEL}=${project}`,
    '--format',
    format,
  ])
  if (listed.code !== 0) return { kind: 'unknown', reason: lastLine(listed) }
  const rows = listed.stdout
    .split(/\r?\n/)
    .filter(line => line.trim() !== '')
    .map(line => line.trim().split(' '))
  const running = new Set(rows.map(([, service]) => service))
  if (restore !== null) {
    if (!running.has(restore.service)) return { kind: 'app_off', service: restore.service }
    const off = labHelpers(restore.override).filter(name => !running.has(name))
    if (off.length > 0) return { kind: 'part_off', off }
  }
  return { kind: 'whole', ids: rows.map(([id]) => id) }
}
