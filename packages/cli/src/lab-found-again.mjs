// @ts-check
// What every start of a lab looks for itself: how things are (`FoundAgain` in `lab-news.mjs`). A warning of that kind is not passed on when
// nobody read it, so a start that did not look would leave the user without it for good. A lab starts in two ways, `kovo lab boot` and the
// restore, which also brings it back after `kovo down` and after a restart of the computer. Both call the same functions here:
//
//   foundInFiles      before anything starts: what the app's repo says by itself
//   foundRunning      once the app answers: what the lab, Kovo's server and Clerk say
//   wrongNamesInLogs  what the containers have logged since this start
//
// Apart from these:
//
//   events     that a sign-in service sent the app (`lab-sign-in-events.mjs`): both starts ask for them
//   users      that the app lacks: every answer of setup looks for them (`forgottenUsersNow` in `lab-clerk-events.mjs`)
//   Firestore  only a boot saves its data by itself, for what the seed wrote. A later start finds what became of a save that failed: it says
//              which data is missing (`firestoreEmptied` in `lab-firestore.mjs`)
import { redactText } from './fix-prompt.mjs'
import { addNamedAddresses } from './lab-address.mjs'
import { tellClerkOrigin } from './lab-clerk.mjs'
import { firestoreGateway } from './lab-firestore.mjs'
import { gatewayWarnings } from './lab-gateway-accounts.mjs'
import { signInWarnings } from './lab-idp.mjs'
import { oldBetterAuthWarnings } from './lab-installed-library.mjs'
import { unusedOwnNames } from './lab-own-names.mjs'
import { committedVendorKeyWarnings, withoutOverriddenVendorKeys } from './lab-repo-config.mjs'
import { serviceWarnings } from './lab-sign-in-services.mjs'
import { logsOfStart } from './lab-start-logs.mjs'
import { supabaseGateway } from './lab-supabase.mjs'
import { wrongNames, wrongNamesText } from './lab-wrong-names.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-news.mjs').FoundAgain<'lab_not_looked_at'>} NotLookedWarning a look that did not work: the lab runs all the same
 * @typedef {ReturnType<typeof import('./lab-firebase.mjs').labFirestore>} LabFirestore
 * @typedef {{ oldGateway: import('./lab-register.mjs').OldGateway, taken: import('./lab-register.mjs').GatewayTaken }} GatewayStand
 */

/**
 * A project has one gateway, and Supabase's comes first.
 * @param {string} repo @param {Parameters<typeof supabaseGateway>[1]} supabase @param {LabFirestore} firestore
 * @param {(name: string) => string} hostOf @returns {import('./lab-register.mjs').LabGateway}
 */
export const gatewayOf = (repo, supabase, firestore, hostOf) =>
  (supabase.kind === 'off' && firestore.kind === 'on' ? firestoreGateway(firestore.projectId, hostOf) : supabaseGateway(repo, supabase))

/** @param {string} what @param {unknown} reason @returns {NotLookedWarning} */
const notLooked = (what, reason) =>
  ({ code: 'lab_not_looked_at', message: `Kovo could not check ${what} at this start of the lab: ${redactText(String(reason))}` })

/**
 * @param {import('./lab-repo-copy.mjs').GitRunner} git
 * @param {{ repo: string, model: any, names: Record<string, string>, signIn: Parameters<typeof signInWarnings>[0],
 *   signInServices: import('./lab-sign-in-services.mjs').ServiceOn[], form: import('./lab-engine.mjs').AddressForm }} lab
 *   `model`: the lab file as compose reads it; `names`: Kovo's own values for it (`lab-own-names.mjs`)
 */
export async function foundInFiles(git, { repo, model, names, signIn, signInServices, form }) {
  const keys = await committedVendorKeyWarnings(repo, git)
  return [
    ...(keys.kind === 'failed'
      ? [notLooked('whether a committed env file of the app has a live key', keys.reason)]
      : withoutOverriddenVendorKeys(keys.warnings, model)),
    ...signInWarnings(signIn), ...serviceWarnings(signInServices, form),
    ...(await oldBetterAuthWarnings(repo, git)), ...unusedOwnNames(repo, names),
  ]
}

/**
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string }} ctx @param {LabEngine} engine
 * @param {{ rpc: import('./lab-register.mjs').LabRpc, fetch: typeof globalThis.fetch }} ports
 * @param {{ home: string, kovoId: string, projectId: string, repo: string, clerk: import('./lab-clerk.mjs').LabClerk,
 *   lent: Parameters<typeof addNamedAddresses>[4], gateway: import('./lab-register.mjs').LabGateway, stand: () => Promise<GatewayStand> }} lab `lent`: the lab with its entry;
 *   `stand`: what the project has of the gateway
 */
export async function foundRunning(ctx, engine, { rpc, fetch }, lab) {
  const { home, kovoId, projectId, repo, clerk, lent, gateway, stand } = lab
  const { origin } = lent.entry
  const addressed = await addNamedAddresses(ctx, engine, rpc, { home, kovoId, projectId, repo }, lent)
  const ofGateway = async () => {
    try {
      return await gatewayWarnings(ctx, rpc, { repo, projectId, origin, gateway, ...(await stand()) })
    } catch (error) {
      return [notLooked("whether a scan can ask the lab's gateway as each account", /** @type {any} */ (error)?.message ?? error)]
    }
  }
  return [...addressed, ...(await ofGateway()), ...(await tellClerkOrigin(fetch, clerk, origin))]
}

/**
 * The sentence about secure names between containers, or ''.
 * @param {LabEngine} engine
 * @param {{ project: string, boot: Parameters<typeof logsOfStart>[1], lab: Parameters<typeof logsOfStart>[2], own: string[],
 *   all: string[] }} start `own`: the services of the lab file, whose logs are read; `all`: with those that Kovo adds
 */
export async function wrongNamesInLogs(engine, { project, boot, lab, own, all }) {
  const tailOf = await logsOfStart(engine, boot, lab)
  const logs = await Promise.all(own.map(async service => ({ service, lines: await tailOf(service) })))
  return wrongNamesText(wrongNames(project, all, logs))
}

/** @param {string} text of {@link wrongNamesInLogs} @returns {import('./lab-wrong-names.mjs').WrongNameWarning[]} */
export const wrongNameWarnings = text => (text === '' ? [] : [{ code: 'secure_name_between_containers', message: text }])
