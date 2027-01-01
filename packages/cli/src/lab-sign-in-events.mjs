// What a boot says of the events a sign-in service of the lab sent the app about the accounts of `.kovo/lab.json`. The service sends them
// itself (`assets/lab-sign-in/events.mjs`); a boot asks for them once the app answers, waits until each is taken or given up, and warns of
// those the app did not take: it may not know these accounts.
import { deliveryLine } from '../assets/lab-sign-in/events.mjs'
import { redactText } from './fix-prompt.mjs'
import { EGRESS_SERVICE, GATE_PORT, LAB_CA_PATH } from './lab-egress.mjs'
import { LAB_PROBE_ATTEMPT_TIMEOUT_MS, LAB_PROBE_PAUSE_MS, lastLine, serviceContainer } from './lab-network.mjs'
import { labSecretsToHide } from './lab-repo-config.mjs'
import { labSecretScrub } from './lab-secret-scrub.mjs'
import { eventsCommand } from './lab-sign-in-services.mjs'
import { kovoCommand } from './user-command.mjs'

/** @typedef {import('./lab-news.mjs').FoundAgain<'sign_in_events_not_taken'>} EventsWarning */

/**
 * @param {{ now: () => number, platform: string }} ctx @param {import('./lab-network.mjs').LabEngine} engine
 * @param {import('./lab-sign-in-services.mjs').ServiceOn} service @param {{ project: string, repo: string, deadline: number }} lab
 * @returns {Promise<EventsWarning[]>} none when the app took all of them, or wants none
 */
export async function eventsNotTaken(ctx, engine, { entry, on }, { project, repo, deadline }) {
  const receiver = entry.events(on)
  if (receiver === null) return []
  const { label, service } = entry
  const logs = kovoCommand(['lab', 'logs', service, '--json'], ctx)
  const hide = labSecretScrub(labSecretsToHide(repo))
  const warn = (/** @type {string} */ message) =>
    [{ code: /** @type {const} */ ('sign_in_events_not_taken'), message: redactText(hide(message)) }]
  const unread = (/** @type {string} */ why) =>
    warn(`Kovo could not see whether the app took the events of the lab's ${label} service about its accounts: ${why}. ` +
      `\`${logs}\` shows each event and the app's answer.`)
  const container = await serviceContainer(engine, project, service)
  if (container.kind === 'failed') return unread(container.reason)
  const input = {
    gate: { host: EGRESS_SERVICE, port: GATE_PORT }, caFile: LAB_CA_PATH, timeoutMs: LAB_PROBE_ATTEMPT_TIMEOUT_MS,
    waitMs: Math.max(0, deadline - ctx.now()), pauseMs: LAB_PROBE_PAUSE_MS,
  }
  const res = await engine.docker(['exec', '-i', container.id, ...eventsCommand(entry)], { input: Buffer.from(JSON.stringify(input)) })
  if (res.code !== 0) return unread(lastLine(res))
  /** @type {import('../assets/lab-workos/events.mjs').Told} */
  let told
  try {
    told = JSON.parse(res.stdout)
  } catch {
    return unread('the service printed no result')
  }
  if (told.kind === 'failed') return unread(`the service ${told.said}`)
  const { deliveries } = told
  const missing = deliveries.filter(({ state }) => state !== 'delivered')
  if (missing.length === 0) return []
  const all = deliveries.length === 1 ? 'the event' : `${missing.length} of the ${deliveries.length} events`
  return warn(
    `The app did not take ${all} that the lab's ${label} service sent it about the accounts of .kovo/lab.json, so it may not know them: ` +
      `${[...new Set(missing.map(deliveryLine))].join('. ')}. Common causes: ${receiver.url} is not the address (port and path) of the ` +
      `app's webhook handler; the app checks with another secret than ${receiver.secretEnv} (the lab file has to pass that variable to ` +
      'the app under the name its code reads); or the handler itself fails, which the logs of the app show. ' +
      `\`${logs}\` shows each try. Fix the cause, then boot again: Kovo then sends these events once more.`,
  )
}
