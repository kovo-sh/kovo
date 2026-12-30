// Kovo tells the app what it does in Clerk. Many apps keep a users table of their own, and one of who belongs to which team, and fill
// them from Clerk's signed events, and Clerk cannot reach into a lab. So when `kovo persona add --create-in-clerk` made a user, or gave
// it a new password, made an organization, or made the user a member of one, Kovo sends the events itself, in that order: to
// `vendors.clerk.webhookUrl` of `.kovo/lab.json`, which is a service of the lab, from Kovo's own container in the lab (`kovo-ext`). They
// never go to Clerk or out of the lab, whoever's Clerk instance the lab runs on.
//
//   content    `data` is what Clerk's Backend API answers about the object (the same `User`, `Organization` or `OrganizationMembership`
//              that Clerk's own events carry), and `instance_id` what it says of its instance. Kovo makes up no field:
//              `event_attributes`, which tells of the browser that made the change, is left out, because there was none.
//   signature  Standard Webhooks with Svix's header names, as Clerk signs: `svix-signature: v1,<base64 of HMAC-SHA256>` over
//              `<svix-id>.<svix-timestamp>.<body>`, keyed with the bytes that the secret holds in base64 after `whsec_`. It is made
//              here, at the time of the lab's engine: an app refuses a time more than five minutes off, and the clock of a sandbox can
//              differ from this computer's. The secret stays on this computer and in `.kovo/.env`, where the app gets it from.
import { createHmac, randomUUID } from 'node:crypto'
import { answerExcerpt, DELIVERY } from '../assets/emulate-compat/stripe/webhooks.mjs'
import { redactText } from './fix-prompt.mjs'
import { clerkBackend, clerkNotDone, clerkUses, labFileClerk } from './lab-clerk.mjs'
import { labProjectName } from './lab-engine.mjs'
import { LAB_EXT_SERVICE } from './lab-ext.mjs'
import { serviceContainer } from './lab-network.mjs'
import { readLabRecord, readUntoldUsers, writeUntoldUsers } from './lab-record.mjs'
import { labSecretsToHide, readLabSecrets } from './lab-repo-config.mjs'
import { labSecretScrub } from './lab-secret-scrub.mjs'
import { engineTime } from './lab-start-logs.mjs'
import { webhookAddress } from './lab-vendor-catalog.mjs'
import { deliveryLine, requestInLab } from './lab-webhook-delivery.mjs'
import { madeInClerk, storedAdd } from './persona-add-again.mjs'
import { personaViews } from './persona-scan.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {'user.created' | 'user.updated' | 'organization.created' | 'organizationMembership.created'
 *   | 'organizationMembership.updated'} ClerkEventType
 * @typedef {{ type: ClerkEventType, what: string, path: string, pick: (body: any) => unknown }} ClerkEvent an event about one object of
 *   Clerk: `path` asks its Backend API for it, `pick` takes it out of the answer, and `what` names it
 * @typedef {{ kind: 'on', url: string, service: string, secretEnv: string, secret: string }} ClerkWebhook `service`: the lab's
 *   service that `url` names; `secretEnv`: the variable of `.kovo/.env` that holds `secret`
 * @typedef {{ webhooks: { state: 'delivered' | 'failed', endpoints: 1, deliveries: import('./lab-webhook-delivery.mjs').Delivery[] },
 *   said: string }} ClerkEventReport `webhooks`: as `kovo persona subscribe` has it, `failed` when the app lacks one of the events, and
 *   without a delivery for one that was not sent; `said`: what the message adds, with a space before it
 * @typedef {{ kind: 'sent', delivery: import('./lab-webhook-delivery.mjs').Delivery }
 *   | { kind: 'not_sent', type: ClerkEventType, why: string }} SentEvent
 * @typedef {{ code: 'clerk_users_not_in_app', message: string }} ForgottenUsersWarning
 */

const SECRET_PREFIX = 'whsec_'

/**
 * Where a lab that runs Clerk in test mode wants its events, and what signs them. Asked before a user is made, so a setting that is
 * wrong leaves nothing behind. @param {string} repo @returns {{ kind: 'off' } | ClerkWebhook}
 */
export function clerkWebhook(repo) {
  const { webhookUrl = null, webhookSecretEnv = null } = labFileClerk(repo) ?? {}
  if (webhookUrl === null) return { kind: 'off' }
  const refuse = (/** @type {string} */ why) => new CliError(`${why} No account was added or changed.`, { hint: 'kovo lab boot --json' })
  const address = webhookAddress(webhookUrl)
  if (address.kind === 'invalid') throw refuse(`.kovo/lab.json vendors.clerk.webhookUrl ${address.why}. Fix it, then boot the lab.`)
  const secret = readLabSecrets(repo).find(({ name }) => name === webhookSecretEnv)
  if (secret === undefined) {
    throw refuse('Kovo has no secret yet to sign the events for `webhookUrl` of vendors.clerk with. Name the variable the app reads in '
      + '`webhookSecretEnv` there; the next boot makes the secret.')
  }
  return { kind: 'on', url: webhookUrl, service: address.service, secretEnv: secret.name, secret: secret.value }
}

/**
 * Why a lab cannot get Clerk's events where its lab file wants them, or null. @param {string} repo
 * @param {import('./lab-vendor-advice.mjs').VendorReport[]} vendors @param {{ services: Record<string, unknown> }} model
 */
export function clerkWebhookProblem(repo, vendors, model) {
  const url = labFileClerk(repo)?.webhookUrl ?? null
  if (url === null || !vendors.some(v => v.vendor === 'clerk' && v.use === 'test')) return null
  const address = webhookAddress(url)
  if (address.kind === 'service' && Object.hasOwn(model.services, address.service)) return null
  const why = address.kind === 'invalid' ? address.why : `names ${address.service}, which is no service of the lab file`
  return `.kovo/lab.json vendors.clerk.webhookUrl ${why}. Kovo sends Clerk's events only to a service of the lab: `
    + `${Object.keys(model.services).sort().join(', ')}. Fix it, then retry.`
}

/** The headers of a signed event. @param {string} secret @param {string} id @param {number} at unix seconds @param {string} body */
function signedHeaders(secret, id, at, body) {
  const key = Buffer.from(secret.startsWith(SECRET_PREFIX) ? secret.slice(SECRET_PREFIX.length) : secret, 'base64')
  const signature = createHmac('sha256', key).update(`${id}.${at}.${body}`).digest('base64')
  return { 'content-type': 'application/json', 'svix-id': id, 'svix-timestamp': String(at), 'svix-signature': `v1,${signature}` }
}

/**
 * Hides the lab's secrets in what the app answered. @param {string} repo @param {string} clerkKey @param {string} secret
 * @returns {(text: string) => string}
 */
function scrubFor(repo, clerkKey, secret) {
  const parts = [
    ...labSecretsToHide(repo),
    { name: 'Clerk secret key', value: clerkKey },
    // An app may print the key without its prefix.
    { name: 'webhook secret', value: secret.replace(SECRET_PREFIX, '') },
  ]
  const hide = labSecretScrub(parts.map(part => ({ ...part, from: 'the lab' })), ({ name }) => `[${name}]`)
  return text => redactText(hide(text))
}

/** @param {'user.created' | 'user.updated'} type @param {string} userId @returns {ClerkEvent} */
export const userEvent = (type, userId) =>
  ({ type, what: 'the user', path: `/v1/users/${encodeURIComponent(userId)}`, pick: body => body })

/** @param {string} id @returns {ClerkEvent} */
export const organizationEvent = id =>
  ({ type: 'organization.created', what: 'the organization', path: `/v1/organizations/${encodeURIComponent(id)}`, pick: body => body })

/**
 * @param {'organizationMembership.created' | 'organizationMembership.updated'} type @param {string} organizationId
 * @param {string} userId @returns {ClerkEvent}
 */
export const membershipEvent = (type, organizationId, userId) => ({
  type, what: 'the membership', pick: body => body?.data?.[0],
  path: `/v1/organizations/${encodeURIComponent(organizationId)}/memberships?${new URLSearchParams({ user_id: userId })}`,
})

/**
 * Send the app events about objects of Clerk, one after another, each with what Clerk says of its object now. One that the app refuses
 * stops none of the others. The account is there whatever comes of them, so nothing here throws it away.
 * @param {{ now: () => number }} ctx @param {{ fetch: import('./lab-clerk.mjs').ClerkFetch,
 *   engine: import('./lab-network.mjs').LabEngine, lab: import('./project-resolve.mjs').ProjectLab, secretKey: string,
 *   hook: ClerkWebhook }} via @param {readonly ClerkEvent[]} events in Clerk's own order
 * @returns {Promise<ClerkEventReport>}
 */
export async function sendClerkEvents(ctx, { fetch, engine, lab, secretKey, hook }, events) {
  const clerk = clerkBackend(fetch, secretKey)
  const instance = await clerk('GET', '/v1/instance')
  const instanceId = instance.kind === 'answer' && typeof instance.body?.id === 'string' ? instance.body.id : null
  const app = await serviceContainer(engine, lab.name, hook.service)
  const kovo = app.kind === 'failed' ? app : await serviceContainer(engine, lab.name, LAB_EXT_SERVICE)
  const scrub = scrubFor(lab.repo, secretKey, hook.secret)

  /** @param {ClerkEvent} event @returns {Promise<SentEvent>} */
  const send = async ({ type, what, path, pick }) => {
    const notSent = (/** @type {string} */ why) => ({ kind: /** @type {const} */ ('not_sent'), type, why })
    if (kovo.kind === 'failed') return notSent(`the lab does not run (${kovo.reason}). Boot it with \`kovo lab boot --json\``)
    const asked = await clerk('GET', path)
    if (asked.kind === 'failed') {
      const { reason, check } = clerkNotDone(`to say what it has of ${what}`, asked)
      return notSent(check === null ? reason : `${reason}. ${check}`)
    }
    const data = pick(asked.body)
    if (data === undefined || data === null) return notSent(`Clerk does not have ${what} any more`)
    const time = await engineTime(engine)
    const timestamp = time === null ? ctx.now() : Date.parse(time)
    const body = JSON.stringify({ data, object: 'event', type, timestamp, ...(instanceId === null ? {} : { instance_id: instanceId }) })
    const id = `msg_${randomUUID().replaceAll('-', '')}`
    const answer = await requestInLab(engine, kovo.id, {
      url: hook.url, method: 'POST', headers: signedHeaders(hook.secret, id, Math.floor(timestamp / 1000), body), body,
      timeoutMs: DELIVERY.timeoutMs,
    })
    const taken = answer.kind === 'http' && answer.status >= 200 && answer.status < 300
    return {
      kind: 'sent',
      delivery: { event: id, type, url: hook.url, state: taken ? 'delivered' : 'failed', attempts: 1, answer: shown(answer, scrub) },
    }
  }
  /** @type {SentEvent[]} */
  const sent = []
  for (const event of events) sent.push(await send(event))
  return eventReport(sent, hook, instanceId)
}

/** @param {readonly SentEvent[]} sent @param {ClerkWebhook} hook @param {string | null} instanceId @returns {ClerkEventReport} */
function eventReport(sent, hook, instanceId) {
  const deliveries = sent.flatMap(event => (event.kind === 'sent' ? [event.delivery] : []))
  const notSent = sent.flatMap(event => (event.kind === 'not_sent' ? [event] : []))
  const taken = deliveries.filter(({ state }) => state === 'delivered')
  const refused = deliveries.filter(({ state }) => state !== 'delivered')
  const why = [...new Set(notSent.map(event => event.why))]
  const said = [
    ...(taken.length === 0 ? [] : [takenText(taken)]),
    ...(refused.length === 0 ? [] : [refusedText(refused, sent.length, hook)]),
    ...why.map(reason => ' The account itself stays, but Kovo did not tell the app about it '
      + `(${typesText(notSent.filter(event => event.why === reason))}): ${reason}.`),
    ...(taken.length === 0 || refused.length + notSent.length > 0 ? [] : [laterText(taken)]),
    ...(instanceId !== null || deliveries.length === 0 ? [] : [' Clerk did not say the id of its instance, so '
      + `${deliveries.length === 1 ? 'the event has' : 'the events have'} no \`instance_id\`.`]),
  ].join('')
  const failed = refused.length + notSent.length > 0
  return { webhooks: { state: failed ? 'failed' : 'delivered', endpoints: 1, deliveries }, said }
}

/** @param {readonly { type: string }[]} events */
const typesText = events => listed(events.map(({ type }) => `\`${type}\``))
/** @param {readonly string[]} parts */
const listed = parts => (parts.length < 2 ? parts.join('') : `${parts.slice(0, -1).join(', ')} and ${parts.at(-1)}`)
/** @param {readonly { type: string }[]} events @param {string} type */
const has = (events, type) => events.some(event => event.type === type)
/** @param {readonly { type: string }[]} events */
const aboutTeams = events => events.some(({ type }) => type.startsWith('organization'))

/** @param {import('./lab-webhook-delivery.mjs').LabAnswer} answer @param {(text: string) => string} scrub */
function shown(answer, scrub) {
  if (answer.kind === 'error') return { ...answer, reason: scrub(answer.reason) }
  const body = scrub(answer.body)
  return { ...answer, body: answerExcerpt(body), bodyChars: body.length }
}

/** @param {readonly import('./lab-webhook-delivery.mjs').Delivery[]} taken */
function takenText(taken) {
  const statuses = [...new Set(taken.map(({ answer }) => (answer.kind === 'http' ? answer.status : '')))].join(' and ')
  const [it, knows] = [taken.length === 1 ? 'it' : 'them', aboutTeams(taken) ? 'the user and its organization' : 'the user']
  return ` Kovo told the app about it (${typesText(taken)} to ${taken[0].url}), and the app answered HTTP ${statuses}. `
    + `That only says that the app took ${it}: check that the app now knows ${knows}.`
}

/** What the app may lack although it took everything: what Clerk had before. @param {readonly { type: string }[]} taken */
function laterText(taken) {
  const again = 'run the same command again: it sends'
  if (!has(taken, 'user.created')) {
    return ` Clerk had this user before. If the app does not have it (its data was made anew, say), ${again} \`user.created\`.`
  }
  return has(taken, 'organizationMembership.created') && !has(taken, 'organization.created')
    ? ` Clerk had this organization before. If the app does not have it, ${again} \`organization.created\` too.` : ''
}

/**
 * @param {readonly import('./lab-webhook-delivery.mjs').Delivery[]} refused @param {number} all how many events there were
 * @param {ClerkWebhook} hook
 */
const refusedText = (refused, all, { url, secretEnv }) =>
  ` The account itself stays, but the app did not take ${all === 1 ? 'the event' : `${refused.length} of the ${all} events`} Kovo sent it. `
    + `${refused.map(deliveryLine).join('. ')}. Common causes: ${url} `
    + `is not the address (port and path) of the app's Clerk webhook handler, the app checks with another secret than ${secretEnv} (the `
    + 'lab file has to pass that variable to the app under the name its code reads), or the app wants a field that the event lacks '
    + '(such as `event_attributes`).'
    + (aboutTeams(refused) ? ' If the app has no use for events about organizations, that it refuses them does no harm.' : '')

/**
 * The accounts made in Clerk that the app has not been told of, as the project has them now.
 * @param {any} detail `projectData()` of the project @param {import('./lab-record.mjs').UntoldUsers} untold
 */
function untoldAccounts(detail, untold) {
  const stored = new Map((detail?.personas ?? []).map((/** @type {any} */ p) => [p?.id, p?.loginConfig]))
  return personaViews(detail).filter(p => p.signInWith === 'email').map(persona => ({ persona, login: stored.get(persona.id) }))
    .filter(({ persona, login }) => madeInClerk(login) && (untold.kind === 'all' || (untold.kind === 'personas' && untold.ids.includes(persona.id))))
}

/** @param {string[]} ids @returns {import('./lab-record.mjs').UntoldUsers} */
const untoldOf = ids => (ids.length === 0 ? { kind: 'none' } : { kind: 'personas', ids })

/**
 * Call it just before a boot makes the first container or volume of the lab. On new data the app knows none of the accounts Kovo has
 * (after `kovo lab down`, say). That is written down at once: however this boot ends, the next one finds what it made and takes the
 * data for old. Only a lab that runs Clerk in test mode has such accounts; whether it wants the events may still be added to the lab file
 * before the next boot.
 * @param {string} home @param {string} lab its compose project @param {string} repo
 * @param {{ volumes: import('./lab-boot-diagnostics.mjs').LabVolumes, before: import('./lab-boot-diagnostics.mjs').ContainerStops }} there
 *   what there is of the lab before this start
 * @returns {boolean} whether the data is new
 */
export function noteNewData(home, lab, repo, { volumes, before }) {
  const isNew = volumes.kind === 'known' && volumes.names.length === 0 && before.kind === 'known' && before.rows.length === 0
  if (isNew && labFileClerk(repo)?.use === 'test') writeUntoldUsers(home, lab, { kind: 'all' })
  return isNew
}

/**
 * What a boot finds of the accounts Kovo has: which of them the app still lacks.
 * @param {{ platform: string }} ctx @param {import('./lab-engine.mjs').LabRpc} rpc
 * @param {{ repo: string, projectId: string, isNew: boolean, recorded: import('./lab-record.mjs').UntoldUsers }} lab
 *   `isNew`: as {@link noteNewData} said; `recorded`: what the record has now
 * @returns {Promise<{ untold: import('./lab-record.mjs').UntoldUsers, warnings: ForgottenUsersWarning[] }>} `untold`: for the record
 */
export async function forgottenClerkUsers(ctx, rpc, { repo, projectId, isNew, recorded }) {
  if (isNew && !tellsApp(repo)) return { untold: { kind: 'none' }, warnings: [] }
  return stillForgotten(ctx, rpc, { repo, projectId, untold: recorded, data: isNew ? 'is new' : 'was made anew at an earlier boot' })
}

/** Whether the lab runs Clerk in test mode and wants its events. @param {string} repo */
function tellsApp(repo) {
  const clerk = labFileClerk(repo)
  return clerk?.use === 'test' && (clerk.webhookUrl ?? null) !== null
}

/**
 * @param {{ platform: string }} ctx @param {import('./lab-engine.mjs').LabRpc} rpc
 * @param {{ repo: string, projectId: string, untold: import('./lab-record.mjs').UntoldUsers, data: string }} lab `data`: what is to be
 *   said of the lab's data
 * @returns {ReturnType<typeof forgottenClerkUsers>}
 */
async function stillForgotten(ctx, rpc, { repo, projectId, untold, data }) {
  if (untold.kind === 'none' || !tellsApp(repo)) return { untold, warnings: [] }
  const warn = (/** @type {string} */ message) => [{ code: /** @type {const} */ ('clerk_users_not_in_app'), message }]
  let detail
  try {
    detail = await rpc('projectData', { projectId })
  } catch (error) {
    return { untold, warnings: warn(`The lab's data ${data}, and Kovo could not read which accounts the project has `
      + `(${redactText(String(error))}). For each one made with \`--create-in-clerk\`, run the same \`kovo persona add\` command again: `
      + 'it tells the app about the user.') }
  }
  const accounts = untoldAccounts(detail, untold)
  const left = untoldOf(accounts.map(({ persona }) => persona.id))
  if (accounts.length === 0) return { untold: left, warnings: [] }
  const commands = accounts.map(account =>
    `\`${kovoCommand([...storedAdd(account, projectId, account.persona.tenantRef ?? undefined), '--create-in-clerk', '--json'], ctx)}\``)
  const one = accounts.length === 1
  const sends = clerkUses(repo).includes('organizations')
    ? '`user.created`, and `organization.created` and `organizationMembership.created` when it is in an organization' : '`user.created`'
  return { untold: left, warnings: warn(
    `The lab's data ${data}, so unless its seed adds them, the app has no user for ${accounts.map(a => a.persona.handle).join(', ')}, `
    + `although Kovo still has ${one ? 'this account' : 'these accounts'}. To tell the app again, run ${commands.join(' and ')}. `
    + `${one ? 'It' : 'Each'} leaves the account as it is and sends the app ${sends}.`) }
}

/**
 * The same for a lab that no boot looks at now: which users its app still lacks.
 * @param {{ platform: string }} ctx @param {string} home @param {string} repo @param {import('./lab-engine.mjs').LabRpc} rpc
 * @returns {Promise<ForgottenUsersWarning[]>}
 */
export async function forgottenUsersNow(ctx, home, repo, rpc) {
  const record = readLabRecord(home, labProjectName(repo))
  if (record === null) return []
  const { projectId, untoldUsers: untold } = record
  return (await stillForgotten(ctx, rpc, { repo, projectId, untold, data: 'was made anew at an earlier boot' })).warnings
}

/**
 * Write down that the app knows an account again, once it took `user.created` for it. An `user.updated` does not count: an app may
 * ignore it for a user it does not have.
 * @param {string} home @param {string} lab its compose project @param {any} detail `projectData()` of the project
 * @param {string} personaId @param {ClerkEventReport} told
 */
export function recordToldUser(home, lab, detail, personaId, { webhooks }) {
  if (!webhooks.deliveries.some(({ type, state }) => type === 'user.created' && state === 'delivered')) return
  const untold = readUntoldUsers(home, lab)
  if (untold.kind === 'none') return
  const ids = untoldAccounts(detail, untold).map(({ persona }) => persona.id).filter(id => id !== personaId)
  writeUntoldUsers(home, lab, untoldOf(ids))
}

/** @param {{ code: string }} warning */
const isForgottenUsers = ({ code }) => code === 'clerk_users_not_in_app'

/**
 * What the ready message says of {@link forgottenClerkUsers}, with a space before it.
 * @param {{ warnings?: { code: string, message: string }[] }} result
 */
export const forgottenUsersNote = ({ warnings }) => (warnings ?? []).filter(isForgottenUsers).map(({ message }) => ` ${message}`).join('')

/**
 * A boot's warnings without that one, for a later answer about the same lab, which asks again ({@link forgottenUsersNow}): the app may
 * know the users by then. A result without any has none.
 * @template {{ code: string }} W @param {W[] | undefined} warnings @returns {W[]}
 */
export const withoutForgottenUsers = warnings => (warnings ?? []).filter(warning => !isForgottenUsers(warning))
