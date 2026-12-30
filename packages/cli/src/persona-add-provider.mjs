// The lab's sign-in provider for `kovo persona add`: its Clerk (and the user `--create-in-clerk` makes there), and whether
// a login account signs in through the provider or with what the app mails it.
import { randomUUID } from 'node:crypto'
import { clerkNotDone, clerkTestAddress, createClerkUser, findClerkUser, personaClerk } from './lab-clerk.mjs'
import { clerkWebhook, sendClerkUserEvent } from './lab-clerk-events.mjs'
import { joinAsExistingUser, joinOrganization, membershipNote } from './lab-clerk-organizations.mjs'
import { labEngine } from './lab-engine.mjs'
import { MAIL_SIGN_INS, readLabMailAccounts, readLabSignIn } from './lab-idp.mjs'
import { sameAdd } from './persona-add-input.mjs'
import { personaLab } from './persona-context.mjs'
import { emailAccountKey } from './persona-scan.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./persona-context.mjs').PersonaProject} PersonaProject
 * @typedef {import('./persona-add-input.mjs').SecretIo} SecretIo
 * @typedef {Extract<import('./lab-clerk.mjs').PersonaClerk, { kind: 'clerk' }>} ClerkOfLab
 * @typedef {(userId: string, type: import('./lab-clerk-events.mjs').ClerkUserEvent) =>
 *   Promise<import('./lab-clerk-events.mjs').ClerkEventReport>} ClerkUserTeller sends the lab's app one event about a user of Clerk
 */

/**
 * The error of an account that Clerk did not take: when Clerk did not answer, what to check, and the same command as the next step.
 * @param {import('./lab-clerk.mjs').ClerkNotDone} failure @param {string} undone what became of the persona @param {string} again
 */
const clerkRefusal = ({ reason, check }, undone, again) =>
  new CliError(`${reason}. ${undone}.${check === null ? '' : ` ${check}, then run the same command again.`}`,
    { hint: check === null ? 'kovo persona add --help' : again })

/**
 * The lab's Clerk (`lab-clerk.mjs`) when the persona's project is the lab a command here acts on: its
 * Frontend API is (re)registered as the project's sign-in provider (the server attaches it to the persona as an
 * auth-only origin, never one of the persona's origins), and `--create-in-clerk` creates the user with the lab's
 * secret key.
 * @param {Parameters<typeof personaLab>[0]} ctx @param {string} home @param {PersonaProject} project
 * @returns {Promise<import('./lab-clerk.mjs').PersonaClerk>}
 */
export async function labClerk(ctx, home, project) {
  const lab = await personaLab(ctx, home, project)
  return lab === null ? { kind: 'none' } : personaClerk(home, lab.name, lab.repo)
}

/**
 * Whether a login account signs in through the lab's sign-in provider: as `--sign-in-via` says, else when
 * `signIn.accounts` of the lab file lists its email (what that provider signs in). `signInVia` is what the server stores:
 * the account's own `provider` there, else `sso` for whichever the sign-in page leads to. `mail`: it signs in with a mailed
 * link or code, as `--sign-in-via` says, else when `signIn.mail` lists its email; `hint` is the one given there.
 * @param {Parameters<typeof personaLab>[0]} ctx @param {Record<string, any>} flags @param {string} home
 * @param {PersonaProject} project @returns {Promise<{ kind: 'no' }
 *   | { kind: 'asked' | 'listed', signInVia: 'sso' | import('./lab-idp.mjs').SignInKind }
 *   | { kind: 'mail', from: 'asked' | 'listed', signInVia: import('./lab-idp.mjs').MailAccount['via'], hint: string | null }>}
 */
export async function viaSignInProvider(ctx, flags, home, project) {
  const asked = flags['sign-in-via']
  if (asked === 'form' || flags.adapter === 'json') return { kind: 'no' }
  const lab = await personaLab(ctx, home, project)
  const signIn = lab === null ? null : readLabSignIn(lab.repo)
  // Read on, and the account would be asked for a password the lab file may say it does not have.
  if (signIn?.kind === 'invalid') throw new CliError(signIn.reason, { hint: 'kovo lab boot --json' })
  const mailed = lab === null ? undefined : readLabMailAccounts(lab.repo).find(a => a.email === flags.email)
  const via = MAIL_SIGN_INS.find(kind => kind === (asked ?? mailed?.via))
  if (via !== undefined) {
    return { kind: 'mail', from: asked === undefined ? 'listed' : 'asked', signInVia: via, hint: mailed?.via === via ? mailed.hint : null }
  }
  const account = signIn?.kind === 'on' ? signIn.accounts.find(a => a.email === flags.email) : undefined
  if (asked === undefined && account === undefined) return { kind: 'no' }
  return { kind: asked === undefined ? 'listed' : 'asked', signInVia: account?.provider ?? 'sso' }
}

/**
 * `--create-in-clerk`, after the persona is registered: create the user in the lab's Clerk app with the persona's
 * password and, when the app uses Clerk's organizations, make it a member of its tenant's. When Clerk refuses, the persona is
 * removed again, so no persona is left without a Clerk user that can sign in. A user Clerk already took stays there, and the same
 * command gives it a new password.
 * @param {SecretIo} io @param {ClerkOfLab} clerk
 * @param {{ email: string, password: string, tenant: string | null, privilege: string | null }} account
 * @param {() => Promise<unknown>} removePersona @param {string} again the same command
 * @returns {Promise<{ id: string, created: boolean, organization: string }>} the user's id in Clerk, whether it is new there, and what
 *   to say of its organization
 */
export async function createClerkUserForPersona(io, clerk, { email, password, tenant, privilege }, removePersona, again) {
  const refuse = async (/** @type {import('./lab-clerk.mjs').ClerkNotDone} */ failure) => {
    const undone = await removePersona().then(() => 'Kovo removed the persona it had just added',
      error => `Kovo could not remove the persona it had just added (${scrub(error?.message ?? error, password)}): remove it `
        + 'with kovo persona remove')
    return clerkRefusal(failure, undone, again)
  }
  const user = await createClerkUser(io.fetch, clerk.secretKey, email, password)
  if (user.kind === 'failed') throw await refuse(user)
  const { id, created } = user
  if (!clerk.organizations) return { id, created, organization: '' }
  if (tenant === null) {
    return { id, created, organization: ' Without --tenant it is in no Clerk organization, and a new Clerk app then treats it as signed '
      + 'out: remove it and add it again with --tenant.' }
  }
  const membership = await joinOrganization(io.fetch, clerk.secretKey, id, { email, tenant, privilege })
  if (membership.kind === 'failed') throw await refuse(membership)
  return { id, created, organization: membershipNote(tenant, membership, privilege) }
}

/**
 * How `--create-in-clerk` tells the lab's app about the user it made in Clerk (`lab-clerk-events.mjs`), null when the lab file names no
 * address for that. Asked before anything is made. @param {Parameters<typeof labEngine>[0]} ctx @param {SecretIo} io
 * @param {ClerkOfLab} clerk @param {string} home @param {import('./project-resolve.mjs').ProjectLab} lab
 * @returns {ClerkUserTeller | null}
 */
export function clerkUserTeller(ctx, io, clerk, home, lab) {
  const hook = clerkWebhook(lab.repo)
  if (hook.kind === 'off') return null
  return (userId, type) => {
    const via = { fetch: io.fetch, engine: labEngine(ctx, home), lab, secretKey: clerk.secretKey, hook }
    return sendClerkUserEvent(ctx, via, userId, type)
  }
}

/**
 * The persona that this very `persona add --create-in-clerk` added before, which a second run leaves as it is.
 * @param {import('./persona-scan.mjs').PersonaView[]} personas @param {Record<string, any>} flags @param {string} email in Clerk
 */
export const addedBefore = (personas, flags, email) => personas.find(p =>
  p.handle === flags.handle && p.signInWith === 'email' && p.accountKey === emailAccountKey(email)
  && [[flags.tenant, p.tenantRef], [flags.privilege, p.privilege], [flags.role, p.roleLabel]]
    .every(([asked, has]) => asked === undefined || asked === has))

/**
 * The same `persona add --create-in-clerk` once more, for an app that has to hear of the user again: it refused the event, or its data
 * was made anew. Nothing changes in Kovo or in Clerk.
 * @param {SecretIo} io @param {ClerkOfLab} clerk @param {ClerkUserTeller} tell
 * @param {{ handle: string, email: string, again: string, remove: string }} account `again`, `remove`: the commands to print
 * @returns {Promise<{ id: string, told: import('./lab-clerk-events.mjs').ClerkEventReport }>}
 */
export async function tellAppAgain(io, clerk, tell, { handle, email, again, remove }) {
  const user = await findClerkUser(io.fetch, clerk.secretKey, email)
  if (user.kind === 'failed') throw clerkRefusal(clerkNotDone(`to look up ${email}`, user), `${handle} stays as it is`, again)
  if (user.kind === 'none') {
    throw new CliError(`${handle} is in the project already, but Clerk has no user ${email} any more, so there is nothing to tell the app. `
      + 'Remove it, then run the same command again: Kovo then creates the user.', { hint: remove })
  }
  return { id: user.id, told: await tell(user.id, 'user.created') }
}

/**
 * What an answer of `persona add` says of the event: its status, `data.webhooks` and the command that sends it again.
 * @param {import('./lab-clerk-events.mjs').ClerkEventReport | null} told @param {string} again the same command
 */
export function toldApp(told, again) {
  if (told === null) return { status: /** @type {const} */ ('ok'), said: '', data: {}, fixes: [] }
  const { webhooks, said } = told
  const failed = webhooks.state === 'failed'
  const text = 'After fixing the cause, run the same command again: it sends the app `user.created`'
  const fixes = failed ? [{ text, command: again }] : []
  return { status: failed ? /** @type {const} */ ('error') : /** @type {const} */ ('ok'), said, data: { webhooks }, fixes }
}

/**
 * Before an account that Kovo does not create in Clerk is added: when Clerk has it, make it a member of its tenant's organization.
 * @param {SecretIo} io @param {import('./lab-clerk.mjs').PersonaClerk} clerk
 * @param {{ email: string, tenant: string | null, privilege: string | null }} account
 * @param {string} again the same command @returns {Promise<string>} what to say of it
 */
export async function joinExistingClerkUser(io, clerk, account, again) {
  const membership = await joinAsExistingUser(io.fetch, clerk, account)
  if (membership.kind === 'failed') throw clerkRefusal(membership, 'No persona was added', again)
  return membership.kind === 'not_needed' ? '' : membershipNote(/** @type {string} */ (account.tenant), membership, account.privilege)
}

/**
 * How an account that is there already joins the Clerk organization of its tenant: Kovo puts an account in it when it adds it, so it
 * is added again as it was. In the user's own instance only a user that Kovo creates, always with a Clerk test address, joins one.
 * @param {{ platform: string }} ctx @param {ClerkOfLab} clerk @param {string} projectId
 * @param {{ persona: import('./persona-scan.mjs').PersonaView, login: Record<string, any> }} account `login`: how it signs in
 * @param {boolean} first the first account of several says what the others only repeat
 * @returns {import('./persona-test-output.mjs').Fix[]}
 */
export function joinAgainFixes(ctx, clerk, projectId, { persona, login }, first) {
  const { handle, tenantRef, privilege, roleLabel, verifyPath } = persona
  const byKovo = clerkTestAddress(login.email) === login.email
  if (!byKovo && clerk.devApp === 'user') {
    return [{ text: `Ask the user to make ${login.email} a member of an organization in their own Clerk instance`, command: null }]
  }
  const byMail = MAIL_SIGN_INS.includes(login.signInVia)
  const add = sameAdd({
    handle, kind: 'login', email: login.email, 'login-url': login.loginUrl, 'sign-in-via': byKovo && byMail ? undefined : login.signInVia,
    tenant: tenantRef ?? '<tenant>', privilege: privilege ?? undefined,
    role: roleLabel === '' || roleLabel === privilege ? undefined : roleLabel, 'verify-path': verifyPath ?? undefined,
  }, { projectId })
  const secret = byKovo ? ['--create-in-clerk'] : byMail ? [] : ['--secret-stdin']
  const how = byKovo ? 'Kovo gives its Clerk user a new password and' : `${byMail ? '' : 'pass its password on stdin, and '}Kovo`
  return [
    {
      text: first ? 'Remove the account, to add it again' : `Do the same for ${handle}`,
      command: kovoCommand(['persona', 'remove', handle, '--project', projectId], ctx),
    },
    {
      text: `Add ${handle} again: ${how} makes it a member of the Clerk organization named like its tenant`
        + (tenantRef === null ? '. It has no tenant yet: replace <tenant>' : ''),
      command: kovoCommand([...add, ...secret], ctx),
    },
  ]
}

/**
 * What `--create-in-clerk` did, and in whose Clerk instance. Without a registered sign-in provider (`signIn` null: no
 * publishable key at hand) it promises no answered code.
 * @param {ClerkOfLab} clerk @param {string} email
 * @param {string} userId
 */
export function clerkUserNote(clerk, email, userId) {
  const made = ` Kovo created the Clerk user ${email} (a Clerk test address; user id ${userId})`
  if (clerk.devApp === 'kovo') return `${made}.`
  const code = clerk.signIn === null ? '' : ", and Kovo answers its email-code step with Clerk's fixed development code"
  return `${made} in your own Clerk development instance, where it stays until you delete it. Clerk sends no email to a `
    + `+clerk_test address${code}.`
}

/**
 * What the server stores of an account, whatever it signs in with.
 * @param {PersonaProject} project @param {import('./lab-persona-labels.mjs').PersonaLabels & { handle: string }} labels
 * @param {string[]} origins
 */
export const newPersona = (project, { handle, tenant, privilege, role }, origins) => ({
  requestId: randomUUID(), projectId: project.projectId, handle, roleLabel: role ?? privilege ?? '',
  tenantRef: tenant, privilege, originAllowlist: origins, canaryMarkers: [],
})

/**
 * How a login account signs in. @param {Record<string, any>} flags @param {{ email: string, signInWith?: 'username' }} name
 * @param {Awaited<ReturnType<typeof viaSignInProvider>>} via
 */
export const loginConfigOf = (flags, name, via) => ({
  adapter: flags.adapter ?? 'browser_session', ...name,
  ...(via.kind === 'no' ? {} : { signInVia: via.signInVia }),
  ...(via.kind === 'mail' && via.hint !== null ? { mailHint: via.hint } : {}),
  ...(flags['login-url'] === undefined ? {} : { loginUrl: flags['login-url'] }),
  ...(flags['verify-path'] === undefined ? {} : { verifyPath: flags['verify-path'] }),
})

/** Replace every occurrence of the secret in a server message before it is shown. */
export const scrub = (text, secret) => (secret ? String(text).split(secret).join('[redacted]') : String(text))
