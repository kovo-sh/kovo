// The lab's sign-in provider for `kovo persona add`: its Clerk (and the user `--create-in-clerk` makes there), and whether
// a login account signs in through the provider or with what the app mails it.
import { randomUUID } from 'node:crypto'
import { clerkNotDone, createClerkUser, findClerkUser, personaClerk } from './lab-clerk.mjs'
import { clerkWebhook, membershipEvent, organizationEvent, sendClerkEvents, userEvent } from './lab-clerk-events.mjs'
import { joinAsExistingUser, joinOrganization, membershipNote, membershipNow, readyClerkRole } from './lab-clerk-organizations.mjs'
import { labEngine } from './lab-engine.mjs'
import { readLabMailAccounts, readLabSignIn } from './lab-idp.mjs'
import { MAIL_SIGN_INS } from './lab-persona-labels.mjs'
import { SIGN_IN_SERVICES } from './lab-sign-in-services.mjs'
import { madeInClerk, storedAdd } from './persona-add-again.mjs'
import { personaLab } from './persona-context.mjs'
import { emailAccountKey, personaViews } from './persona-scan.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./persona-context.mjs').PersonaProject} PersonaProject
 * @typedef {import('./persona-add-input.mjs').SecretIo} SecretIo
 * @typedef {Extract<import('./lab-clerk.mjs').PersonaClerk, { kind: 'clerk' }>} ClerkOfLab
 * @typedef {import('./lab-clerk-organizations.mjs').InOrganization} InOrganization
 * @typedef {(events: import('./lab-clerk-events.mjs').ClerkEvent[]) =>
 *   Promise<import('./lab-clerk-events.mjs').ClerkEventReport>} ClerkTeller sends the lab's app events about objects of Clerk
 * @typedef {{ id: string, name: string, role: string }} ClerkOrganization the organization an account is in and its role there, as an
 *   answer has it: `id` is Clerk's
 */

/**
 * The error of an account that Clerk did not take: when Clerk did not answer, what to check, and the same command as the next step.
 * @param {import('./lab-clerk.mjs').ClerkNotDone} failure @param {string} undone what became of the persona @param {string} again
 */
const clerkRefusal = ({ reason, check }, undone, again) =>
  new CliError(`${reason}. ${undone}.${check === null ? '' : ` ${check}, then run the same command again.`}`,
    check === null
      ? { hint: 'kovo persona add --help' }
      : { hint: again, remediation: [{ code: 'next_step', message: 'Run again', command: again }] })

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
 * the account's own `provider` there, else `sso` for whichever the sign-in page leads to. An account of a sign-in service of the lab
 * that has a page of its own (`lab-sign-in-services.mjs`) goes there too. `listedIn`: the list that says so. `mail`: it signs in with a mailed
 * link or code, as `--sign-in-via` says, else when `signIn.mail` lists its email; `hint` is the one given there.
 * @param {Parameters<typeof personaLab>[0]} ctx @param {Record<string, any>} flags @param {string} home
 * @param {PersonaProject} project @returns {Promise<{ kind: 'no' }
 *   | { kind: 'asked', signInVia: 'sso' | import('./lab-idp.mjs').SignInKind }
 *   | { kind: 'listed', signInVia: 'sso' | import('./lab-idp.mjs').SignInKind, listedIn: string }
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
  const signInVia = account?.provider ?? 'sso'
  if (asked !== undefined) return { kind: 'asked', signInVia }
  if (account !== undefined) return { kind: 'listed', signInVia, listedIn: 'signIn.accounts' }
  const service = lab === null || flags.email === undefined ? undefined : serviceWithPageFor(lab.repo, flags.email)
  return service === undefined ? { kind: 'no' } : { kind: 'listed', signInVia, listedIn: `${service.name}.accounts` }
}

/** The sign-in service of the lab on whose own page this account signs in. @param {string} repo @param {string} email */
const serviceWithPageFor = (repo, email) => SIGN_IN_SERVICES.find(({ signInVia, accounts }) => {
  if (signInVia(repo) !== 'sso') return false
  const read = accounts(repo)
  // Read on, and Kovo would look for the app's own form.
  if (read.kind === 'invalid') throw new CliError(read.reason, { hint: 'kovo lab boot --json' })
  return read.accounts.some(account => emailAccountKey(account.email) === emailAccountKey(email))
})

/**
 * `--clerk-role`, before anything is made for the account: the role has to be there when it gets it.
 * @param {SecretIo} io @param {import('./lab-clerk.mjs').PersonaClerk} clerk @param {string | undefined} role @param {string} again the
 *   same command @returns {Promise<string>} what to say of it
 */
export async function clerkRoleForPersona(io, clerk, role, again) {
  if (role === undefined || clerk.kind === 'none') return ''
  if (!clerk.organizations) {
    throw new CliError('--clerk-role is a role in a Clerk organization, and Kovo puts no account in one while `uses` of `vendors.clerk` in '
      + '.kovo/lab.json does not list `organizations`. Add it, boot the lab, then run the same command again. No persona was added.',
    { hint: 'kovo lab boot --json' })
  }
  const ready = await readyClerkRole(io.fetch, clerk, role)
  if (ready.kind === 'failed') throw clerkRefusal(ready, 'No persona was added', again)
  return ready.kind === 'made' ? ` Kovo created the role ${role} in the lab's Clerk app. It has no permissions.` : ''
}

/** @param {string} tenant @param {InOrganization} membership @returns {ClerkOrganization} */
const organizationOf = (tenant, { organizationId, role }) => ({ id: organizationId, name: tenant, role })

/**
 * `--create-in-clerk`, after the persona is registered: create the user in the lab's Clerk app with the persona's
 * password and, when the app uses Clerk's organizations, make it a member of its tenant's. When Clerk refuses, the persona is
 * removed again, so no persona is left without a Clerk user that can sign in. A user Clerk already took stays there, and the same
 * command gives it a new password.
 * @param {SecretIo} io @param {ClerkOfLab} clerk
 * @param {{ email: string, password: string, tenant: string | null, privilege: string | null, clerkRole: string | null }} account
 * @param {() => Promise<unknown>} removePersona @param {string} again the same command
 * @returns {Promise<{ id: string, created: boolean, note: string, organization: ClerkOrganization | null,
 *   events: import('./lab-clerk-events.mjs').ClerkEvent[] }>} the user's id in Clerk, whether it is new there, its organization and what
 *   to say of that, and what Clerk would send of all this
 */
export async function createClerkUserForPersona(io, clerk, { email, password, tenant, privilege, clerkRole }, removePersona, again) {
  const refuse = async (/** @type {import('./lab-clerk.mjs').ClerkNotDone} */ failure) => {
    const undone = await removePersona().then(() => 'Kovo removed the persona it had just added',
      error => `Kovo could not remove the persona it had just added (${scrub(error?.message ?? error, password)}): remove it `
        + 'with kovo persona remove')
    return clerkRefusal(failure, undone, again)
  }
  const user = await createClerkUser(io.fetch, clerk.secretKey, email, password)
  if (user.kind === 'failed') throw await refuse(user)
  const { id, created } = user
  const events = [userEvent(created ? 'user.created' : 'user.updated', id)]
  if (!clerk.organizations) return { id, created, note: '', organization: null, events }
  if (tenant === null) {
    const note = ' Without --tenant it is in no Clerk organization, and a new Clerk app then treats it as signed out: remove it and add it '
      + 'again with --tenant.'
    return { id, created, note, organization: null, events }
  }
  const account = { email, tenant, privilege, clerkRole }
  const membership = await joinOrganization(io.fetch, clerk, id, account)
  if (membership.kind === 'failed') throw await refuse(membership)
  return {
    id, created, note: membershipNote(clerk.devApp, account, membership), organization: organizationOf(tenant, membership),
    events: [...events, ...membershipEvents(membership, id)],
  }
}

/** What Clerk would send of a membership, in its order. @param {InOrganization} membership @param {string} userId */
function membershipEvents(membership, userId) {
  const { kind, organizationId } = membership
  switch (kind) {
    case 'joined':
      return [
        ...(membership.created ? [organizationEvent(organizationId)] : []),
        membershipEvent('organizationMembership.created', organizationId, userId),
      ]
    case 'changed':
      return [membershipEvent('organizationMembership.updated', organizationId, userId)]
    case 'member':
      return []
    default:
      throw new Error(`unexpected Clerk membership ${JSON.stringify(kind)}`)
  }
}

/**
 * How `--create-in-clerk` tells the lab's app what it did in Clerk (`lab-clerk-events.mjs`), null when the lab file names no
 * address for that. Asked before anything is made. @param {Parameters<typeof labEngine>[0]} ctx @param {SecretIo} io
 * @param {ClerkOfLab} clerk @param {string} home @param {import('./project-resolve.mjs').ProjectLab} lab
 * @returns {ClerkTeller | null}
 */
export function clerkTeller(ctx, io, clerk, home, lab) {
  const hook = clerkWebhook(lab.repo)
  if (hook.kind === 'off') return null
  return events => sendClerkEvents(ctx, { fetch: io.fetch, engine: labEngine(ctx, home), lab, secretKey: clerk.secretKey, hook }, events)
}

/**
 * The persona that this very `persona add --create-in-clerk` added before, which a second run leaves as it is.
 * @param {any} detail `projectData()` of the project @param {Record<string, any>} flags @param {string} email in Clerk
 */
export const addedBefore = (detail, flags, email) => personaViews(detail).find(p =>
  p.handle === flags.handle && p.signInWith === 'email' && p.accountKey === emailAccountKey(email)
  && [
    [flags.tenant, p.tenantRef], [flags.privilege, p.privilege], [flags.role, p.roleLabel],
    [flags['clerk-role'], storedClerkRole(detail, p.id)],
  ].every(([asked, has]) => asked === undefined || asked === has))

/** The `--clerk-role` an account was added with, null without. @param {any} detail @param {string} personaId @returns {string | null} */
export const storedClerkRole = (detail, personaId) =>
  (detail?.personas ?? []).find((/** @type {any} */ p) => p?.id === personaId)?.loginConfig?.clerkRole ?? null

/**
 * The same `persona add --create-in-clerk` once more, for an app that has to hear of the account again: it refused an event, or its data
 * was made anew. So it gets everything, also what Clerk had before. Nothing changes in Kovo or in Clerk.
 * @param {SecretIo} io @param {ClerkOfLab} clerk @param {ClerkTeller} tell
 * @param {{ handle: string, email: string, tenant: string | null, privilege: string | null, clerkRole: string | null, again: string,
 *   remove: string }} account `again`, `remove`: the commands to print
 * @returns {Promise<{ id: string, organization: ClerkOrganization | null, note: string,
 *   told: import('./lab-clerk-events.mjs').ClerkEventReport }>}
 */
export async function tellAppAgain(io, clerk, tell, { handle, email, tenant, privilege, clerkRole, again, remove }) {
  const user = await findClerkUser(io.fetch, clerk.secretKey, email)
  if (user.kind === 'failed') throw clerkRefusal(clerkNotDone(`to look up ${email}`, user), `${handle} stays as it is`, again)
  if (user.kind === 'none') {
    throw new CliError(`${handle} is in the project already, but Clerk has no user ${email} any more, so there is nothing to tell the app. `
      + 'Remove it, then run the same command again: Kovo then creates the user.', { hint: remove })
  }
  const { id } = user
  const events = [userEvent('user.created', id)]
  if (!clerk.organizations || tenant === null) return { id, organization: null, note: '', told: await tell(events) }
  const membership = await membershipNow(io.fetch, clerk.secretKey, id, { email, tenant })
  if (membership.kind === 'failed') throw clerkRefusal(membership, `${handle} stays as it is`, again)
  if (membership.kind === 'none') {
    const note = ` Clerk does not have it in an organization "${tenant}", so the app can hear only of the user. Remove the account and `
      + 'add it again, and Kovo makes it a member.'
    return { id, organization: null, note, told: await tell(events) }
  }
  const { organizationId } = membership
  return {
    id, organization: organizationOf(tenant, membership), note: membershipNote(clerk.devApp, { tenant, privilege, clerkRole }, membership),
    told: await tell([...events, organizationEvent(organizationId), membershipEvent('organizationMembership.created', organizationId, id)]),
  }
}

/**
 * What an answer of `persona add` says of the events: its status, `data.webhooks` and the command that sends them again.
 * @param {import('./lab-clerk-events.mjs').ClerkEventReport | null} told @param {ClerkOrganization | null} organization
 * @param {string} again the same command
 */
export function toldApp(told, organization, again) {
  if (told === null) return { status: /** @type {const} */ ('ok'), said: '', data: {}, fixes: [] }
  const { webhooks, said } = told
  const failed = webhooks.state === 'failed'
  const text = 'After fixing the cause, run the same command again: it sends the app `user.created`'
    + (organization === null ? '' : ', `organization.created` and `organizationMembership.created`')
  const fixes = failed ? [{ text, command: again }] : []
  return { status: failed ? /** @type {const} */ ('error') : /** @type {const} */ ('ok'), said, data: { webhooks }, fixes }
}

/**
 * Before an account that Kovo does not create in Clerk is added: when Clerk has it, make it a member of its tenant's organization.
 * @param {SecretIo} io @param {import('./lab-clerk.mjs').PersonaClerk} clerk
 * @param {{ email: string, tenant: string | null, privilege: string | null, clerkRole: string | null }} account
 * @param {string} again the same command
 * @returns {Promise<{ note: string, organization: ClerkOrganization | null }>} its organization, and what to say of it
 */
export async function joinExistingClerkUser(io, clerk, account, again) {
  const membership = await joinAsExistingUser(io.fetch, clerk, account)
  if (membership.kind === 'failed') throw clerkRefusal(membership, 'No persona was added', again)
  if (membership.kind === 'not_needed' || clerk.kind === 'none') return { note: '', organization: null }
  const tenant = /** @type {string} */ (account.tenant)
  return { note: membershipNote(clerk.devApp, { ...account, tenant }, membership), organization: organizationOf(tenant, membership) }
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
  const { handle, tenantRef } = persona
  const byKovo = madeInClerk(login)
  if (!byKovo && clerk.devApp === 'user') {
    return [{ text: `Ask the user to make ${login.email} a member of an organization in their own Clerk instance`, command: null }]
  }
  const byMail = MAIL_SIGN_INS.includes(login.signInVia)
  const add = storedAdd({ persona, login }, projectId, tenantRef ?? '<tenant>')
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
 * @param {{ id: string, created: boolean }} user `created`: Clerk did not have it before
 */
export function clerkUserNote(clerk, email, { id, created }) {
  const who = `${email} (a Clerk test address; user id ${id})`
  const made = created ? ` Kovo created the Clerk user ${who}` : ` Clerk had the user ${who} already, and Kovo gave it a new password`
  if (clerk.devApp === 'kovo') return `${made}.`
  const code = clerk.signIn === null ? '' : ", and Kovo answers its email-code step with Clerk's fixed development code"
  return `${made}${created ? ' in' : '. It is in'} your own Clerk development instance, where it stays until you delete it. Clerk sends no email to a `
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
  ...(flags['clerk-role'] === undefined ? {} : { clerkRole: flags['clerk-role'] }),
  ...(flags['login-url'] === undefined ? {} : { loginUrl: flags['login-url'] }),
  ...(flags['email-field'] === undefined ? {} : { emailField: flags['email-field'] }),
  // An account that signs in by mail has no password to type.
  ...(flags['password-field'] === undefined || via.kind === 'mail' ? {} : { passwordField: flags['password-field'] }),
  ...(flags['verify-path'] === undefined ? {} : { verifyPath: flags['verify-path'] }),
})

/** Replace every occurrence of the secret in a server message before it is shown. */
export const scrub = (text, secret) => (secret ? String(text).split(secret).join('[redacted]') : String(text))
