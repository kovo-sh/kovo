// The lab's sign-in provider for `kovo persona add`: its Clerk (and the user `--create-in-clerk` makes there), and whether
// a login account signs in through the provider or with what the app mails it.
import { randomUUID } from 'node:crypto'
import { createClerkUser, personaClerk } from './lab-clerk.mjs'
import { joinAsExistingUser, joinOrganization, membershipNote } from './lab-clerk-organizations.mjs'
import { MAIL_SIGN_INS, readLabMailAccounts, readLabSignIn } from './lab-idp.mjs'
import { personaLab } from './persona-context.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./persona-context.mjs').PersonaProject} PersonaProject
 * @typedef {import('./persona-add-input.mjs').SecretIo} SecretIo
 * @typedef {Extract<import('./lab-clerk.mjs').PersonaClerk, { kind: 'clerk' }>} ClerkOfLab
 */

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
 * @param {() => Promise<unknown>} removePersona
 * @returns {Promise<{ id: string, organization: string }>} the user's id in Clerk, and what to say of its organization
 */
export async function createClerkUserForPersona(io, clerk, { email, password, tenant, privilege }, removePersona) {
  const refuse = async (/** @type {string} */ reason) => {
    const undone = await removePersona().then(() => 'Kovo removed the persona it had just added',
      error => `Kovo could not remove the persona it had just added (${scrub(error?.message ?? error, password)}): remove it `
        + 'with kovo persona remove')
    return new CliError(`${reason}. ${undone}.`, { hint: 'kovo persona add --help' })
  }
  const user = await createClerkUser(io.fetch, clerk.secretKey, email, password)
  if (user.kind === 'failed') throw await refuse(user.reason)
  if (!clerk.organizations) return { id: user.id, organization: '' }
  if (tenant === null) {
    return { id: user.id, organization: ' Without --tenant it is in no Clerk organization, and a new Clerk app then treats it as signed '
      + 'out: remove it and add it again with --tenant.' }
  }
  const membership = await joinOrganization(io.fetch, clerk.secretKey, user.id, { email, tenant, privilege })
  if (membership.kind === 'failed') throw await refuse(membership.reason)
  return { id: user.id, organization: membershipNote(tenant, membership, privilege) }
}

/**
 * Before an account that Kovo does not create in Clerk is added: when Clerk has it, make it a member of its tenant's organization.
 * @param {SecretIo} io @param {import('./lab-clerk.mjs').PersonaClerk} clerk
 * @param {{ email: string, tenant: string | null, privilege: string | null }} account @returns {Promise<string>} what to say of it
 */
export async function joinExistingClerkUser(io, clerk, account) {
  const membership = await joinAsExistingUser(io.fetch, clerk, account)
  if (membership.kind === 'failed') throw new CliError(`${membership.reason}. No persona was added.`, { hint: 'kovo persona add --help' })
  return membership.kind === 'not_needed' ? '' : membershipNote(/** @type {string} */ (account.tenant), membership, account.privilege)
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
