// The `persona` block of a test account in `.kovo/lab.json` (`signIn.accounts`, `signIn.mail`, `supabase.accounts`,
// `firebase.accounts`, `neon.auth.accounts`, `workos.accounts`): what the agent knows of the account and no sign-in service says, for
// `kovo persona add --all-lab-accounts`:
//
//   { "email": "ada@app-a.test", "password": "lab-ada", "persona": { "tenant": "org-a", "privilege": "admin" } }
//
// Kovo never guesses it from `roles` or `appMetadata`, whose words are the app's own. The other way round, the lab's WorkOS puts an
// account in the organization of its `tenant` (`lab-workos.mjs`). Leaf module: no I/O.

/**
 * @typedef {{ handle: string | null, tenant: string | null, privilege: string | null, role: string | null }} PersonaLabels
 *   null: the lab file says nothing
 */

/** Server `personaHandle` format (src/domain/persona.ts). */
export const HANDLE_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/
/** The key of a role in Clerk's organizations, as Clerk takes one (`clerkRole` in `src/domain/persona.ts`). */
export const CLERK_ROLE_RE = /^org:[a-z0-9_]+$/
export const PRIVILEGES = Object.freeze(['viewer', 'member', 'editor', 'admin', 'owner'])
/** How an account signs in with what the app mails it (`mailSignIns` in `src/domain/persona.ts`). */
export const MAIL_SIGN_INS = Object.freeze(/** @type {const} */ (['mail-link', 'mail-code']))
/**
 * `sso`: through the lab's sign-in provider, or on the page of the lab's WorkOS; `form`: the app's own form, even for an account that
 * one of them also has;
 * `mail-link`, `mail-code`: the app mails the account a link or a code, and there is no password.
 * `kovo persona --help` prints this list.
 */
export const SIGN_IN_VIA = Object.freeze(['sso', 'form', ...MAIL_SIGN_INS])
const KEYS = Object.freeze(['handle', 'tenant', 'privilege', 'role'])

/**
 * A sign-in service's accounts as the lab file has them, but for what `persona` says to `kovo persona add` alone: a service puts an account
 * in its place by `tenant` and `privilege`.
 * @param {Record<string, any>[]} accounts checked ones
 */
export const accountsAsWritten = accounts =>
  accounts.map(({ persona, ...account }) =>
    persona === undefined ? account : { ...account, persona: { tenant: persona.tenant, privilege: persona.privilege } })

/**
 * @param {unknown} raw an account's `persona`, undefined when it has none
 * @returns {{ kind: 'labels', labels: PersonaLabels } | { kind: 'wrong', why: string }}
 */
export function parsePersonaLabels(raw) {
  const wrong = why => ({ kind: /** @type {const} */ ('wrong'), why: `.persona${why}` })
  if (raw === undefined) return { kind: 'labels', labels: { handle: null, tenant: null, privilege: null, role: null } }
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return wrong(` must be an object with ${KEYS.join(', ')}`)
  const unknown = Object.keys(raw).find(k => !KEYS.includes(k))
  if (unknown !== undefined) return wrong(` has "${unknown}"; it takes ${KEYS.join(', ')}`)
  const { handle = null, tenant = null, privilege = null, role = null } = /** @type {Record<string, any>} */ (raw)
  if (handle !== null && !(typeof handle === 'string' && HANDLE_RE.test(handle)))
    return wrong('.handle must be 1-48 lowercase letters, digits, "_" or "-", starting with a letter or digit')
  if (privilege !== null && !PRIVILEGES.includes(privilege)) return wrong(`.privilege must be one of ${PRIVILEGES.join(', ')}`)
  for (const [name, value] of Object.entries({ tenant, role }))
    if (value !== null && !(typeof value === 'string' && value.trim() !== '')) return wrong(`.${name} must be text`)
  return { kind: 'labels', labels: { handle, tenant, privilege, role } }
}
