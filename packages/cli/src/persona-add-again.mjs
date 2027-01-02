// The `kovo persona add` of an account once more, as a command to print. It needs nothing of the lab's boot, which prints it too.
import { clerkTestAddress } from './lab-clerk.mjs'
import { MAIL_SIGN_INS } from './lab-persona-labels.mjs'

/** The arguments of the same `persona add`, without a secret source. @param {Record<string, any>} flags @returns {string[]} */
export function sameAdd(flags, project) {
  const args = ['persona', 'add', '--project', project.projectId]
  for (const name of ['handle', 'kind', 'email', 'username', 'login-url', 'email-field', 'password-field', 'sign-in-via', 'adapter',
    'header-name', 'role', 'tenant', 'privilege', 'clerk-role', 'verify-path']) {
    if (flags[name] !== undefined) args.push(`--${name}`, String(flags[name]))
  }
  for (const origin of flags.origin ?? []) args.push('--origin', origin)
  return args
}

/** Whether `--create-in-clerk` is how an account is added: its email is a Clerk test address. @param {Record<string, any>} login */
export const madeInClerk = login => clerkTestAddress(login.email) === login.email

/**
 * {@link sameAdd} for a login account the project has.
 * @param {{ persona: import('./persona-scan.mjs').PersonaView, login: Record<string, any> }} account `login`: how it signs in
 * @param {string} projectId @param {string | undefined} tenant
 */
export function storedAdd({ persona, login }, projectId, tenant) {
  const { handle, privilege, roleLabel, verifyPath, verifyOrigin } = persona
  const byClerk = madeInClerk(login) && MAIL_SIGN_INS.includes(login.signInVia)
  return sameAdd({
    handle, kind: 'login', [persona.signInWith === 'username' ? 'username' : 'email']: login.email, 'login-url': login.loginUrl,
    'email-field': login.emailField, 'password-field': login.passwordField, 'sign-in-via': byClerk ? undefined : login.signInVia,
    tenant, privilege: privilege ?? undefined, role: roleLabel === '' || roleLabel === privilege ? undefined : roleLabel,
    'clerk-role': login.clerkRole,
    // `persona add` saves a path for the first address alone.
    'verify-path': verifyOrigin === null ? verifyPath ?? undefined : undefined,
  }, { projectId })
}
