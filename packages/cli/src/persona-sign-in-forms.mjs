// @ts-check
// After a refused password: the sign-in page may have shown a second form that is the real sign-in. Only the user or the agent can
// say so, by the names of its fields, so the answer has the `persona add` that does. The server's message describes the forms.
import { madeInClerk, storedAdd } from './persona-add-again.mjs'
import { removeEach } from './persona-test-output.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * @typedef {import('./persona-test-output.mjs').Fix} Fix
 * @typedef {import('./persona-sign-in-observed.mjs').SeenForm} SeenForm
 * @typedef {import('./persona-sign-in-observed.mjs').FormChoice} FormChoice
 * @typedef {import('./persona-sign-in-check.mjs').CheckedPersona} CheckedPersona
 * @typedef {{ kind: 'names', emailField: string | undefined, passwordField: string | undefined, more: string } | { kind: 'alike' }} FormOptions
 *   what the account has to be added with; `alike`: no name tells the form from the others
 */

/** @param {string | null} name @returns {string | undefined} */
const named = name => (name === null || name === '' ? undefined : name)

/**
 * The options of `persona add` that make Kovo take `form`, by what only that form has.
 * @param {SeenForm} form @param {SeenForm[]} rest the page's other forms @returns {FormOptions}
 */
export function formOptions({ emailField, passwordField }, rest) {
  const names = { emailField: named(emailField), passwordField: named(passwordField) }
  const tells = (/** @type {'emailField' | 'passwordField'} */ kind) =>
    names[kind] !== undefined && rest.every(other => other[kind] !== names[kind])
  const byEmail = tells('emailField')
  if (passwordField === null) {
    const later = 'the field on the page that asks for the password after that'
    if (byEmail) return { kind: 'names', ...names, more: ` If ${later} is not found, name it with --password-field too.` }
    const taken = rest.flatMap(other => (named(other.passwordField) === undefined ? [] : [JSON.stringify(other.passwordField)]))
    return {
      kind: 'names', ...names, passwordField: '<name of its password field>',
      more: ` Replace the placeholder with the name of ${later}`
        + `${taken.length === 0 ? '' : ` (it helps only when that is not ${taken.join(' or ')})`}.`,
    }
  }
  return byEmail || tells('passwordField') ? { kind: 'names', ...names, more: '' } : { kind: 'alike' }
}

/** @param {SeenForm} form */
function formName({ emailField, passwordField, button }) {
  const names = [emailField, passwordField].filter(name => named(name) !== undefined).map(name => JSON.stringify(name))
  const fields = names.length === 0 ? 'without names' : `with ${names.join(' and ')}`
  return `the form ${fields}${button === null ? '' : ` and the button ${JSON.stringify(button)}`}`
}

/**
 * How to add one account again so that Kovo takes another form.
 * @param {{ platform: string }} ctx @param {string} projectId @param {Parameters<typeof storedAdd>[0]} account @param {FormChoice} forms
 * @returns {Fix[]}
 */
function addForOther(ctx, projectId, account, { typedInto, others }) {
  const { persona, login } = account
  const secret = madeInClerk(login) ? '--create-in-clerk' : '--secret-stdin'
  return others.map(form => {
    const options = formOptions(form, [typedInto, ...others.filter(other => other !== form)])
    const lead = `If the secret is right and ${persona.handle} signs in at ${formName(form)}, remove the account and add it again`
    if (options.kind === 'alike') {
      return { text: `${lead} with --login-url <absolute URL of a page that shows only that form>: its fields have the same names as `
        + 'those of another form, or none', command: null }
    }
    const { emailField, passwordField, more } = options
    const add = storedAdd({ persona, login: { ...login, emailField, passwordField } }, projectId, persona.tenantRef ?? undefined)
    return {
      text: `${lead} so${secret === '--secret-stdin' ? ', with its password on stdin' : ''}.${more}`,
      command: kovoCommand([...add, secret], ctx),
    }
  })
}

/**
 * The same verdicts, with the way to another form of the page for each account whose password was refused beside one.
 * @param {CheckedPersona[]} done @param {any} detail `projectData()` of the project, with how the accounts sign in
 * @param {string} projectId @param {{ platform: string }} ctx @returns {CheckedPersona[]}
 */
export function nameOtherForms(done, detail, projectId, ctx) {
  /** @type {Map<string, Fix[]>} */
  const ways = new Map()
  for (const { persona, verdict } of done) {
    const forms = verdict.check.signIn?.forms ?? null
    const login = detail.personas.find((/** @type {any} */ p) => p?.id === persona.id)?.loginConfig
    if (forms !== null && login) ways.set(persona.handle, addForOther(ctx, projectId, { persona, login }, forms))
  }
  return done.map(entry => {
    const { persona, verdict } = entry
    if (!ways.has(persona.handle)) return entry
    return { ...entry, verdict: { ...verdict, say: handles => {
      const said = verdict.say(handles)
      // The words are also asked for a stand-in handle, to group the accounts that share them.
      const own = handles.flatMap(handle => ways.get(handle) ?? [])
      const known = said.fixes.map(({ command }) => command)
      const remove = removeEach(handles, projectId, 'To add the account again, remove it first').filter(({ command }) => !known.includes(command))
      return { ...said, fixes: [...said.fixes, ...remove, ...own] }
    } } }
  })
}
