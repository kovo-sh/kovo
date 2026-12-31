// What `kovo persona add` reads from the user: its flags, the persona's secret (stdin or a hidden prompt, never argv) and
// a browser session file.
import { randomBytes } from 'node:crypto'
import { isAbsolute, resolve } from 'node:path'
import { CLERK_ROLE_RE, HANDLE_RE, MAIL_SIGN_INS, PRIVILEGES, SIGN_IN_VIA } from './lab-persona-labels.mjs'
import { readHiddenLine, readProcessStdin } from './openrouter-auth.mjs'
import { outsideFetch } from './outside-request.mjs'
import { sameAdd } from './persona-add-again.mjs'
import { usage } from './persona-context.mjs'
import { checkPrintable, checkVerifyPath } from './persona-verify-request.mjs'
import { kovoCommand, userKovoCommand, userShellQuote } from './user-command.mjs'
import { CliError } from './util.mjs'
import { withoutMark } from './written-json.mjs'

/**
 * @typedef {import('./persona-scan.mjs').PersonaView} PersonaView
 * @typedef {{ kind: 'text', text: string } | { kind: 'tty' }} StdinRead
 * @typedef {{ kind: 'line', text: string } | { kind: 'too_long' } | { kind: 'cancelled' } | { kind: 'no_tty' }} PromptRead
 * @typedef {{ readStdin: () => Promise<StdinRead>, prompt: (label: string) => Promise<PromptRead>,
 *   fetch: import('./lab-clerk.mjs').ClerkFetch }} SecretIo `fetch`: Clerk's Backend API for `--create-in-clerk`
 * @typedef {{ kind: 'secret', value: string } | { kind: 'missing', reason: string }} SecretRead
 */

const SECRET_KINDS = Object.freeze(['login', 'cookie', 'bearer', 'header'])
const LOGIN_ADAPTERS = Object.freeze(['browser_session', 'json'])
/** The server caps a persona secret at 4096 characters; the prompt buffer holds that many 4-byte characters. */
const SECRET_PROMPT_BYTES = 4 * 4096 + 1
const PROMPT_LABEL = Object.freeze({
  login: 'Password: ', cookie: 'Cookie header value: ', bearer: 'Bearer token: ', header: 'Header value: ',
})

/** @type {SecretIo} */
export const PROCESS_IO = {
  readStdin: async () => (process.stdin.isTTY ? { kind: 'tty' } : { kind: 'text', text: await readProcessStdin() }),
  prompt: label =>
    process.stdin.isTTY && typeof process.stdin.setRawMode === 'function'
      ? readHiddenLine({ input: process.stdin, output: process.stderr, prompt: label, maxBytes: SECRET_PROMPT_BYTES })
      : Promise.resolve({ kind: 'no_tty' }),
  fetch: outsideFetch,
}

/** The same `persona add` once more, for an account in Clerk that could not be reached. The secret itself is never in it. */
export const addAgainCommand = (ctx, flags, project) =>
  kovoCommand([
    ...sameAdd(flags, project),
    ...['create-in-clerk', 'secret-stdin', 'secret-prompt'].filter(name => flags[name]).map(name => `--${name}`),
  ], ctx)

/** The same `persona add` the agent ran, with `--secret-prompt`, for the user to run in their own terminal. */
export const userPromptCommand = (ctx, flags, project) =>
  userKovoCommand(ctx, [...sameAdd(flags, project), '--secret-prompt']).command

/**
 * The same `persona add` for an account without a password, which the agent runs itself: the app mails a link or a code to
 * the lab's mail catcher. None for an account that cannot sign in that way. @param {Record<string, any>} flags
 * @returns {import('./persona-test-output.mjs').Fix[]}
 */
export function mailSignInFixes(ctx, flags, project) {
  if (flags.kind !== 'login' || flags.email === undefined || flags['sign-in-via'] !== undefined || flags.adapter === 'json') return []
  return MAIL_SIGN_INS.map(via => ({
    text: `If the app has no passwords and mails a sign-in ${via === 'mail-link' ? 'link' : 'code'}, run this instead: there is no secret`,
    command: kovoCommand([...sameAdd({ ...flags, 'password-field': undefined }, project), '--sign-in-via', via], ctx),
  }))
}

/**
 * The secret of an account that signs in with what the app mails it. It has no password, so nobody is asked for one: the
 * server stores a random value that Kovo's sign-in never types.
 * @param {Record<string, any>} flags @param {'asked' | 'listed'} from @returns {SecretRead}
 */
export function mailAccountSecret(flags, from) {
  if (flags['secret-stdin'] || flags['secret-prompt']) {
    const why = from === 'listed' ? '`signIn.mail` in .kovo/lab.json lists it' : '--sign-in-via says so'
    throw usage(`${flags.email} signs in with what the app mails it (${why}), so it has no password: drop `
      + '--secret-stdin/--secret-prompt, or pass --sign-in-via form if it does have one.', 'kovo persona add --help')
  }
  return { kind: 'secret', value: randomBytes(24).toString('base64url') }
}

/**
 * What was piped in, without what the shell added: the line ending of `echo` or of a PowerShell pipe (CRLF), and the byte
 * order mark Windows PowerShell 5.1 writes first when its output encoding is UTF-8. @param {string} text
 */
const pipedText = text => withoutMark(text).replace(/\r?\n$/, '')

/**
 * `--verify-body -`: the JSON comes on stdin, where no shell reads its quotes. Any other flags pass through.
 * @param {Record<string, any>} flags @param {SecretIo} io
 */
export async function withPipedBody(flags, io) {
  if (flags['verify-body'] !== '-') return flags
  const read = await io.readStdin()
  if (read.kind === 'tty') throw usage('--verify-body - reads the JSON from a pipe, not the keyboard.', 'kovo persona test --help')
  return { ...flags, 'verify-body': pipedText(read.text) }
}

/**
 * Read the persona secret from exactly one source: stdin or the hidden prompt.
 * @param {Record<string, any>} flags @param {SecretIo} io @returns {Promise<SecretRead>}
 */
export async function readSecret(flags, io) {
  if (flags['secret-stdin']) {
    const read = await io.readStdin()
    if (read.kind === 'tty') {
      throw usage('--secret-stdin reads a piped secret (kovo persona add … --secret-stdin < file), not the keyboard. '
        + 'To type it, run the command with --secret-prompt instead.', 'kovo persona add --help')
    }
    const value = pipedText(read.text)
    if (!value.trim()) throw usage('--secret-stdin read an empty secret.', 'kovo persona add --help')
    return { kind: 'secret', value }
  }
  if (!flags['secret-prompt']) {
    return { kind: 'missing', reason: 'This persona needs its secret (password, cookie or token).' }
  }
  const read = await io.prompt(PROMPT_LABEL[flags.kind])
  switch (read.kind) {
    case 'line':
      return read.text.trim() ? { kind: 'secret', value: read.text } : { kind: 'missing', reason: 'No secret was entered.' }
    case 'no_tty':
      return { kind: 'missing', reason: '--secret-prompt reads the secret from the keyboard, so the user must run it.' }
    case 'cancelled':
      return { kind: 'missing', reason: 'Cancelled: no secret was entered.' }
    case 'too_long':
      return { kind: 'missing', reason: 'That secret is longer than 4096 characters.' }
    default:
      throw new CliError(`Unexpected prompt result: ${String(/** @type {any} */ (read).kind)}`)
  }
}

/** A `persona add` that works, for the kind the user is adding (an unknown kind gets the login one). */
function addExample(flags) {
  const who = 'kovo persona add --handle alice --tenant org-a'
  if (flags['storage-state'] !== undefined) return `${who} --storage-state <file>`
  switch (flags.kind) {
    case 'cookie':
    case 'bearer':
      return `${who} --kind ${flags.kind} --verify-path /<signed-in page> --secret-prompt`
    case 'header':
      return `${who} --kind header --header-name X-Api-Key --verify-path /<signed-in page> --secret-prompt`
    default:
      return `${who} --kind login ${flags.username === undefined ? '--email alice@example.com' : '--username alice'} --secret-prompt`
  }
}

/** The `add` flags that say something of one account, so none goes with `--all-lab-accounts`. */
const ONE_ACCOUNT_FLAGS = Object.freeze(['handle', 'kind', 'email', 'username', 'sign-in-via', 'adapter', 'header-name', 'role', 'tenant',
  'privilege', 'storage-state', 'secret-stdin', 'secret-prompt', 'create-in-clerk', 'clerk-role'])

/** @param {string | undefined} loginUrl @param {string} example */
function checkLoginUrl(loginUrl, example) {
  checkPrintable('--login-url', loginUrl, example)
  if (loginUrl !== undefined && !(URL.canParse(loginUrl) && ['http:', 'https:'].includes(new URL(loginUrl).protocol))) {
    throw usage(`--login-url must be the sign-in page's absolute URL (got "${loginUrl}"). Pass it only when the sign-in `
      + 'page is not at the app root: the lab origin (data.origin of kovo lab boot --json) plus its path, for example '
      + '--login-url <origin>/account/login.', example)
  }
}

/** `--email-field` and `--password-field`: a page names its fields freely. @param {Record<string, any>} flags @param {string} example */
function checkFieldNames(flags, example) {
  for (const name of ['email-field', 'password-field']) {
    checkPrintable(`--${name}`, flags[name], example)
    if (flags[name]?.trim() === '') throw usage(`--${name} is the \`name\` attribute of that field in the app's sign-in form.`, example)
  }
}

/** @param {Record<string, any>} flags */
function checkAllLabAccountsFlags(flags) {
  const example = 'kovo persona add --all-lab-accounts'
  const other = ONE_ACCOUNT_FLAGS.find(name => flags[name] !== undefined && flags[name] !== false)
  if (other !== undefined) {
    throw usage(`--${other} is about one account, and --all-lab-accounts adds every account .kovo/lab.json lists. It takes only `
      + '--login-url, --email-field, --password-field, --verify-path and --origin, for all of them; handle, tenant, privilege and '
      + 'role go in the `persona` of each account in that file.', example)
  }
  checkVerifyPath(flags['verify-path'], example)
  checkLoginUrl(flags['login-url'], example)
  checkFieldNames(flags, example)
  return /** @type {const} */ ('lab_accounts')
}

/**
 * Validate the `add` flags before any server call; returns the persona kind (`storage_state` for a browser session,
 * `lab_accounts` for every account of the lab file).
 */
export function checkAddFlags(flags) {
  if (flags['all-lab-accounts']) return checkAllLabAccountsFlags(flags)
  const example = addExample(flags)
  if (!flags.handle || !HANDLE_RE.test(flags.handle)) {
    throw usage('--handle must be 1-48 lowercase letters, digits, "_" or "-", starting with a letter or digit.', example)
  }
  if (flags.privilege !== undefined && !PRIVILEGES.includes(flags.privilege)) {
    throw usage(`--privilege must be one of ${PRIVILEGES.join('|')}.`, example)
  }
  checkVerifyPath(flags['verify-path'], example)
  if (flags['secret-stdin'] && flags['secret-prompt']) throw usage('Use either --secret-stdin or --secret-prompt.', example)
  if (flags['create-in-clerk'] && (flags.kind !== 'login' || !flags.email || flags['secret-stdin'] || flags['secret-prompt']))
    throw usage('--create-in-clerk creates the user with a password Kovo makes up: use it with --kind login --email '
      + '<email> and without --secret-stdin/--secret-prompt.', `${example.replace(' --secret-prompt', '')} --create-in-clerk`)
  if (flags['create-in-clerk'] && /\.test$/i.test(flags.email))
    throw usage(`Clerk refuses ${flags.email} (a .test address): pass --email with a domain such as example.com.`,
      `${example.replace(' --secret-prompt', '')} --create-in-clerk`)
  if (flags['clerk-role'] !== undefined && !(flags['create-in-clerk'] && flags.tenant && CLERK_ROLE_RE.test(flags['clerk-role'])))
    throw usage('--clerk-role is the role of the account in the Clerk organization of its tenant, such as org:manager: `org:`, then '
      + 'lowercase letters, digits and "_". Use it with --create-in-clerk and --tenant.',
    `${example.replace(' --secret-prompt', '')} --create-in-clerk --clerk-role org:manager`)
  if (flags['storage-state'] !== undefined) {
    if (flags.kind !== undefined) throw usage('--storage-state is its own kind of persona: drop --kind.', example)
    if (flags['secret-stdin'] || flags['secret-prompt']) {
      throw usage('--storage-state holds the signed-in session: drop --secret-stdin/--secret-prompt.', example)
    }
    for (const name of ['email', 'username', 'login-url', 'email-field', 'password-field', 'sign-in-via', 'adapter', 'header-name']) {
      if (flags[name] !== undefined) throw usage(`--${name} does not apply to --storage-state.`, example)
    }
    return 'storage_state'
  }
  if (!SECRET_KINDS.includes(flags.kind)) {
    throw usage(`--kind must be one of ${SECRET_KINDS.join('|')} (or pass --storage-state <file>).`, example)
  }
  const loginOnly = ['email', 'username', 'login-url', 'email-field', 'password-field', 'sign-in-via', 'adapter']
  if (flags.kind === 'login') {
    if (flags.email !== undefined && flags.username !== undefined) {
      throw usage('Use either --email or --username: the one the app\'s sign-in form asks for.', example)
    }
    if (!flags.email && !flags.username) {
      throw usage('--kind login needs the account to sign in as: --email, or --username when the app signs in by username.', example)
    }
    checkLoginUrl(flags['login-url'], example)
    checkFieldNames(flags, example)
    if (flags.adapter !== undefined && !LOGIN_ADAPTERS.includes(flags.adapter)) {
      throw usage(`--adapter must be ${LOGIN_ADAPTERS.join(' or ')}.`, example)
    }
    const via = flags['sign-in-via']
    if (via !== undefined && !SIGN_IN_VIA.includes(via)) {
      throw usage("--sign-in-via must be sso (the lab's sign-in provider), form (the app's own sign-in form), or mail-link or "
        + 'mail-code (the app mails the account a link or a code; lab only).', example)
    }
    if (via !== undefined && via !== 'form' && flags.adapter === 'json') {
      throw usage(`--sign-in-via ${via} signs in with a browser: drop --adapter json.`, example)
    }
    if (MAIL_SIGN_INS.includes(via) && (flags.email === undefined || flags['create-in-clerk'])) {
      throw usage(`--sign-in-via ${via} needs --email, the address the app sends the mail to, and no --username or --create-in-clerk.`,
        example.replace(/ --secret-prompt$/, ` --sign-in-via ${via}`))
    }
    if (MAIL_SIGN_INS.includes(via) && flags['password-field'] !== undefined) {
      throw usage(`--sign-in-via ${via} is for an account without a password: drop --password-field.`,
        example.replace(/ --secret-prompt$/, ` --sign-in-via ${via}`))
    }
  } else {
    for (const name of loginOnly) {
      if (flags[name] !== undefined) throw usage(`--${name} only applies to --kind login.`, example)
    }
  }
  if (flags.kind === 'header' ? !flags['header-name'] : flags['header-name'] !== undefined) {
    throw usage('--header-name is required with --kind header, and only applies to it.', example)
  }
  return flags.kind
}

/**
 * Kovo signs in only on the persona's origins (the server's credential-target allowlist), so a `--login-url` on any
 * other origin is refused here instead of at `persona test`, naming the origin to use.
 * @param {{ platform: string }} ctx @param {string | undefined} loginUrl checked by {@link checkAddFlags}
 * @param {string[]} origins the persona's origins
 */
export function checkLoginUrlOrigin(ctx, loginUrl, origins) {
  if (loginUrl === undefined) return
  const url = new URL(loginUrl)
  if (origins.includes(url.origin)) return
  const expected = origins.join(' or ')
  const fixed = `--login-url ${userShellQuote(ctx, `${origins[0]}${url.pathname}${url.search}`, '--login-url')}`
  throw usage(`--login-url is on ${url.origin}, not on this persona's origin (${expected}), so Kovo would never sign in there. `
    + `Use the lab origin from data.origin of kovo lab boot --json: ${fixed}`, `kovo persona add … ${fixed}`)
}

/** A Playwright `storageState.json` export, sent as-is; its contents never reach an error message. */
export function readStorageState(ctx, path) {
  const file = isAbsolute(path) ? path : resolve(ctx.cwd, path)
  let text
  try {
    text = ctx.readTextFile(file)
  } catch (error) {
    throw usage(`Cannot read --storage-state ${file} (${error?.code ?? 'read failed'}).`, 'kovo persona add --help')
  }
  let parsed
  try {
    parsed = JSON.parse(withoutMark(text))
  } catch {
    parsed = null
  }
  const state = parsed?.storageState ?? parsed
  if (!state || typeof state !== 'object' || !(Array.isArray(state.cookies) || Array.isArray(state.origins))) {
    throw usage(`${file} is not a Playwright storageState.json (a JSON object with "cookies" and/or "origins").`,
      'kovo persona add --help')
  }
  return text.trim()
}
