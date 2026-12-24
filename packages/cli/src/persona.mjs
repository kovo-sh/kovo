// `kovo persona add|list|remove|test`: the project's test accounts ("personas") over the dashboard's server functions
// (`subscribe` is in persona-subscribe.mjs).
// Secrets come only from stdin (`--secret-stdin`) or a hidden TTY prompt (`--secret-prompt`): never argv, never echoed.
import { randomUUID } from 'node:crypto'
import { isAbsolute, resolve } from 'node:path'
import { AGENT_EXIT_CODES } from './agent-envelope.mjs'
import { describeSignInObservation, parseSignInObservation, signInObservationFix } from './persona-sign-in-observed.mjs'
import { clerkTestAddress, createClerkUser, newClerkPassword, personaClerk, registerLabSignIn } from './lab-clerk.mjs'
import { readLabSignIn } from './lab-idp.mjs'
import { normalizeOrigin } from './live-target.mjs'
import { readHiddenLine, readProcessStdin } from './openrouter-auth.mjs'
import {
  duplicateFix, duplicateHandles, duplicateOf, duplicateSentence, repeatsSignInName, sentCredentialKey,
} from './persona-duplicates.mjs'
import { personaCoverage, personaViews, resolvePersonaRefs } from './persona-scan.mjs'
import { personaTestReport, removeEach, subject } from './persona-test-output.mjs'
import { RpcServerError, resolveConnection, resolveHome, rpcCall } from './rpc.mjs'
import { resolveProject } from './project-resolve.mjs'
import { agentCommand } from './runs.mjs'
import { userKovoCommand, userShellQuote } from './user-command.mjs'
import { CliError, table } from './util.mjs'

/**
 * @typedef {import('./persona-scan.mjs').PersonaView} PersonaView
 * @typedef {{ kind: 'text', text: string } | { kind: 'tty' }} StdinRead
 * @typedef {{ kind: 'line', text: string } | { kind: 'too_long' } | { kind: 'cancelled' } | { kind: 'no_tty' }} PromptRead
 * @typedef {{ readStdin: () => Promise<StdinRead>, prompt: (label: string) => Promise<PromptRead>,
 *   fetch: import('./lab-clerk.mjs').ClerkFetch }} SecretIo `fetch`: Clerk's Backend API for `--create-in-clerk`
 * @typedef {{ kind: 'secret', value: string } | { kind: 'missing', reason: string }} SecretRead
 * @typedef {{ projectId: string, source: 'flag' | 'lab' | 'running_url' }} PersonaProject
 */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
/** Server `personaHandle` format (src/domain/persona.ts). */
const HANDLE_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/
const SECRET_KINDS = Object.freeze(['login', 'cookie', 'bearer', 'header'])
const LOGIN_ADAPTERS = Object.freeze(['browser_session', 'json'])
/** `sso`: through the lab's sign-in provider; `form`: the app's own form, even for an account the provider also has. */
const SIGN_IN_VIA = Object.freeze(['sso', 'form'])
const PRIVILEGES = Object.freeze(['viewer', 'member', 'editor', 'admin', 'owner'])
/** The server caps a persona secret at 4096 characters; the prompt buffer holds that many 4-byte characters. */
const SECRET_PROMPT_BYTES = 4 * 4096 + 1
const PROMPT_LABEL = Object.freeze({
  login: 'Password: ', cookie: 'Cookie header value: ', bearer: 'Bearer token: ', header: 'Header value: ',
})

/** @type {SecretIo} */
const PROCESS_IO = {
  readStdin: async () => (process.stdin.isTTY ? { kind: 'tty' } : { kind: 'text', text: await readProcessStdin() }),
  prompt: label =>
    process.stdin.isTTY && typeof process.stdin.setRawMode === 'function'
      ? readHiddenLine({ input: process.stdin, output: process.stderr, prompt: label, maxBytes: SECRET_PROMPT_BYTES })
      : Promise.resolve({ kind: 'no_tty' }),
  fetch: (url, init) => fetch(url, init),
}

export const usage = (message, hint) => new CliError(message, { exitCode: 8, hint })

/** Human-mode emit: the same statuses and exit codes as the envelope, as plain lines. */
export function textEmit(ctx) {
  return (status, message, _data, fixes = []) => {
    const print = status === 'ok' ? ctx.out : ctx.err
    print(message)
    for (const fix of fixes) print(fix.command ? `  ${fix.text}: ${fix.command}` : `  ${fix.text}`)
    return AGENT_EXIT_CODES[status]
  }
}

export function connect(ctx, flags) {
  return resolveConnection(ctx, { url: flags.url, token: flags.token, home: resolveHome(ctx, flags.dir) })
}

/**
 * The project the command acts on: `--project <id>`, else the lab Kovo booted for the current folder, else the app
 * `kovo setup` chose (`project-resolve.mjs`).
 * @returns {Promise<PersonaProject>}
 */
export async function personaProject(ctx, flags) {
  if (flags.project !== undefined) {
    if (!UUID_RE.test(flags.project)) throw usage('--project must be a project id (UUID).', 'kovo runs list --json')
    return { projectId: flags.project, source: 'flag' }
  }
  const found = await resolveProject(ctx, resolveHome(ctx, flags.dir))
  switch (found.kind) {
    case 'lab':
    case 'running_url':
      if (UUID_RE.test(found.projectId)) return { projectId: found.projectId, source: found.kind }
      break
    case 'none':
      break
    default:
      throw new Error(`Unknown project kind: ${JSON.stringify(found)}`)
  }
  throw usage(
    'No project: pass --project <id> (project ids are in kovo runs list --json), or run this in the repo of a lab '
      + 'Kovo booted.',
    'kovo runs list --json',
  )
}

function noPositionals(positionals) {
  if (positionals.length) throw usage(`Unexpected argument "${positionals[0]}".`, 'kovo persona --help')
}

export function personaRef(positionals, sub) {
  const ref = positionals[0]
  if (!ref) throw usage(`Name the persona: kovo persona ${sub} <handle|id>.`, 'kovo persona list --json')
  return String(ref)
}

/** Look up one persona of the project by handle or id. */
async function findPersona(ctx, conn, project, ref) {
  return pickPersona(await rpcCall(ctx, conn, 'projectData', { projectId: project.projectId }), project, ref)
}

/** One persona of a `projectData()` result by handle or id. @returns {PersonaView} */
export function pickPersona(detail, project, ref) {
  const personas = personaViews(detail)
  const resolved = resolvePersonaRefs(personas, [ref])
  if (resolved.kind === 'unknown') {
    const known = personas.map(p => p.handle).join(', ') || 'none yet'
    throw usage(`No persona "${ref}" in project ${project.projectId} (its personas: ${known}).`,
      `kovo persona list --project ${project.projectId} --json`)
  }
  return resolved.personas[0]
}

const describe = p => {
  const plan = p.entitlement === null ? '' : `, subscribed to ${p.entitlement.price} (${p.entitlement.status})`
  const by = p.signInWith === 'username' ? ' by username' : ''
  return `${p.handle} (${p.authKind}${by}${p.tenantRef ? `, tenant ${p.tenantRef}` : ''}${plan})`
}

/** The last sign-in check in one word. @param {import('./persona-scan.mjs').PersonaSignIn} signIn */
function signInCell(signIn) {
  switch (signIn.state) {
    case 'working':
      return 'ok'
    case 'untested':
      return 'not tested'
    case 'failing':
      return signIn.outcome
    default:
      throw new CliError(`Unexpected sign-in state: ${JSON.stringify(signIn)}`)
  }
}

/** `kovo persona list [--project <id>] [--json]`. */
export function cmdPersonaList(ctx, flags, positionals) {
  return agentCommand(ctx, flags, 'persona list', async emit => {
    noPositionals(positionals)
    const project = await personaProject(ctx, flags)
    const personas = personaViews(await rpcCall(ctx, connect(ctx, flags), 'projectData', { projectId: project.projectId }))
    const coverage = personaCoverage(personas, project.projectId)
    const data = { projectId: project.projectId, projectSource: project.source, personas, coverage }
    if (emit) {
      if (!personas.length) {
        return emit('ok', `Project ${project.projectId} has no test accounts yet. Add one with kovo persona add.`, data)
      }
      // The coverage note is said once, in data.coverage.hint.
      const thin = coverage.hint ? ` Coverage is ${coverage.kind}: read data.coverage.hint.` : ''
      const message = `Project ${project.projectId} has ${personas.length} test account(s): `
        + `${personas.map(describe).join(', ')}. Scan signed in with kovo scan --persona <handle>.${thin}`
      return emit('ok', message, data)
    }
    if (!personas.length) {
      ctx.out(`No test accounts yet in project ${project.projectId}. Add one with \`kovo persona add\`.`)
      return 0
    }
    ctx.out(table(personas.map(p => [p.handle, p.authKind, p.tenantRef ?? '', p.privilege ?? '', p.entitlement?.price ?? '', p.roleLabel,
      signInCell(p.signIn), p.id]), ['HANDLE', 'KIND', 'TENANT', 'PRIVILEGE', 'PLAN', 'ROLE', 'SIGN-IN', 'ID']))
    return 0
  })
}

/** The same `persona add` the agent ran, with `--secret-prompt`, for the user to run in their own terminal. */
function userPromptCommand(ctx, flags, project) {
  const parts = ['persona', 'add', '--project', project.projectId]
  for (const name of ['handle', 'kind', 'email', 'username', 'login-url', 'sign-in-via', 'adapter', 'header-name', 'role', 'tenant', 'privilege',
    'verify-path']) {
    if (flags[name] !== undefined) parts.push(`--${name}`, userShellQuote(ctx, String(flags[name])))
  }
  for (const origin of flags.origin ?? []) parts.push('--origin', userShellQuote(ctx, origin))
  parts.push('--secret-prompt')
  return userKovoCommand(ctx, parts.join(' ')).command
}

/**
 * Read the persona secret from exactly one source: stdin or the hidden prompt.
 * @param {Record<string, any>} flags @param {SecretIo} io @returns {Promise<SecretRead>}
 */
async function readSecret(flags, io) {
  if (flags['secret-stdin']) {
    const read = await io.readStdin()
    if (read.kind === 'tty') {
      throw usage('--secret-stdin reads a piped secret (kovo persona add … --secret-stdin < file), not the keyboard. '
        + 'To type it, run the command with --secret-prompt instead.', 'kovo persona add --help')
    }
    const value = read.text.replace(/\r?\n$/, '')
    if (!value.trim()) throw usage('--secret-stdin read an empty secret.', 'kovo persona add --help')
    return { kind: 'secret', value }
  }
  if (!flags['secret-prompt']) return { kind: 'missing', reason: 'This persona needs its secret (password, cookie or token).' }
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

/** `--verify-path` names a path on the app (a leading `//` would name another host). */
function checkVerifyPath(path, hint) {
  if (path !== undefined && (!path.startsWith('/') || path.startsWith('//'))) {
    throw usage('--verify-path must be a path on the app that starts with "/" (for example /account).', hint)
  }
}

/** Validate the `add` flags before any server call; returns the persona kind (`storage_state` for a browser session). */
function checkAddFlags(flags) {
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
  if (flags['storage-state'] !== undefined) {
    if (flags.kind !== undefined) throw usage('--storage-state is its own kind of persona: drop --kind.', example)
    if (flags['secret-stdin'] || flags['secret-prompt']) {
      throw usage('--storage-state holds the signed-in session: drop --secret-stdin/--secret-prompt.', example)
    }
    for (const name of ['email', 'username', 'login-url', 'sign-in-via', 'adapter', 'header-name']) {
      if (flags[name] !== undefined) throw usage(`--${name} does not apply to --storage-state.`, example)
    }
    return 'storage_state'
  }
  if (!SECRET_KINDS.includes(flags.kind)) {
    throw usage(`--kind must be one of ${SECRET_KINDS.join('|')} (or pass --storage-state <file>).`, example)
  }
  const loginOnly = ['email', 'username', 'login-url', 'sign-in-via', 'adapter']
  if (flags.kind === 'login') {
    if (flags.email !== undefined && flags.username !== undefined) {
      throw usage('Use either --email or --username: the one the app\'s sign-in form asks for.', example)
    }
    if (!flags.email && !flags.username) {
      throw usage('--kind login needs the account to sign in as: --email, or --username when the app signs in by username.', example)
    }
    const loginUrl = flags['login-url']
    if (loginUrl !== undefined && !(URL.canParse(loginUrl) && ['http:', 'https:'].includes(new URL(loginUrl).protocol))) {
      throw usage(`--login-url must be the sign-in page's absolute URL (got "${loginUrl}"). Pass it only when the sign-in `
        + 'page is not at the app root: the lab origin (data.origin of kovo lab boot --json) plus its path, for example '
        + '--login-url <origin>/account/login.', example)
    }
    if (flags.adapter !== undefined && !LOGIN_ADAPTERS.includes(flags.adapter)) {
      throw usage(`--adapter must be ${LOGIN_ADAPTERS.join(' or ')}.`, example)
    }
    const via = flags['sign-in-via']
    if (via !== undefined && !SIGN_IN_VIA.includes(via)) {
      throw usage("--sign-in-via must be sso (the lab's sign-in provider) or form (the app's own sign-in form).", example)
    }
    if (via === 'sso' && flags.adapter === 'json') {
      throw usage('--sign-in-via sso signs in with a browser: drop --adapter json.', example)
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
 * @param {string | undefined} loginUrl checked by {@link checkAddFlags} @param {string[]} origins the persona's origins
 */
function checkLoginUrlOrigin(loginUrl, origins) {
  if (loginUrl === undefined) return
  const url = new URL(loginUrl)
  if (origins.includes(url.origin)) return
  const expected = origins.join(' or ')
  const fixed = `--login-url ${origins[0]}${url.pathname}${url.search}`
  throw usage(`--login-url ${loginUrl} is not on this persona's origin (${expected}), so Kovo would never sign in there. `
    + `Use the lab origin from data.origin of kovo lab boot --json: ${fixed}`, `kovo persona add … ${fixed}`)
}

/**
 * The lab a command here acts on (`project-resolve.mjs`), when it is the persona's project (null otherwise).
 * @param {{ cwd: string, platform: string, now: () => number }} ctx @param {string} home @param {PersonaProject} project
 * @returns {Promise<import('./project-resolve.mjs').ProjectLab | null>}
 */
export async function personaLab(ctx, home, project) {
  const found = await resolveProject(ctx, home)
  return found.kind === 'lab' && found.projectId === project.projectId ? found.lab : null
}

/**
 * The lab's Clerk (`lab-clerk.mjs`) when the persona's project is the lab a command here acts on: its
 * Frontend API is (re)registered as the project's sign-in provider (the server attaches it to the persona as an
 * auth-only origin, never one of the persona's origins), and `--create-in-clerk` creates the user with the lab's
 * secret key.
 * @param {Parameters<typeof personaLab>[0]} ctx @param {string} home @param {PersonaProject} project
 * @returns {Promise<import('./lab-clerk.mjs').PersonaClerk>}
 */
async function labClerk(ctx, home, project) {
  const lab = await personaLab(ctx, home, project)
  return lab === null ? { kind: 'none' } : personaClerk(home, lab.name, lab.repo)
}

/**
 * Whether a login account signs in through the lab's sign-in provider: as `--sign-in-via` says, else when
 * `signIn.accounts` of the lab file lists its email (what that provider signs in). `signInVia` is what the server stores:
 * the account's own `provider` there, else `sso` for whichever the sign-in page leads to.
 * @param {Parameters<typeof personaLab>[0]} ctx @param {Record<string, any>} flags @param {string} home
 * @param {PersonaProject} project @returns {Promise<{ kind: 'no' }
 *   | { kind: 'asked' | 'listed', signInVia: 'sso' | import('./lab-idp.mjs').SignInKind }>}
 */
async function viaSignInProvider(ctx, flags, home, project) {
  const asked = flags['sign-in-via']
  if (asked === 'form' || flags.adapter === 'json') return { kind: 'no' }
  const lab = await personaLab(ctx, home, project)
  const signIn = lab === null ? null : readLabSignIn(lab.repo)
  const account = signIn?.kind === 'on' ? signIn.accounts.find(a => a.email === flags.email) : undefined
  if (asked === undefined && account === undefined) return { kind: 'no' }
  return { kind: asked === undefined ? 'listed' : 'asked', signInVia: account?.provider ?? 'sso' }
}

/** A Playwright `storageState.json` export, sent as-is; its contents never reach an error message. */
function readStorageState(ctx, path) {
  const file = isAbsolute(path) ? path : resolve(ctx.cwd, path)
  let text
  try {
    text = ctx.readTextFile(file)
  } catch (error) {
    throw usage(`Cannot read --storage-state ${file} (${error?.code ?? 'read failed'}).`, 'kovo persona add --help')
  }
  let parsed
  try {
    parsed = JSON.parse(text)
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

/**
 * `--create-in-clerk`, after the persona is registered: create the user in the lab's Clerk app with the persona's
 * password. When Clerk refuses, the persona is removed again, so no persona is left without a Clerk user (and no Clerk
 * user is ever left with a password nobody knows).
 * @param {SecretIo} io @param {string} secretKey @param {string} email @param {string} password
 * @param {() => Promise<unknown>} removePersona
 */
async function createClerkUserForPersona(io, secretKey, email, password, removePersona) {
  const user = await createClerkUser(io.fetch, secretKey, email, password)
  if (user.kind === 'ready') return
  const undone = await removePersona().then(() => 'Kovo removed the persona it had just added',
    error => `Kovo could not remove the persona it had just added (${scrub(error?.message ?? error, password)}): remove it `
      + 'with kovo persona remove')
  throw new CliError(`${user.reason}. ${undone}.`, { hint: 'kovo persona add --help' })
}

/**
 * What `--create-in-clerk` did, and in whose Clerk instance. Without a registered sign-in provider (`signIn` null: no
 * publishable key at hand) it promises no answered code.
 * @param {Extract<import('./lab-clerk.mjs').PersonaClerk, { kind: 'clerk' }>} clerk @param {string} email
 */
function clerkUserNote(clerk, email) {
  const made = ` Kovo created the Clerk user ${email} (a Clerk test address)`
  if (clerk.devApp === 'kovo') return `${made}.`
  const code = clerk.signIn === null ? '' : ", and Kovo answers its email-code step with Clerk's fixed development code"
  return `${made} in your own Clerk development instance, where it stays until you delete it. Clerk sends no email to a `
    + `+clerk_test address${code}.`
}

/** Replace every occurrence of the secret in a server message before it is shown. */
const scrub = (text, secret) => (secret ? String(text).split(secret).join('[redacted]') : String(text))

/**
 * `kovo persona add …`: register one test account on the project. Without a secret source (or with
 * `--secret-prompt` and no terminal) it stops with `needs_human` and the exact command the user runs themselves.
 * @param {SecretIo} [io]
 */
export function cmdPersonaAdd(ctx, flags, positionals, io = PROCESS_IO) {
  return agentCommand(ctx, flags, 'persona add', async agentEmit => {
    const emit = agentEmit ?? textEmit(ctx)
    noPositionals(positionals)
    const kind = checkAddFlags(flags)
    const project = await personaProject(ctx, flags)
    const conn = connect(ctx, flags)
    const detail = await rpcCall(ctx, conn, 'projectData', { projectId: project.projectId })
    const origins = flags.origin?.length
      ? [...new Set(flags.origin.map(o => normalizeOrigin(o)))]
      : (detail?.assets ?? []).filter(a => !a?.thirdParty && typeof a?.origin === 'string').map(a => a.origin)
    if (!origins.length) throw usage(`Project ${project.projectId} has no origins yet: pass --origin <url>.`, 'kovo persona add --help')
    checkLoginUrlOrigin(flags['login-url'], origins)
    const clerk = await labClerk(ctx, resolveHome(ctx, flags.dir), project)
    if (flags['create-in-clerk'] && clerk.kind === 'none') {
      throw usage('--create-in-clerk needs a lab that runs Clerk in test mode (`kovo lab vendor clerk --use test`, then '
        + '`kovo lab boot --json`): run it in that lab\'s repo.', 'kovo lab boot --json')
    }
    // `kovo lab boot` registers it too; again here for a lab booted by an older Kovo (idempotent).
    if (clerk.kind === 'clerk' && clerk.signIn !== null) {
      const signIn = await registerLabSignIn((name, data) => rpcCall(ctx, conn, name, data), project.projectId, clerk.signIn)
      if (signIn.kind === 'failed') throw new CliError(signIn.reason, { hint: 'kovo lab boot --json' })
    }
    // A Clerk test address: Kovo's sign-in answers its email-code step with Clerk's fixed development code.
    const email = flags['create-in-clerk'] ? clerkTestAddress(flags.email) : flags.email
    // The server keeps the sign-in name in `email`, whichever it is; `signInWith` marks a username.
    const signInName = flags.username === undefined ? { email } : { email: flags.username, signInWith: 'username' }
    const roleLabel = flags.role ?? flags.privilege ?? ''
    const base = {
      requestId: randomUUID(), projectId: project.projectId, handle: flags.handle, roleLabel,
      tenantRef: flags.tenant ?? null, privilege: flags.privilege ?? null, originAllowlist: origins, canaryMarkers: [],
    }
    const verifyPath = flags['verify-path'] === undefined ? {} : { verifyPath: flags['verify-path'] }
    let created
    /** @type {string | null} */
    let sentKey = null
    const viaProvider = kind === 'login' ? await viaSignInProvider(ctx, flags, resolveHome(ctx, flags.dir), project) : { kind: /** @type {const} */ ('no') }
    if (kind === 'storage_state') {
      const storageState = readStorageState(ctx, flags['storage-state'])
      created = await rpcCall(ctx, conn, 'registerBrowserSessionPersona', { ...base, storageState, ...verifyPath })
    } else {
      const secret = clerk.kind === 'clerk' && flags['create-in-clerk']
        ? { kind: /** @type {const} */ ('secret'), value: newClerkPassword() }
        : await readSecret(flags, io)
      if (secret.kind === 'missing') {
        const command = userPromptCommand(ctx, flags, project)
        // The line itself is said once, as the remediation command (a terminal prints it under the message).
        const message = `${secret.reason} The user (not the agent) runs the line below in their own terminal and types `
          + 'it at a hidden prompt. Agents: relay that line in full and wait; never ask for the secret in chat or '
          + 'put it on a command line.'
        return emit('needs_human', message, { projectId: project.projectId, handle: flags.handle },
          [{ text: 'The user runs this in their own terminal', command }])
      }
      const loginConfig = {
        adapter: flags.adapter ?? 'browser_session', ...signInName,
        ...(viaProvider.kind === 'no' ? {} : { signInVia: viaProvider.signInVia }),
        ...(flags['login-url'] === undefined ? {} : { loginUrl: flags['login-url'] }), ...verifyPath,
      }
      const input = {
        ...base, authKind: kind, secret: secret.value,
        ...(kind === 'login' ? { loginConfig } : verifyPath), ...(kind === 'header' ? { headerName: flags['header-name'] } : {}),
      }
      try {
        created = await rpcCall(ctx, conn, 'registerPersona', input)
      } catch (error) {
        throw new CliError(scrub(error?.message ?? error, secret.value), { exitCode: error?.exitCode ?? 1, hint: error?.hint })
      }
      sentKey = sentCredentialKey(kind, flags['header-name'], secret.value)
      if (clerk.kind === 'clerk' && flags['create-in-clerk'] && typeof created?.id === 'string') {
        const personaId = created.id
        await createClerkUserForPersona(io, clerk.secretKey, email, secret.value, () =>
          rpcCall(ctx, conn, 'removePersona', { requestId: randomUUID(), projectId: project.projectId, personaId }))
      }
    }
    if (typeof created?.id !== 'string') throw new CliError('The Kovo server returned no persona id.')
    // The register RPCs return only { id, handle }: read the stored persona back so the envelope is complete.
    const stored = await rpcCall(ctx, conn, 'projectData', { projectId: project.projectId })
    const persona = pickPersona(stored, project, created.id)
    const personas = personaViews(stored)
    const sent = sentKey === null ? {} : { [persona.id]: sentKey }
    const duplicate = duplicateOf(personas, persona.id, sent)
    const data = {
      projectId: project.projectId, persona, duplicateOf: duplicateHandles(duplicate),
      coverage: personaCoverage(personas, project.projectId, sent),
    }
    const test = `kovo persona test ${persona.handle} --project ${project.projectId}`
    const clerkUser = clerk.kind === 'clerk' && flags['create-in-clerk'] ? clerkUserNote(clerk, email) : ''
    const noRole = roleLabel.trim() === '' ? ' It has no role label: --privilege or --role sets one.' : ''
    const provider = viaProvider.kind === 'listed'
      ? ` Kovo signs it in through the lab's ${viaProvider.signInVia === 'sso' ? '' : `${viaProvider.signInVia} `}sign-in provider, `
        + 'because `signIn.accounts` in .kovo/lab.json lists it.' : ''
    const message = `Added persona ${describe(persona)} to project ${project.projectId}.${duplicateSentence(persona.handle, duplicate)}`
      + `${noRole}${clerkUser}${provider} Check that it signs in: ${test}`
    return emit('ok', message, data,
      [...duplicateFix(persona.handle, duplicate, project.projectId), { text: 'Check that the persona signs in', command: test }])
  })
}

/** `kovo persona remove <handle|id> [--project <id>] [--json]`. */
export function cmdPersonaRemove(ctx, flags, positionals) {
  return agentCommand(ctx, flags, 'persona remove', async agentEmit => {
    const emit = agentEmit ?? textEmit(ctx)
    const ref = personaRef(positionals, 'remove')
    const project = await personaProject(ctx, flags)
    const conn = connect(ctx, flags)
    const persona = await findPersona(ctx, conn, project, ref)
    await rpcCall(ctx, conn, 'removePersona', { requestId: randomUUID(), projectId: project.projectId, personaId: persona.id })
    return emit('ok', `Removed persona ${persona.handle} from project ${project.projectId}.`,
      { projectId: project.projectId, persona })
  })
}

/**
 * What to check before the secret: the sign-in page only for a persona that has one (a cookie, bearer or header persona
 * never opens it). @param {PersonaView} persona
 */
function checkFirst(persona) {
  const verify = '--verify-path is a page only signed-in users can open'
  return persona.authKind === 'login' ? `--login-url is the absolute URL of the sign-in page and ${verify}` : verify
}

const TOKEN_ACCOUNTS = '"Token accounts for an API that ignores cookies" in '
  + 'https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/test-accounts.md'

/**
 * What the checked page refused after Kovo signed in: the `session` (401: it may not read the browser's), or this
 * `account` (403: it knows who asks and says no). `none`: the sign-in itself failed, or nothing proves it worked. The
 * server opens that page (and so reports its status) only after the sign-in step succeeded, and a sign-in that failed on a
 * step carries what the browser saw there. A stored credential (cookie, header, imported session) never signed in here.
 * @param {SignInCheck} check @param {PersonaView} persona @returns {'none' | 'session' | 'account'}
 */
function refusedAfterSignIn(check, persona) {
  if (persona.authKind !== 'login' || persona.accountKey === null) return 'none'
  const seen = check.signIn
  const signedIn = seen === null || (seen.step === 'completion' && seen.errorResponses.length === 0
    && seen.httpStatus !== null && seen.httpStatus >= 200 && seen.httpStatus < 300)
  if (!signedIn) return 'none'
  if (check.httpStatus === 403 && check.outcome === 'rejected')
    return persona.adapter === 'browser_session' || persona.adapter === 'json' ? 'account' : 'none'
  const unread = check.httpStatus === 401 && (check.outcome === 'expired' || check.outcome === 'rejected')
  return unread && persona.adapter === 'browser_session' ? 'session' : 'none'
}

/**
 * The next step for a failed sign-in, from the server's outcome alone: only an explicit refusal of the credentials
 * (`rejected`, unless {@link refusedAfterSignIn}) points at the secret; the rest name what else to check first.
 * @param {string} outcome @param {PersonaView} persona
 */
function signInNextStep(outcome, persona) {
  switch (outcome) {
    case 'rejected':
      return 'The app refused these credentials: if the secret is wrong or expired, remove the persona and add it '
        + 'again with a fresh secret.'
    case 'expired':
      return 'No signed-in session reached the page (no session was issued, the session cookie was dropped, or the '
        + `app redirected back to sign-in). Check that ${checkFirst(persona)} before changing the secret.`
    case 'rate_limited':
      return 'Keep the persona and its secret.'
    case 'blocked':
      return 'The app blocked the sign-in (for example a CAPTCHA, MFA or a locked account): resolve that on the '
        + 'account, then test again.'
    default:
      return `Fix the cause named above, check that ${checkFirst(persona)}, then test again; only if it points at the `
        + 'credentials, remove the persona and add it again with a fresh secret.'
  }
}

/**
 * The remediation for a failed sign-in, matching {@link signInNextStep}: only a refusal of the credentials
 * (`rejected`) removes the persona to add it again; every other outcome fixes the cause, then tests again.
 * @param {string} outcome @param {PersonaView} persona @param {string[]} handles every persona the fix is for
 * @param {string} projectId @param {string} retry the same test again
 */
function signInRemediation(outcome, persona, handles, projectId, retry) {
  const again = `kovo persona test ${handles.join(' ')} --project ${projectId}`
  switch (outcome) {
    case 'rejected':
      return removeEach(handles, projectId, 'Remove the persona, then add it again with the right secret')
    case 'expired':
      return [{ text: `Test again against a page only signed-in users can open: ${again} --verify-path /<path>`
        + (persona.authKind === 'login'
          ? '; if the sign-in page is not the app root, remove the persona and add it again with --login-url <data.origin>/<path>'
          : ''),
      command: null }]
    case 'blocked':
      return [{ text: 'Resolve the block on the account, then test again', command: retry }]
    default:
      return [{ text: 'Fix what Kovo observed, then test again', command: retry }]
  }
}

/**
 * @typedef {{ outcome: string, origin: string | null, path: string | null, httpStatus: number | null,
 *   retryAfterSec: number | null, signIn: import('./persona-sign-in-observed.mjs').SignInObservation | null }} SignInCheck
 *   `path` and `httpStatus`: the check page and its own status, null when it was never opened (a sign-in that failed first
 *   has its page and status in `signIn`); `outcome` is the server's, or `page_refused` ({@link refusedAfterSignIn} `account`); `retryAfterSec`: the wait the server asked for on a `rate_limited` outcome, null when it named none
 * @typedef {import('./persona-test-output.mjs').Said & { facts: string | null }} SignInWords
 *   `facts`: what a repeated account's message says before its duplicate advice, when the message's own advice is about the
 *   secret, else null; never the words of an error the server threw, whose advice contradicts the duplicate's
 * @typedef {{ status: import('./persona-test-output.mjs').TestStatus, check: SignInCheck,
 *   say: (handles: string[]) => SignInWords }} SignInVerdict `say`: the words for every persona with this same verdict
 * @typedef {{ waitedSec: number, retried: true }} RateLimitWait the app rate limited the first check, Kovo waited as long as
 *   it asked and checked again (the verdict is the second check's)
 * @typedef {{ persona: PersonaView, verdict: SignInVerdict, rateLimit: RateLimitWait | null }} CheckedPersona
 */

/** A check that never opened a page. @param {string} outcome @returns {SignInCheck} */
const unopenedCheck = outcome =>
  ({ outcome, origin: null, path: null, httpStatus: null, retryAfterSec: null, signIn: null })

/**
 * The verdict of a persona whose sign-in email or username another persona already has: Kovo asks for no sign-in, which
 * would only spend the app's own sign-in limit. Null for any other persona. {@link withDuplicate} adds the account and the fix.
 * @param {PersonaView[]} personas @param {PersonaView} persona @returns {SignInVerdict | null}
 */
function knownRepeat(personas, persona) {
  if (!repeatsSignInName(personas, persona)) return null
  return { status: 'error', check: unopenedCheck('duplicate'), say: handles => {
    const facts = `Kovo did not sign ${handles.join(', ')} in, because the project already has `
      + (handles.length === 1 ? 'this account.' : 'these accounts.')
    return { message: facts, fixes: [], facts }
  } }
}

/** How long the server may take: a sign-in check signs in twice when one sign-in cannot tell the session headers. */
const SIGN_IN_CHECK_RPC_TIMEOUT_MS = 180_000

/**
 * Sign in as one persona on the server and say its verdict (`ok` signed in; `inconclusive` looked like anonymous;
 * anything else failed).
 * @param {PersonaView} persona @param {'quote' | 'refer'} words how a provider's own message is said
 * @returns {Promise<SignInVerdict>}
 */
async function checkSignIn(ctx, conn, flags, project, persona, words) {
  const path = flags['verify-path']
  const testAgain = (/** @type {string[]} */ handles) => `kovo persona test ${handles.join(' ')} --project ${project.projectId}`
  // The same check once more; a page this test named is saved only when it passes.
  const retry = (/** @type {string[]} */ handles) =>
    (path === undefined ? testAgain(handles) : `${testAgain(handles)} --verify-path ${userShellQuote(ctx, path)}`)
  let result
  try {
    result = await rpcCall(ctx, conn, 'testPersonaAuthAction', {
      projectId: project.projectId, personaId: persona.id,
      ...(flags.origin === undefined ? {} : { origin: normalizeOrigin(flags.origin) }), ...(path === undefined ? {} : { path }),
    }, { timeoutMs: SIGN_IN_CHECK_RPC_TIMEOUT_MS })
  } catch (error) {
    // The sign-in itself threw on the server: report its words (no internal RPC name) as a failed check.
    if (!(error instanceof RpcServerError)) throw error
    // The server's words are said once, in the message.
    return { status: 'error', check: unopenedCheck('failed'), say: handles => ({
      message: `${subject(handles)} did not sign in: ${error.message} ${signInNextStep('failed', persona)}`,
      fixes: signInRemediation('failed', persona, handles, project.projectId, retry(handles)),
      facts: `${subject(handles)} did not sign in.`,
    }) }
  }
  const check = {
    outcome: String(result?.outcome ?? 'failed'), origin: result?.origin ?? null, path: result?.path ?? null,
    httpStatus: typeof result?.status === 'number' ? result.status : null,
    retryAfterSec: typeof result?.retryAfterSec === 'number' ? result.retryAfterSec : null,
    signIn: parseSignInObservation(result?.signIn),
  }
  // The server's observation (`authHint`) is said once, in the message.
  const hint = typeof result?.authHint === 'string' && result.authHint ? result.authHint : null
  const where = `${check.origin ?? ''}${check.path ?? ''} (HTTP ${check.httpStatus ?? '?'})`
  if (check.outcome === 'ok') {
    return { status: 'ok', check, say: handles => ({
      message: `${subject(handles)} ${handles.length === 1 ? 'signs' : 'sign'} in: ${where} differs from a signed-out request.`,
      fixes: [], facts: null,
    }) }
  }
  if (check.outcome === 'inconclusive') {
    const login = persona.authKind === 'login'
    return { status: 'inconclusive', check, say: handles => ({
      message: `${subject(handles)} reached ${where}, but the page looks the same signed out, so Kovo cannot tell whether the `
        + `sign-in worked.${login ? " If the app's API does not read the browser session, a token account works." : ''}`,
      fixes: [{
        text: `Retry with a page only signed-in users can open: ${testAgain(handles)} --verify-path /<path>`
          + (login ? ` (if the API takes only a token in a header, see ${TOKEN_ACCOUNTS})` : ''),
        command: null,
      }],
      facts: null,
    }) }
  }
  if (check.outcome === 'refused') {
    // A policy refusal: Kovo never sent the secret, so the secret is not the problem.
    return { status: 'error', check, say: handles => ({
      message: `Kovo refused to send the credentials of ${handles.join(', ')} to ${check.origin ?? 'the origin'}; `
        + `the secret was never sent and is not the problem. ${hint ?? ''}`.trimEnd(),
      fixes: [{ text: 'Sign in through the lab origin (http://<service>:<port> on a local-lab project) or an HTTPS origin, '
        + `then retry: ${testAgain(handles)}`, command: null }],
      facts: null,
    }) }
  }
  const observed = hint ? ` Kovo observed: ${hint}.`.replace(/\.\.$/, '.') : ''
  if (check.outcome === 'rate_limited') {
    const wait = check.retryAfterSec === null ? 'Wait until the app accepts sign-ins again' : `Wait ${check.retryAfterSec} seconds`
    return { status: 'error', check, say: handles => ({
      message: `${subject(handles)} ${handles.length === 1 ? 'was' : 'were'} not checked (rate_limited).${observed} `
        + signInNextStep(check.outcome, persona),
      fixes: [{ text: `${wait}, then test again`, command: retry(handles) }], facts: null,
    }) }
  }
  // A browser sign-in that stopped on a step says where, and its fix names that step's next move. An agent envelope
  // already carries the provider's own message in data.check.signIn, so only a human line quotes it.
  const signIn = check.signIn
  const saw = signIn === null ? '' : ` ${describeSignInObservation(signIn, words)}`
  if (signIn !== null && signInObservationFix(signIn, [persona.handle], project.projectId) !== null) {
    return { status: 'error', check, say: handles => ({
      message: `${subject(handles)} did not sign in (${check.outcome}).${observed}${saw}`,
      fixes: signInObservationFix(signIn, handles, project.projectId) ?? [], facts: null,
    }) }
  }
  const refused = refusedAfterSignIn(check, persona)
  if (refused === 'account') {
    // The server's hint for a 403 blames the credentials, which the finished sign-in proved right.
    return { status: 'error', check: { ...check, outcome: 'page_refused' }, say: handles => ({
      message: `${subject(handles)} signed in; ${where} refused ${handles.length === 1 ? 'this persona' : 'these personas'} `
        + '(likely the role), so the sign-in page and the secret are not the problem.',
      fixes: [{
        text: `Test a page this role may open: ${testAgain(handles)} --verify-path /<path>`, command: null,
      }],
      facts: null,
    }) }
  }
  if (refused === 'session') {
    return { status: 'error', check, say: handles => ({
      message: `${subject(handles)} signed in, but ${where} refused the session (${check.outcome}).${observed}${saw} `
        + 'The API may not read the browser session and take only a token in a header, so the sign-in page and the secret are '
        + 'not the problem.',
      fixes: [
        { text: `If the app's code reads a token there, add a token account: ${TOKEN_ACCOUNTS}`, command: null },
        { text: `Otherwise test a page the browser session opens: ${testAgain(handles)} --verify-path /<path>`, command: null },
      ],
      facts: null,
    }) }
  }
  // A check page that was never opened is not where the sign-in failed.
  const at = check.httpStatus === null ? '' : ` at ${where}`
  return { status: 'error', check, say: handles => {
    const facts = `${subject(handles)} did not sign in (${check.outcome})${at}.${observed}${saw}`
    return {
      message: `${facts} ${signInNextStep(check.outcome, persona)}`,
      fixes: signInRemediation(check.outcome, persona, handles, project.projectId, retry(handles)),
      facts: check.outcome === 'rejected' || check.outcome === 'failed' ? facts : null,
    }
  } }
}

/**
 * The words of a verdict for a persona that may repeat another one: when it does, a different user replaces the advice on
 * the secret, so only the facts stay.
 * @param {SignInVerdict} verdict @param {import('./persona-duplicates.mjs').Duplicate} duplicate
 * @returns {import('./persona-test-output.mjs').Say}
 */
function wordsBesideDuplicate(verdict, duplicate) {
  return handles => {
    const { message, fixes, facts } = verdict.say(handles)
    return duplicate.kind === 'repeat' && facts !== null ? { message: facts, fixes: [] } : { message, fixes }
  }
}

/**
 * Which of the just-checked personas repeat an account, read from the checks the server has just recorded. A failed check
 * clears who the persona was, so a failed one keeps the identity its last good check proved.
 * @param {PersonaView[]} before @param {PersonaView[]} after @param {CheckedPersona[]} done
 * @param {string} projectId @returns {import('./persona-test-output.mjs').TestedPersona[]}
 */
function markDuplicates(before, after, done, projectId) {
  const failed = new Set(done.filter(({ verdict }) => verdict.status !== 'ok').map(({ persona }) => persona.id))
  return done.map(({ persona, verdict, rateLimit }) => {
    const known = after.map(p => (p.id === persona.id && failed.has(p.id) ? before.find(b => b.id === p.id) ?? p : p))
    const duplicate = duplicateOf(known, persona.id)
    return {
      persona, status: verdict.status, check: verdict.check, say: wordsBesideDuplicate(verdict, duplicate),
      note: { message: duplicateSentence(persona.handle, duplicate), fixes: duplicateFix(persona.handle, duplicate, projectId) },
      rateLimit, duplicateOf: duplicateHandles(duplicate),
    }
  })
}

/**
 * Check several personas one after another, waiting as long as a rate-limiting server asks before the next sign-in. A
 * throttled persona is checked again after that wait; when the server throttles it even then, waiting as asked did not
 * help, so that is its verdict. A persona with a `known` verdict needs no sign-in, so nothing waits for it.
 * @param {PersonaView[]} personas @param {(persona: PersonaView) => SignInVerdict | null} known
 * @param {(persona: PersonaView) => Promise<SignInVerdict>} check @returns {Promise<CheckedPersona[]>}
 */
async function checkInTurn(ctx, personas, known, check) {
  const waitAsAsked = async (/** @type {number | null} */ seconds, /** @type {PersonaView} */ next) => {
    if (seconds === null) return
    ctx.err(`The app is rate limiting sign-ins: waiting ${seconds} s as it asked, then testing ${next.handle}.`)
    await ctx.sleep(seconds * 1000)
  }
  /** @type {CheckedPersona[]} */
  const done = []
  /** @type {number | null} */
  let asked = null
  for (const persona of personas) {
    const settled = known(persona)
    if (settled !== null) {
      done.push({ persona, verdict: settled, rateLimit: null })
      continue
    }
    await waitAsAsked(asked, persona)
    let verdict = await check(persona)
    /** @type {RateLimitWait | null} */
    let rateLimit = null
    if (verdict.check.retryAfterSec !== null) {
      rateLimit = { waitedSec: verdict.check.retryAfterSec, retried: true }
      await waitAsAsked(verdict.check.retryAfterSec, persona)
      verdict = await check(persona)
    }
    asked = verdict.check.retryAfterSec
    done.push({ persona, verdict, rateLimit })
  }
  return done
}

/**
 * `kovo persona test <handle|id>... [--origin <url>] [--verify-path <path>]`: check that each named persona signs in.
 * The answer groups the personas that share an outcome and its advice (persona-test-output.mjs), with the wait of a
 * rate-limited one in its entry's `rateLimit`. A persona whose sign-in email or username another one has is reported as its
 * duplicate without a sign-in.
 */
export function cmdPersonaTest(ctx, flags, positionals) {
  return agentCommand(ctx, flags, 'persona test', async agentEmit => {
    const emit = agentEmit ?? textEmit(ctx)
    personaRef(positionals, 'test')
    checkVerifyPath(flags['verify-path'], 'kovo persona test --help')
    const project = await personaProject(ctx, flags)
    const conn = connect(ctx, flags)
    const detail = await rpcCall(ctx, conn, 'projectData', { projectId: project.projectId })
    const named = positionals.map(ref => pickPersona(detail, project, String(ref)))
    const personas = [...new Map(named.map(p => [p.id, p])).values()]
    const words = agentEmit === null ? 'quote' : 'refer'
    const check = (/** @type {PersonaView} */ persona) => checkSignIn(ctx, conn, flags, project, persona, words)
    const before = personaViews(detail)
    const known = (/** @type {PersonaView} */ persona) => knownRepeat(before, persona)
    const checked = personas.length === 1
      ? [{ persona: personas[0], verdict: known(personas[0]) ?? await check(personas[0]), rateLimit: null }]
      : await checkInTurn(ctx, personas, known, check)
    const after = personaViews(await rpcCall(ctx, conn, 'projectData', { projectId: project.projectId }))
    const done = markDuplicates(before, after, checked, project.projectId)
    const report = personaTestReport(done, project.projectId, agentEmit === null ? 'terminal' : 'envelope')
    return emit(report.status, report.message, report.data, report.fixes)
  })
}
