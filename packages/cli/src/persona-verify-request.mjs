// What `kovo persona test` asks the app with: `--verify-path /<path>` opens a page, `--verify 'POST /<path>'` sends a
// read-only request for an app whose API takes no GET (tRPC, GraphQL, RPC). The coding agent picks it from the app's
// source; the server only compares the answer with a signed-out one. Leaf module: no I/O.
import { isPrintable, kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {{ method: 'POST', path: string, body: string, readOnly: true }} VerifyPost `readOnly` is the agent's word
 * @typedef {{ kind: 'saved' } | { kind: 'page', path: string } | { kind: 'post', request: VerifyPost }} VerifyTarget
 *   `saved`: nothing was named, so the server uses the request saved with the persona, else the app root
 * @typedef {{ text: string, command: string | null }} Fix
 */

const HELP = 'kovo persona test --help'

const usage = (/** @type {string} */ message, /** @type {string} */ hint) => new CliError(message, { exitCode: 8, hint })

/** A path or URL Kovo keeps and prints later holds no line break or other control character. */
export function checkPrintable(flag, value, hint) {
  if (value !== undefined && !isPrintable(value)) throw usage(`${flag} holds a line break or another invisible character.`, hint)
}

/** `--verify-path` names a path on the app (a leading `//` would name another host). */
export function checkVerifyPath(path, hint) {
  checkPrintable('--verify-path', path, hint)
  if (path !== undefined && (!path.startsWith('/') || path.startsWith('//'))) {
    throw usage('--verify-path must be a path on the app that starts with "/" (for example /account).', hint)
  }
}

/** A path still holding the `<path>` of a suggested command is no path. @param {string} path */
function checkFilledIn(path) {
  if (/[<>]/.test(path)) {
    throw usage(`Replace <path> in "${path}" with a path from the app's code: one it answers only for a signed-in user.`, HELP)
  }
}

/** The request the flags name. @param {Record<string, any>} flags @returns {VerifyTarget} */
export function verifyTarget(flags) {
  const { verify, 'verify-path': path, 'verify-body': body, 'verify-read-only': readOnly } = flags
  if (verify === undefined) {
    if (body !== undefined || readOnly) throw usage('--verify-body and --verify-read-only go with --verify \'POST /<path>\'.', HELP)
    if (path === undefined) return { kind: 'saved' }
    checkVerifyPath(path, HELP)
    checkFilledIn(path)
    return { kind: 'page', path }
  }
  if (path !== undefined) throw usage('Pass --verify or --verify-path, not both.', HELP)
  const [, method, target] = /^([A-Za-z]+) +(\/(?!\/)\S*)$/.exec(verify.trim()) ?? []
  if (target === undefined) throw usage('--verify is a method and a path on the app, for example \'POST /api/me\'.', HELP)
  checkPrintable('--verify', target, HELP)
  checkFilledIn(target)
  switch (method.toUpperCase()) {
    case 'GET':
      if (body !== undefined) throw usage('--verify-body goes with a POST: a GET has no body.', HELP)
      return { kind: 'page', path: target }
    case 'POST':
      break
    default:
      throw usage(`--verify takes GET or POST, not ${method.toUpperCase()}: a sign-in check only reads.`, HELP)
  }
  if (!readOnly) {
    throw usage(`Kovo did not send POST ${target}: it cannot see whether a POST changes data, and a check sends it several `
      + 'times, signed in and signed out. If the app\'s code shows that it only reads, pass --verify-read-only too (Kovo records that you '
      + 'said so); otherwise name another request.', HELP)
  }
  return { kind: 'post', request: { method: 'POST', path: target, body: jsonBody(body ?? '{}'), readOnly: true } }
}

/** @param {string} body */
function jsonBody(body) {
  try {
    JSON.parse(body)
  } catch {
    throw usage('--verify-body must be JSON, for example \'{}\'. PowerShell drops the quotes inside it: there, pipe the JSON to the '
      + 'command and pass --verify-body -.', HELP)
  }
  return body
}

/** The arguments that name this target again. @param {VerifyTarget} target @returns {string[]} */
export function verifyArgs(target) {
  switch (target.kind) {
    case 'saved':
      return []
    case 'page':
      return ['--verify-path', target.path]
    case 'post':
      return ['--verify', `POST ${target.request.path}`, '--verify-body', target.request.body, '--verify-read-only']
    default:
      throw new Error(`unexpected verify target ${JSON.stringify(target)}`)
  }
}

/**
 * The arguments that name the address of a request, when a check may go to another one by itself: the first address is where a named
 * request goes, and the `saved` one goes to its own.
 * @param {string | null | undefined} origin @param {import('./persona-scan.mjs').PersonaView} persona
 * @param {VerifyTarget['kind']} kind of the request in the same command @returns {string[]}
 */
export function originArgs(origin, { originAllowlist, verifyOrigin }, kind) {
  const at = originAllowlist.indexOf(origin ?? '')
  return at > 0 || (at === 0 && kind === 'saved' && verifyOrigin !== null) ? ['--origin', String(origin)] : []
}

/** The fields of the server's check input. @param {VerifyTarget} target */
export function verifyInput(target) {
  switch (target.kind) {
    case 'saved':
      return {}
    case 'page':
      return { path: target.path }
    case 'post':
      return { request: target.request }
    default:
      throw new Error(`unexpected verify target ${JSON.stringify(target)}`)
  }
}

/**
 * The two ways to name a better request, as commands for these accounts with only the app's own path left to fill in.
 * @param {{ platform: string }} ctx @param {string[]} again the arguments of `kovo persona test <handles> --project <id>`
 * @param {string} pageText what the page is for @param {string} [postPath] the path to POST to, when it is known
 * @returns {Fix[]}
 */
export function verifyFixes(ctx, again, pageText, postPath = '/<path>') {
  const page = verifyArgs({ kind: 'page', path: '/<path>' })
  const post = verifyArgs({ kind: 'post', request: { method: 'POST', path: postPath, body: '{}', readOnly: true } })
  return [
    { text: pageText, command: kovoCommand([...again, ...page], ctx) },
    { text: 'If the API takes only POST (tRPC, GraphQL, RPC), send a request the app\'s code shows only reads, best the one '
      + 'that returns the current user', command: kovoCommand([...again, ...post], ctx) },
  ]
}
