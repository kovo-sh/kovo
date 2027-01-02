// The one way the CLI asks another computer: through the proxy that HTTPS_PROXY and HTTP_PROXY name (either spelling), except
// for the hosts of NO_PROXY and this computer itself. Node.js does the work (`http.setGlobalProxyFromEnv`, 24.14 and newer);
// this module decides what it is told, and says in plain words when a proxy is the reason that a request failed. Kovo's own
// server is asked with `httpRequest` (`http.mjs`), which never uses a proxy.
//
// An address can hold a name and a password, so no text here has more of it than the host and port.
import http from 'node:http'
import https from 'node:https'
import { httpRequest } from './http.mjs'
import { assertNever, isLoopbackHostname } from './util.mjs'

/**
 * @typedef {Record<string, string | undefined>} Env
 * @typedef {{ kind: 'none' }
 *   | { kind: 'used', variable: string, address: string }
 *   | { kind: 'unused', variable: string, reason: string, fix: string }} ProxyUse what the CLI does with the proxy the user
 *   named; `address`: its host and port; `unused`: requests go out directly, and `reason` is a whole sentence
 * @typedef {{ kind: 'none' }
 *   | { kind: 'named', variable: string, https: URL, http: { variable: string, url: URL } | null }
 *   | { kind: 'unreadable', variable: string }
 *   | { kind: 'other_variable', variable: string }} Named
 */

/** A request that failed because of the proxy: the message says which one and why. */
export class ProxyError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message)
    this.name = 'ProxyError'
  }
}

/** The lower-case name wins, as in curl and Node.js. HTTP_PROXY is also the proxy for https when nothing else is: npm does so too. */
const HTTP_VARS = Object.freeze(['http_proxy', 'HTTP_PROXY'])
const HTTPS_VARS = Object.freeze(['https_proxy', 'HTTPS_PROXY', ...HTTP_VARS])
const ALL_VARS = Object.freeze(['all_proxy', 'ALL_PROXY'])
const NO_VARS = Object.freeze(['no_proxy', 'NO_PROXY'])
/** This computer, in the words of NO_PROXY. */
const THIS_COMPUTER = Object.freeze(['localhost', '.localhost', '127.0.0.1', '::1', '[::1]'])

/** @param {Env} env @param {readonly string[]} names */
const firstSet = (env, names) => names.find(name => (env[name] ?? '').trim() !== '')

/**
 * The address of an HTTP proxy, also without its `http://`. Null for anything else: a password with a bare `#`, `/` or `%` would
 * be cut in two, and a part of it would pass for the host.
 * @param {string | undefined} value @returns {URL | null}
 */
function proxyUrl(value) {
  const text = String(value).trim()
  const full = text.includes('://') ? text : `http://${text}`
  if (!URL.canParse(full)) return null
  const url = new URL(full)
  if (!['http:', 'https:'].includes(url.protocol) || url.pathname !== '/' || url.search !== '' || url.hash !== '') return null
  try {
    decodeURIComponent(url.username + url.password)
  } catch {
    return null
  }
  return url
}

/** The hosts of NO_PROXY; `*` is all of them. @param {Env} env */
const withoutProxy = env => (env[firstSet(env, NO_VARS) ?? ''] ?? '').split(/[\s,]+/).filter(Boolean)

/** @param {Env} env @returns {Named} */
function namedProxy(env) {
  if (withoutProxy(env).includes('*')) return { kind: 'none' }
  const variable = firstSet(env, HTTPS_VARS)
  if (variable === undefined) {
    const other = firstSet(env, ALL_VARS)
    return other === undefined ? { kind: 'none' } : { kind: 'other_variable', variable: other }
  }
  const https = proxyUrl(env[variable])
  if (https === null) return { kind: 'unreadable', variable }
  const plain = firstSet(env, HTTP_VARS)
  if (plain === undefined) return { kind: 'named', variable, https, http: null }
  const url = proxyUrl(env[plain])
  return url === null ? { kind: 'unreadable', variable: plain } : { kind: 'named', variable, https, http: { variable: plain, url } }
}

const nodeCanSwitch = () => typeof http.setGlobalProxyFromEnv === 'function'
/** Node.js 22.21 and 24.5 use the proxy only when they are started so; NO_PROXY is then the user's, without {@link THIS_COMPUTER}. */
const nodeStartedSo = () => process.env.NODE_USE_ENV_PROXY === '1' && process.allowedNodeEnvironmentFlags.has('--use-env-proxy')

/** What the CLI does with the proxy of `env`. @param {Env} env @returns {ProxyUse} */
export function proxyUse(env) {
  const named = namedProxy(env)
  switch (named.kind) {
    case 'none':
      return { kind: 'none' }
    case 'other_variable':
      return {
        kind: 'unused',
        variable: named.variable,
        reason: `Kovo does not use ${named.variable}, so its requests go out directly.`,
        fix: 'Set HTTPS_PROXY to the address of your HTTP proxy (http://host:port), then run setup again.',
      }
    case 'unreadable':
      return {
        kind: 'unused',
        variable: named.variable,
        reason: `${named.variable} is not the address of an HTTP proxy, so Kovo's requests go out directly.`,
        fix: `Set ${named.variable} to http://host:port (special characters in a name or password as %XX), then run setup again.`,
      }
    case 'named':
      if (nodeCanSwitch() || nodeStartedSo()) return { kind: 'used', variable: named.variable, address: named.https.host }
      return {
        kind: 'unused',
        variable: named.variable,
        reason: `The Node.js that runs Kovo (${process.versions.node}) is too old to use the proxy of ${named.variable}, so Kovo's ` +
          'requests go out directly.',
        fix: `Run the Kovo installer again with ${named.variable} set: it brings a Node.js that can. Or update yours to 24.14 or newer.`,
      }
    default:
      return assertNever(named, 'proxy setting')
  }
}

let told = false

/** Tell this process's Node.js about the proxy, once: the environment of a process does not change. @returns {Named} */
function useProxy() {
  const named = namedProxy(process.env)
  if (named.kind === 'named' && nodeCanSwitch() && !told) {
    http.setGlobalProxyFromEnv({
      https_proxy: named.https.href,
      ...(named.http === null ? {} : { http_proxy: named.http.url.href }),
      no_proxy: [...withoutProxy(process.env), ...THIS_COMPUTER].join(','),
    })
    told = true
  }
  return named
}

/** An error, its causes, and the errors of each address that was tried. @param {unknown} error @returns {any[]} */
function chain(error) {
  if (!(error instanceof Error)) return []
  return [error, ...chain(error.cause), ...(error instanceof AggregateError ? error.errors.flatMap(chain) : [])]
}

/** Whether a connection that failed was one to `proxy`. @param {any} error @param {URL} proxy @param {URL} target */
function isToProxy(error, proxy, target) {
  const portOf = (/** @type {URL} */ url) => url.port || (url.protocol === 'https:' ? '443' : '80')
  const host = proxy.hostname.replace(/^\[|\]$/g, '')
  if (error.syscall === 'getaddrinfo') return error.hostname === host
  if (error.syscall === 'connect') {
    return String(error.port) === portOf(proxy) && (error.address === host || portOf(proxy) !== portOf(target))
  }
  return error.code === 'UND_ERR_CONNECT_TIMEOUT' && error.message.includes(`${proxy.hostname}:${portOf(proxy)}`)
}

/**
 * Why a request failed, when it is because of the proxy; else the error itself.
 * @param {unknown} error @param {Named} named @param {URL} target @returns {unknown}
 */
function explained(error, named, target) {
  const errors = chain(error)
  const use = proxyUse(process.env)
  if (use.kind === 'none' || named.kind === 'none') return error
  if (use.kind === 'unused') {
    const cause = errors.find(e => e.syscall !== undefined || e.code === 'UND_ERR_CONNECT_TIMEOUT')
    return cause === undefined ? error : new ProxyError(`no connection to ${target.host}: ${cause.code}. ${use.reason} ${use.fix}`)
  }
  if (named.kind !== 'named') return error
  const plain = target.protocol === 'http:' && named.http !== null ? named.http : { variable: named.variable, url: named.https }
  const what = `the proxy ${plain.url.host} (${plain.variable})`
  // The proxy's answer to CONNECT, as `fetch` and as `https.request` tell it.
  const status = errors.map(e => /^Proxy response \((\d{3})\)|via \S+: HTTP\/1\.\d (\d{3})/.exec(e.message)).find(Boolean)
  if (status) {
    const code = status[1] ?? status[2]
    return new ProxyError(code === '407'
      ? `${what} wants a name and a password, or does not take those in ${plain.variable} (HTTP 407)`
      : `${what} did not connect to ${target.host} (HTTP ${code})`)
  }
  const dead = errors.find(e => isToProxy(e, plain.url, target))
  return dead === undefined ? error : new ProxyError(`${what} does not answer (${dead.code})`)
}

/** `fetch` for every other computer. @type {typeof globalThis.fetch} */
export async function outsideFetch(input, init) {
  const named = useProxy()
  try {
    return await globalThis.fetch(input, init)
  } catch (error) {
    throw explained(error, named, new URL(input instanceof Request ? input.url : input))
  }
}

/** `httpRequest` for a computer that may be another one. @type {typeof httpRequest} */
export async function outsideRequest(url, options = {}) {
  const target = new URL(url)
  if (isLoopbackHostname(target.hostname)) return httpRequest(url, options)
  const named = useProxy()
  try {
    return await httpRequest(url, { ...options, agent: target.protocol === 'https:' ? https.globalAgent : http.globalAgent })
  } catch (error) {
    throw explained(error, named, target)
  }
}
