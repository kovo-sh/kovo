/**
 * The one redacted spelling of a request path that recorded, persisted and rendered surfaces share.
 *
 * A pathname segment that held a secret reads `:id`, the marker every host scrub of a route already uses, so the result is
 * both a display form and a join key; a secret query value reads `[redacted]`. Projecting is idempotent and absorbs the
 * broker's write-time `redact()`: `project(redact(path)) === project(path)`, except a custom verb on a credential-named
 * resource (`/users/password:reset`), which `redact()` masks and this keeps as the route it is.
 *
 * Never use it on evidence an oracle re-reads (`BrokerExchangeResult.pathAndQuery`, `HostExchangeFact.pathAndQuery`): two
 * signatures of one URL project to one path, and a fact that holds a placeholder is refused. Project where it is read.
 */
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import {
  compileSecretMatcher,
  type NamedSecret,
  redact,
  redactForExport,
  redactSignedUrlQueryParams,
} from '../../redact.ts'
import { splitPathTail } from '../url/host-marker-path.ts'
import { isLongHexSegment } from '../url/id-segment-shape.ts'
import { holdsPlaceholder } from './redact-export.ts'

const ID_MARKER = ':id'

// @syntactic-regex: rfc RFC 4648 §5 — base64url of at least a SHA-256 MAC (32 octets, 43 characters)
const MAC256 = /^[\w-]{43,}$/
// @syntactic-regex: rfc RFC 4648 §5, §8 — a SHA-1 MAC (20 octets) or longer: 27 base64url or 40 hex characters
const MAC160 = /^(?:[\w-]{27,}|[\da-f]{40,})$/i
// @syntactic-regex: redaction AIP-136 custom verb — `resource:verb`, letters and hyphens only
const CUSTOM_VERB = /^[^:=]+:[a-z-]+$/i
// @syntactic-regex: rfc RFC 3986 §3.3 — a path segment in prose, after its slash, long enough to hold a MAC
const PROSE_SEGMENT = /(?<=\/)[\w.~%:=+-]{27,}/g

type CharClass = 'digit' | 'lower' | 'upper' | 'other'
const classOf = (ch: string): CharClass => {
  if (ch >= '0' && ch <= '9') return 'digit'
  if (ch >= 'a' && ch <= 'z') return 'lower'
  return ch >= 'A' && ch <= 'Z' ? 'upper' : 'other'
}

/** A random run averages fewer characters than this per word; a name or a slug averages more. */
const WORD_CHARS = 3

/** Random base64url changes character class every one or two characters; the words of a name or a slug do not. */
function isRandomBase64url(text: string): boolean {
  const classes = Array.from(text, classOf)
  const seen = new Set(classes)
  if (!seen.has('digit') || !seen.has('lower') || !seen.has('upper')) return false
  const words = classes.filter((at, i) => {
    const before = classes[i - 1]
    if (at === 'other' || at === before) return false
    // `Word` is one word: a lone capital opens it.
    return !(at === 'lower' && before === 'upper' && classes[i - 2] !== 'upper')
  })
  return classes.filter(c => c !== 'other').length < words.length * WORD_CHARS
}

/** A bare hex run is a digest or a record id, which names a resource; only behind a payload does it sign something. */
const isOpaqueMac = (part: string): boolean =>
  MAC256.test(part) && !isLongHexSegment(part) && isRandomBase64url(part)

const decoded = (segment: string): string => {
  try {
    return decodeURIComponent(segment)
  } catch {
    return segment // a broken escape is read as sent
  }
}

/** Whether a decoded segment is a signed token: a MAC-long random run, or a payload followed by its MAC. */
function isSignedToken(segment: string): boolean {
  const text = segment.split('=', 1)[0]! // base64 padding ends a token
  if (isOpaqueMac(text)) return true
  // `payload.mac`, `payload:time:mac` and `payload--mac`
  const parts = text.replaceAll('--', '.').replaceAll(':', '.').split('.')
  if (parts.some(isOpaqueMac)) return true
  const mac = parts.at(-1)!
  const isMac = MAC160.test(mac) && (isLongHexSegment(mac) || isRandomBase64url(mac))
  return (
    isMac &&
    parts.slice(0, -1).some(p => {
      const seen = new Set(Array.from(p, classOf))
      return seen.has('upper') && seen.has('digit')
    })
  )
}

function holdsSecret(segment: string): boolean {
  if (segment === '') return false
  const text = decoded(segment)
  if (holdsPlaceholder(text) || isSignedToken(text)) return true
  return redact(text) !== text && !CUSTOM_VERB.test(text)
}

/** `[origin, pathname, query + fragment]` of a path or an absolute URL, each as spelled. */
function partsOf(path: string): readonly [string, string, string] {
  const [routed, tail] = splitPathTail(path)
  const scheme = routed.indexOf('://')
  const slash = scheme === -1 ? 0 : routed.indexOf('/', scheme + 3)
  const root = slash === -1 ? routed.length : slash
  return [routed.slice(0, root), routed.slice(root), tail]
}

const foldPathname = (pathname: string): string =>
  pathname
    .split('/')
    .map(segment => (holdsSecret(segment) ? ID_MARKER : segment))
    .join('/')

/** `path` with every pathname segment that holds a secret folded to `:id`; its origin, query and protocol op stay as spelled. */
export function foldSecretSegments(path: string): string {
  const [origin, pathname, tail] = partsOf(path)
  return `${origin}${foldPathname(pathname)}${tail}`
}

/**
 * A path, `path?query`, absolute URL or operation path (`/graphql#gql:query:me`, its op kept) in its one redacted spelling.
 * `secrets`: the run's exact secrets, which are found across segments too.
 */
export function projectRedactedPath(path: string, secrets: readonly NamedSecret[] = []): string {
  if (path === '') return path
  const exact =
    secrets.length === 0 ? path : compileSecretMatcher(secrets, { minLength: 4 }).redact(path)
  const split = splitOperationSuffix(exact)
  const { opId } = split
  const transport = opId === '' ? exact : split.path // any other fragment stays
  const [origin, pathname, tail] = partsOf(transport)
  const query = redactSignedUrlQueryParams(redact(tail))
  return withOperationSuffix(`${redact(origin)}${foldPathname(pathname)}${query}`, opId)
}

/** Prose that may quote a path (a headline, a reason): export redaction, and each signed path segment as `[redacted]`. */
export const projectRedactedText = (text: string, secrets: readonly NamedSecret[] = []): string =>
  redactForExport(text, secrets).replace(PROSE_SEGMENT, segment =>
    isSignedToken(decoded(segment)) ? '[redacted]' : segment,
  )
