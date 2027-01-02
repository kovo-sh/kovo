/**
 * Script-declared anti-forgery bindings of `user.fetch` (`layer: verify`): `csrf: { from, to }`.
 *
 * The script names the one place its token is issued (`from`) and the one place the request carries it (`to`); the host
 * reads exactly that place under the same user's jar and never guesses another name. A source page the user may not
 * read, or one without the named token, refuses the request before it is sent ({@link CsrfBindingResolution}).
 *
 * The source read is an ordinary recorded `GET` of the round, so `prove-csrf-token-carrier.ts` attests a bound token
 * exactly as it attests one the script copied by hand.
 */
import { attestedCsrfDigestOf } from '../../boundary/transport/broker-csrf-attestation.ts'
import { headerCI } from '../../core/http/header-read.ts'
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlTokens,
  setCookieAttributes,
  setCookieExpiresAt,
  setCookieLines,
} from '../../core/http/html-wire-codec.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import type { RuntimeCsrfMode } from '../../core/ports/kovo-scan-runtime.ts'
import { readPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { RequestCarrierError } from '../../protocol/request-body-encoder.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import { injectBoundField, type BoundFieldTarget } from './prove-form-carriers.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-misuse.ts'

/** Where the target issues the token. A `cookie` names `primePath` only when a `GET` must set it first. */
export type CsrfBindingSource =
  | { readonly kind: 'cookie'; readonly name: string }
  | { readonly kind: 'cookie'; readonly name: string; readonly primePath: string }
  | { readonly kind: 'header'; readonly name: string; readonly fromPath: string }
  | { readonly kind: 'json'; readonly pointer: string; readonly fromPath: string }
  | { readonly kind: 'form_field'; readonly name: string; readonly fromPath: string }

export interface CsrfBinding {
  readonly from: CsrfBindingSource
  readonly to: BoundFieldTarget
}

/** Which recorded exchange issued the token (never its value). */
interface CsrfBindingReceipt {
  readonly sourceExchangeId: string
}

export type CsrfBindingResolution =
  | {
      readonly kind: 'resolved'
      readonly value: string
      readonly source: CsrfBindingSource
      readonly receipt: CsrfBindingReceipt
    }
  | {
      readonly kind: 'session_expired'
      readonly status: number
      readonly location?: string
      readonly fromPath: string
      readonly detail: string
    }
  | {
      readonly kind: 'token_absent'
      readonly sourceKind: CsrfBindingSource['kind']
      readonly expectedName: string
      readonly detail: string
    }

/** Whether the request proves something about a missing token (`csrf_absence`: the probe of a `csrf_bypass` proof). */
export type CsrfProofMode = 'token_allowed' | 'csrf_absence'

/** The recorded fields a source is read from. */
export type CsrfSourceExchange = Pick<
  RecordedProveExchange,
  'exchangeId' | 'status' | 'responseHeaders' | 'responseBody'
>

/** The sending user's round: `read` sends and records one `GET`; `issued` lists its exchanges so far, oldest first. */
export interface CsrfBindingPort {
  readonly read: (path: string) => Promise<CsrfSourceExchange>
  readonly issued: () => readonly CsrfSourceExchange[]
}

const CSRF_BINDING_USAGE =
  "csrf: { from: { kind: 'cookie', name, primePath? } | { kind: 'header', name, fromPath } | " +
  "{ kind: 'json', pointer, fromPath } | { kind: 'form_field', name, fromPath }, " +
  "to: { kind: 'header' | 'body_field' | 'query', name } }"

const misuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`user.fetch: ${problem}`, CSRF_BINDING_USAGE)

function recordOf(raw: unknown, at: string): Readonly<Record<string, unknown>> {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw))
    throw misuse(`"${at}" must be an object`)
  return raw as Record<string, unknown>
}

/** Every key of `raw` is one the arm declares: a misspelled or foreign key is never dropped silently. */
function assertKeys(raw: Readonly<Record<string, unknown>>, at: string, keys: readonly string[]) {
  const unknown = Object.keys(raw).find(key => !keys.includes(key))
  if (unknown !== undefined) throw misuse(`"${at}.${unknown}" is not an option here`)
}

function textOf(raw: Readonly<Record<string, unknown>>, at: string, key: string): string {
  const value = raw[key]
  if (typeof value !== 'string' || value.trim() === '')
    throw misuse(`"${at}.${key}" must be a non-empty string`)
  return value
}

function headerNameOf(raw: Readonly<Record<string, unknown>>, at: string): string {
  const name = textOf(raw, at, 'name')
  try {
    new Headers([[name, '']])
  } catch {
    throw misuse(`"${at}.name" is not a valid header name`)
  }
  return name
}

/** A path on the request's own origin: a token is never read from, or sent to, another site. */
function pathOf(raw: Readonly<Record<string, unknown>>, key: 'fromPath' | 'primePath'): string {
  const path = textOf(raw, 'csrf.from', key)
  const base = 'http://origin.invalid'
  if (!path.startsWith('/') || !URL.canParse(path, base) || new URL(path, base).origin !== base)
    throw misuse(`"csrf.from.${key}" must be a path on the request's own origin, such as '/form'`)
  return path
}

function sourceOf(raw: Readonly<Record<string, unknown>>): CsrfBindingSource {
  const at = 'csrf.from'
  switch (raw['kind']) {
    case 'cookie': {
      assertKeys(raw, at, ['kind', 'name', 'primePath'])
      const cookie = { kind: 'cookie', name: textOf(raw, at, 'name') } as const
      return raw['primePath'] === undefined
        ? cookie
        : { ...cookie, primePath: pathOf(raw, 'primePath') }
    }
    case 'header':
      assertKeys(raw, at, ['kind', 'name', 'fromPath'])
      return { kind: 'header', name: headerNameOf(raw, at), fromPath: pathOf(raw, 'fromPath') }
    case 'json': {
      assertKeys(raw, at, ['kind', 'pointer', 'fromPath'])
      const pointer = textOf(raw, at, 'pointer')
      try {
        parseProveJsonPath(pointer)
      } catch (err) {
        if (!(err instanceof TypeError)) throw err
        throw misuse(`"csrf.from.pointer" is no JSON Pointer (${err.message})`)
      }
      return { kind: 'json', pointer, fromPath: pathOf(raw, 'fromPath') }
    }
    case 'form_field':
      assertKeys(raw, at, ['kind', 'name', 'fromPath'])
      return {
        kind: 'form_field',
        name: textOf(raw, at, 'name'),
        fromPath: pathOf(raw, 'fromPath'),
      }
    default:
      throw misuse("\"csrf.from.kind\" must be 'cookie', 'header', 'json' or 'form_field'")
  }
}

function targetOf(raw: Readonly<Record<string, unknown>>): BoundFieldTarget {
  const at = 'csrf.to'
  assertKeys(raw, at, ['kind', 'name'])
  const kind = raw['kind']
  switch (kind) {
    case 'header':
      return { kind, name: headerNameOf(raw, at) }
    case 'body_field':
    case 'query':
      return { kind, name: textOf(raw, at, 'name') }
    default:
      throw misuse("\"csrf.to.kind\" must be 'header', 'body_field' or 'query'")
  }
}

/** Read a script's `csrf: { from, to }` (already a host-owned copy); any other shape is a misuse by name. */
export function parseCsrfBinding(raw: unknown): CsrfBinding {
  const binding = recordOf(raw, 'csrf')
  assertKeys(binding, 'csrf', ['from', 'to'])
  return {
    from: sourceOf(recordOf(binding['from'], 'csrf.from')),
    to: targetOf(recordOf(binding['to'], 'csrf.to')),
  }
}

/** Only a declared binding on a request that may carry a token is applied; `'omit'` and an absence proof never are. */
export function shouldApplyCsrfBinding(
  mode: CsrfProofMode,
  csrf: RuntimeCsrfMode | CsrfBinding | undefined,
): csrf is CsrfBinding {
  switch (mode) {
    case 'csrf_absence':
      return false
    case 'token_allowed':
      return typeof csrf === 'object'
    default:
      return assertNever(mode, 'CsrfProofMode')
  }
}

const sourceNameOf = (source: CsrfBindingSource): string =>
  source.kind === 'json' ? source.pointer : source.name

const absent = (source: CsrfBindingSource, detail: string): CsrfBindingResolution => ({
  kind: 'token_absent',
  sourceKind: source.kind,
  expectedName: sourceNameOf(source),
  detail,
})

/** A value the script may send: non-empty, and not text the host put in place of a masked secret. */
function resolvedFrom(
  source: CsrfBindingSource,
  value: string,
  exchangeId: string,
): CsrfBindingResolution {
  if (value === '') return absent(source, 'the named token is empty')
  if (value.startsWith('[redacted:') && attestedCsrfDigestOf(value) === null)
    return absent(
      source,
      'the named value is a credential the host masks, not an anti-forgery token',
    )
  return { kind: 'resolved', value, source, receipt: { sourceExchangeId: exchangeId } }
}

/** The cookie's value after every recorded `Set-Cookie` of the user: the last line naming it stores or clears it. */
function cookieResolution(
  source: Extract<CsrfBindingSource, { kind: 'cookie' }>,
  issued: readonly CsrfSourceExchange[],
): CsrfBindingResolution {
  const nowMs = Date.now()
  let held: { readonly value: string; readonly exchangeId: string } | null = null
  for (const { exchangeId, responseHeaders } of issued) {
    for (const line of setCookieLines(headerCI(responseHeaders, 'set-cookie'))) {
      const cookie = setCookieAttributes(line)
      if (cookie?.name !== source.name) continue
      const expiresAt = setCookieExpiresAt(cookie, nowMs)
      const cleared = expiresAt !== undefined && expiresAt <= nowMs
      held = cleared ? null : { value: cookie.value, exchangeId }
    }
  }
  if (held !== null) return resolvedFrom(source, held.value, held.exchangeId)
  return absent(
    source,
    'primePath' in source
      ? `no response of this round set the cookie, ${source.primePath} included`
      : 'no response of this round set the cookie; name a primePath whose GET sets it',
  )
}

/** `<input name>`'s `value` or `<meta name>`'s `content`, decoded as a browser reads it. */
function formFieldResolution(
  source: Extract<CsrfBindingSource, { kind: 'form_field' }>,
  page: CsrfSourceExchange,
): CsrfBindingResolution {
  const values = new Set<string>()
  for (const tag of htmlTokens(page.responseBody)) {
    if (tag.inTemplate || (tag.name !== 'input' && tag.name !== 'meta')) continue
    const name = htmlAttributeOf(tag, 'name')
    if (name === undefined || decodeHtmlWireCharRefs(name) !== source.name) continue
    const value = htmlAttributeOf(tag, tag.name === 'input' ? 'value' : 'content')
    if (value !== undefined) values.add(decodeHtmlWireCharRefs(value))
  }
  const [value] = values
  if (value === undefined)
    return absent(source, `${source.fromPath} (status ${page.status}) has no such input or meta`)
  // One token per form: picking one would be a guess.
  if (values.size > 1)
    return absent(source, `${source.fromPath} has ${values.size} different values under that name`)
  return resolvedFrom(source, value, page.exchangeId)
}

/** Read the named token out of the fetched source page. */
export function pageResolution(
  source: Exclude<CsrfBindingSource, { kind: 'cookie' }>,
  page: CsrfSourceExchange,
): CsrfBindingResolution {
  const at = `${source.fromPath} (status ${page.status})`
  switch (source.kind) {
    case 'header': {
      const value = headerCI(page.responseHeaders, source.name).trim()
      return value === ''
        ? absent(source, `${at} has no such response header`)
        : resolvedFrom(source, value, page.exchangeId)
    }
    case 'json': {
      const wire = creditReading(parseWireJsonText(page.responseBody))
      const leaf = readPath(wire?.value, parseProveJsonPath(source.pointer))
      return leaf.found && typeof leaf.value === 'string'
        ? resolvedFrom(source, leaf.value, page.exchangeId)
        : absent(source, `${at} has no JSON string at that pointer`)
    }
    case 'form_field':
      return formFieldResolution(source, page)
    default:
      return assertNever(source, 'CsrfBindingSource')
  }
}

/** A `401`, `403` or any redirect: the user was not served the source page, so nothing on it is the user's token. */
function refusedPage(path: string, page: CsrfSourceExchange): CsrfBindingResolution | null {
  const { status } = page
  const redirected = status >= 300 && status <= 399 && status !== 304
  if (status !== 401 && status !== 403 && !redirected) return null
  const location = headerCI(page.responseHeaders, 'location')
  return {
    kind: 'session_expired',
    status,
    ...(location === '' ? {} : { location }),
    fromPath: path,
    detail: redirected
      ? `${path} redirected (${status}) to ${location === '' ? 'no Location' : location}: sign in again, or ` +
        'name the path that serves the token itself'
      : `${path} answered ${status}: this user's session does not read it`,
  }
}

/** Obtain the token of `source` as the sending user. */
export async function resolveCsrfBinding(
  source: CsrfBindingSource,
  port: CsrfBindingPort,
): Promise<CsrfBindingResolution> {
  if (source.kind === 'cookie') {
    if ('primePath' in source) {
      const refused = refusedPage(source.primePath, await port.read(source.primePath))
      if (refused !== null) return refused
    }
    return cookieResolution(source, port.issued())
  }
  const page = await port.read(source.fromPath)
  return refusedPage(source.fromPath, page) ?? pageResolution(source, page)
}

/** The request to send, and the binding it carries (if any). */
export type CsrfBoundRequest =
  | { readonly kind: 'unbound'; readonly req: ProveHttpRequest }
  | {
      readonly kind: 'bound'
      readonly req: ProveHttpRequest
      readonly target: BoundFieldTarget
      readonly receipt: CsrfBindingReceipt
    }

/**
 * `req` with its declared binding applied. An unresolved token throws before the request is sent. A binding an absence
 * proof drops goes out as `csrf: 'omit'` and reads no source page.
 */
export async function bindCsrfRequest(
  mode: CsrfProofMode,
  csrf: RuntimeCsrfMode | CsrfBinding | undefined,
  req: ProveHttpRequest,
  port: CsrfBindingPort,
): Promise<CsrfBoundRequest> {
  if (!shouldApplyCsrfBinding(mode, csrf))
    return { kind: 'unbound', req: typeof csrf === 'object' ? { ...req, csrf: 'omit' } : req }
  const found = await resolveCsrfBinding(csrf.from, port)
  switch (found.kind) {
    case 'session_expired':
      throw misuse(`csrf session_expired, request not sent: ${found.detail}`)
    case 'token_absent':
      throw misuse(
        `csrf token_absent, request not sent: ${found.sourceKind} "${found.expectedName}": ${found.detail}`,
      )
    case 'resolved':
      break
    default:
      return assertNever(found, 'CsrfBindingResolution')
  }
  // The transport swaps a masked token for the live one in headers and body fields only.
  if (csrf.to.kind === 'query' && attestedCsrfDigestOf(found.value) !== null)
    throw misuse('csrf: the host masks this token and cannot send it in a query; request not sent')
  try {
    const bound = injectBoundField(req, csrf.to, found.value)
    return { kind: 'bound', req: bound, target: csrf.to, receipt: found.receipt }
  } catch (err) {
    if (err instanceof RequestCarrierError) throw misuse(`csrf.to: ${err.problem}`)
    throw err
  }
}
