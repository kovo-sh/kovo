/**
 * What one exchange of a sign-in page carries (`layer: boundary`), for `form-login-write-guard.ts`: every value a request
 * sends, and every value an answer gives. Values are the wire's own syntax (a header line, a form or query field, a
 * multipart part, a JSON leaf); nothing here asks what a value looks like.
 */
import {
  toLosslessHeaderList,
  type LosslessHeaderList,
  type RawCallerHeaders,
} from '../../core/http/header-planes.ts'
import type { LabPublicHeader } from '../../../domain.ts'
import { credentialRemainder, parseAuthCredentials } from '../../core/http/auth-credentials.ts'
import { CREDENTIAL_HEADERS, isRfcShapingHeader } from '../../core/http/credential-headers.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { NEXT_ACTION_HEADER } from '../../core/http/next-flight.ts'
import type { FirebaseTokens } from '../egress/lab-firebase-service.ts'
import { jsonLeaves } from './issued-session-headers.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'

/** `opaque_stream`: the browser sends a body it does not show; it may hold anything. */
export type SignInRequestBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'bytes'; readonly bytes: Buffer }
  | { readonly kind: 'opaque_stream' }

/**
 * Where a request goes: an origin of the app's own, an identity provider (a faked one included), the app's own sign-in service
 * that Kovo runs in the lab (`lab-firebase-service.ts`), or none of them.
 */
export type SignInDestination = 'exact' | 'idp' | 'account_service' | 'other'
/**
 * What it does to a page: navigates the sign-in's own, navigates a frame or a popup, or neither. `foreign_script`: neither,
 * and asked for in a frame or a popup by a document that is not the app's, as far as the
 * browser tells.
 */
export type SignInRequestTarget =
  | 'page_navigation'
  | 'foreign_navigation'
  | 'foreign_script'
  | 'subresource'

/**
 * Whether the browser shows that a script or a form of the app's own pages asked for a request (`sentByOf` in `sign-in-cdp-gate.ts`).
 * `unknown`: it shows another sender, or none.
 */
export type SignInSender = 'app_page' | 'unknown'

export interface SignInRequest {
  /** One per hop: a redirect that is followed is another request. */
  readonly id: string
  readonly method: string
  readonly url: URL
  readonly destination: SignInDestination
  readonly target: SignInRequestTarget
  readonly sentBy: SignInSender
  /** Names in lower case; headers Kovo was told of ({@link DeclaredSignInHeaders}) are left out, they are no page's. */
  readonly headers: LosslessHeaderList
  /** Those that were left out. */
  readonly declared: LosslessHeaderList
  /** Values of the query and the body, and what can be read out of a longer text there (`name=value`). */
  readonly carried: ReadonlySet<string>
  /** Those of them that are one whole value: of the query, a field of a form, a leaf of JSON, or the body as one text. */
  readonly whole: ReadonlySet<string>
  readonly body: SignInRequestBody
}

/** What an answer gave the page; the gate is told only what `SignInCustodyGate.inspects` asked for. */
export type SignInDelivery =
  | { readonly kind: 'not_inspected' }
  | { readonly kind: 'unreadable' }
  /** `setsCookie`: also when the browser did not tell. */
  | { readonly kind: 'read'; readonly setsCookie: boolean; readonly values: readonly string[] }
  /** What the app's own sign-in service gave, by the fields that held it. */
  | ({ readonly kind: 'tokens' } & FirebaseTokens)

export type SignInAnswer =
  /** The request ended without an answer; the app may have acted on it all the same. */
  | { readonly kind: 'lost' }
  | {
      readonly kind: 'answered'
      readonly status: number
      /** Where a redirect leads; null for any other answer. */
      readonly redirect: { readonly url: URL; readonly destination: SignInDestination } | null
      readonly delivery: SignInDelivery
    }

/** Header lines that are no session the page came by. Only the exact line is: nothing here asks what a value looks like. */
export interface DeclaredSignInHeaders {
  /** The operator's own `loginConfig.headers`, on every origin of the app. */
  readonly operator: RawCallerHeaders
  /** What `kovo lab boot` minted for the lab's gateway, on that origin alone. */
  readonly lab: readonly LabPublicHeader[]
}

/** Whether a header line is one the lab's own public client sends to where `url` leads. */
export const isLabPublicHeader = (
  lab: readonly LabPublicHeader[],
  url: URL,
  [name, value]: readonly [string, string],
): boolean =>
  lab.some(
    line =>
      line.origin === url.origin &&
      line.name.toLowerCase() === name.toLowerCase() &&
      line.value === value.trim(),
  )

const lower = (headers: RawCallerHeaders): [string, string][] =>
  Object.entries(headers).map(([name, value]) => [name.toLowerCase(), value.trim()])

async function bodyValues(
  bytes: Buffer,
  contentType: string,
): Promise<Record<'whole' | 'carried', readonly string[]>> {
  const text = bytes.toString('utf8')
  const slots = requestBodySlots({
    requestBody: { kind: 'text', text },
    requestHeaders: { 'content-type': contentType },
  })
  const whole = [text.trim(), ...slots.map(([, value]) => value), ...jsonLeaves(text)]
  // `name=value` pairs count whatever type the page declared: a string body goes out as `text/plain`.
  const values = [text, ...whole, ...fragmentValues(text)]
  try {
    const form = await new Response(new Uint8Array(bytes), {
      headers: { 'content-type': contentType },
    }).formData()
    for (const [, value] of form) if (typeof value === 'string') values.push(value)
  } catch (err) {
    // Neither a urlencoded nor a multipart form: its text and its JSON leaves stand.
    if (!(err instanceof TypeError)) throw err
  }
  return { whole, carried: values }
}

/** Read one request of the page. */
export async function readSignInRequest(input: {
  readonly id: string
  readonly method: string
  readonly url: URL
  readonly destination: SignInDestination
  readonly target: SignInRequestTarget
  readonly sentBy: SignInSender
  readonly headers: RawCallerHeaders
  readonly body: SignInRequestBody
  readonly declaredHeaders: DeclaredSignInHeaders
}): Promise<SignInRequest> {
  const { id, method, url, destination, target, sentBy, body } = input
  const all = lower(input.headers)
  const { operator, lab } = input.declaredHeaders
  const ofOperator = lower(operator)
  const isDeclared = (line: readonly [string, string]): boolean =>
    ofOperator.some(d => d[0] === line[0] && d[1] === line[1]) || isLabPublicHeader(lab, url, line)
  const contentType = all.find(([name]) => name === 'content-type')?.[1] ?? ''
  const asked = [...url.searchParams.values()]
  const sent =
    body.kind === 'bytes' ? await bodyValues(body.bytes, contentType) : { whole: [], carried: [] }
  const valuesOf = (values: readonly string[]) => new Set([...asked, ...values].filter(Boolean))
  return {
    ...{ id, method, url, destination, target, sentBy, body },
    ...{ carried: valuesOf(sent.carried), whole: valuesOf(sent.whole) },
    headers: toLosslessHeaderList(all.filter(line => !isDeclared(line))),
    declared: toLosslessHeaderList(all.filter(isDeclared)),
  }
}

/** What Kovo typed for an account: the secret and the account's name. */
export interface TypedAccount {
  readonly typed: string
  readonly account: string
}

/** RFC 7617: the typed account, exactly. */
export function isTypedBasic(value: string, { typed, account }: TypedAccount): boolean {
  if (parseAuthCredentials(value)?.scheme !== 'basic') return false
  const pair = Buffer.from(credentialRemainder(value) ?? '', 'base64').toString('utf8')
  return pair === `${account}:${typed}`
}

/** Whether `request` hands over the typed secret: as a value of its query or body, or as RFC 7617 `Basic`. */
export function carriesTypedSecret(
  { carried, headers }: Pick<SignInRequest, 'carried' | 'headers'>,
  account: TypedAccount,
): boolean {
  return (
    carried.has(account.typed) ||
    headers.some(([name, value]) => name === 'authorization' && isTypedBasic(value, account))
  )
}

/** Whether a header line is an `Authorization` that is one of `tokens`, whole, with or without a scheme before it. */
export const isTokenLine = (
  [name, value]: readonly [string, string],
  tokens: readonly string[],
): boolean =>
  name === 'authorization' && tokens.includes(credentialRemainder(value) ?? value.trim())

/** Whether `request` hands over one of `tokens`: as a whole value of its query or body, or as its `Authorization`. */
export const handsOverToken = (
  { carried, headers }: Pick<SignInRequest, 'carried' | 'headers'>,
  tokens: readonly string[],
): boolean =>
  tokens.some(token => carried.has(token)) || headers.some(line => isTokenLine(line, tokens))

/**
 * Whether `request` calls a function of the app's server without any argument: a React server action, which Next.js names in a
 * header of its own, with an empty argument list as its whole body.
 */
export function callsWithoutArgument({ method, url, headers, carried }: SignInRequest): boolean {
  if (method !== 'POST' || !headers.some(([name]) => name === NEXT_ACTION_HEADER)) return false
  // The body's own text is always one of `carried`, so a body that holds anything more shows here.
  const asked = [...url.searchParams.values()]
  const sent = [...carried].filter(value => !asked.includes(value))
  return sent.length === 1 && sent[0] === '[]'
}

/** Every `Cookie` pair the browser attached. */
export function cookieValues(request: SignInRequest): string[] {
  return request.headers
    .filter(([name]) => name === 'cookie')
    .flatMap(([, line]) => line.split(';'))
    .map(pair => pair.slice(pair.indexOf('=') + 1).trim())
}

/** The request headers whose whole purpose is a credential; the jar's `Cookie` is judged by its values instead. */
export function credentialHeaderLines(request: SignInRequest): (readonly [string, string])[] {
  return request.headers.filter(([name]) => name !== 'cookie' && CREDENTIAL_HEADERS.has(name))
}

/** Why a request with a credential header of that name stays. */
export const signedWith = (name: string): string =>
  `it was signed with a credential header ("${name}")`

/**
 * Whether two requests are the very same: method, address, every header but `Cookie`, which the browser's jar writes, and the bytes
 * of the body. False when the browser does not show a body.
 */
export function isSameRequest(one: SignInRequest, other: SignInRequest): boolean {
  if (one.body.kind === 'opaque_stream' || other.body.kind === 'opaque_stream') return false
  const headOf = ({ method, url, headers, declared }: SignInRequest): string => {
    const address = new URL(url)
    address.hash = ''
    const lines = [...headers, ...declared].filter(([name]) => name !== 'cookie')
    return JSON.stringify([method, address.href, lines.map(line => line.join(':')).sort()])
  }
  const bytesOf = ({ body }: SignInRequest) =>
    body.kind === 'bytes' ? body.bytes : Buffer.alloc(0)
  return headOf(one) === headOf(other) && bytesOf(one).equals(bytesOf(other))
}

/** The values of the headers a page's script chose. */
export const ownHeaderValues = ({ headers }: SignInRequest): string[] =>
  headers
    .filter(([name]) => name !== 'cookie' && !isRfcShapingHeader(name))
    .map(([, value]) => value)

/**
 * Whether the query and the body of `request` hold `value` and no other: a body of one JSON document or of a urlencoded form, the
 * two that can be read whole. An empty field says nothing.
 */
export function saysOnly({ url, headers, body }: SignInRequest, value: string): boolean {
  if (body.kind !== 'bytes') return false
  const text = body.bytes.toString('utf8')
  const isForm = headers.some(
    ([name, type]) =>
      name === 'content-type' &&
      hasMediaType({ 'content-type': type }, 'application/x-www-form-urlencoded'),
  )
  const sent = isForm ? [...new URLSearchParams(text).values()] : jsonLeaves(text)
  const said = [...url.searchParams.values(), ...sent].filter(Boolean)
  return sent.includes(value) && said.every(one => one === value)
}

/** The values a page's script chose: its own headers, each also without an auth scheme, and its cookies. */
export function headerCarriedValues(request: SignInRequest): string[] {
  const values = [...ownHeaderValues(request), ...cookieValues(request)]
  return values.flatMap(value => [value, credentialRemainder(value) ?? value]).filter(Boolean)
}

/** Fields of a `#name=value` fragment, as an OAuth 2.0 implicit grant answers with. */
export function fragmentValues(fragment: string): string[] {
  const text = fragment.startsWith('#') ? fragment.slice(1) : fragment
  return text.includes('=') ? [...new URLSearchParams(text).values()].filter(Boolean) : []
}

/** Where a redirect answer leads; null for any other answer. */
export function redirectTargetOf(
  status: number,
  headers: LosslessHeaderList,
  from: URL,
): URL | null {
  if (status < 300 || status >= 400) return null
  const location = headers.find(([name]) => name.toLowerCase() === 'location')?.[1]
  return location === undefined ? null : URL.parse(location, from)
}

/** The JSON document of `text`, past any prefix that keeps it from running as a script. */
function jsonPart(text: string): string {
  const starts = [text.indexOf('{'), text.indexOf('[')].filter(at => at >= 0)
  return starts.length === 0 ? text : text.slice(Math.min(...starts))
}

/** Every value an answer gives the page: header lines, what its redirect says, and the leaves of its body. */
export function deliveredValues(answer: {
  readonly url: URL
  readonly status: number
  readonly headers: LosslessHeaderList
  readonly body: string
}): string[] {
  const { url, status, headers, body } = answer
  const to = redirectTargetOf(status, headers, url)
  const whole = jsonLeaves(body)
  // `)]}',` before a document: its first `]` is no document of its own.
  const lines = body.slice(body.indexOf('\n') + 1)
  const leaves = [whole, jsonLeaves(jsonPart(body)), jsonLeaves(jsonPart(lines))]
  const values = [
    ...headers.filter(([name]) => name.toLowerCase() !== 'set-cookie').map(([, value]) => value),
    ...(to === null ? [] : [...to.searchParams.values(), ...fragmentValues(to.hash)]),
    ...(leaves.find(found => found.length > 0) ?? []),
    ...(whole.length > 0 ? [] : [body, ...fragmentValues(body)]),
  ]
  return values
    .map(value => value.trim())
    .flatMap(value => [value, credentialRemainder(value) ?? value])
    .filter(Boolean)
}

/** Whether a redirect of `method` by `status` repeats the method (Fetch §4.4, step 12). */
export function repeatsWrite(method: string, status: number): boolean {
  if (status === 307 || status === 308) return true
  return (status === 301 || status === 302) && canonicalMethod(method) !== 'POST'
}
