/**
 * Which write set a value that a later request signed in with: `PUT /account` sends a new password and answers a plain
 * `200`, then `POST /login` sends that password and gets a session. Read off the run's host fact log by exact value, in host
 * order and inside one state universe, never by a parameter's or a route's name.
 *
 * A value counts for the first acted write that sent it, and only when nothing in that universe (nor the live target it
 * was forked from) showed it before: an e-mail address the app already served, or that a persona signs in with, links
 * nothing. A request the app refused shows the value to its own operation alone, so sending it again corrected still counts.
 * No value is kept: each is one HMAC under a key this reader draws and never hands out. Only exchange ids leave.
 */
import { createHmac, randomBytes } from 'node:crypto'
import { toRequestView } from '../../protocol/operation-args.ts'
import {
  type DecodedRequest,
  decodeProtocolRequest,
  decodeProtocolResponse,
  type ProtocolRequestInput,
} from '../../protocol/operation-ir.ts'
import type { OperationStamp } from '../../protocol/operation-stamp.ts'
import { sentFormFieldsOf } from '../../protocol/sent-form-fields.ts'
import { bodyJsonOf, jsonValueOf } from '../../protocol/wire-payload.ts'
import { parseGraphqlExecutableDocument } from '../graphql/lexer.ts'
import { credentialBareForms, parseAuthCredentials } from './auth-credentials.ts'
import { CREDENTIAL_HEADERS } from './credential-headers.ts'
import { responseCredentialIssuance } from './credential-response.ts'
import { headerCI } from './header-read.ts'
import { decodeHtmlCharRefs } from './html-char-refs.ts'
import { setCookiePairs } from './html-wire-codec.ts'
import { isStateChangingMethod } from './method-semantics.ts'
import {
  classifyWriteRedirect,
  MountedAuthSinkMatcher,
  type SignInMountReader,
} from './prg-write-redirect.ts'
import { CANONICAL_UNIVERSE } from '../ids/exchange-universe.ts'
import { isContainer, walkJson } from '../json/json-walk.ts'
import { decodeUrlValue, holdsPlaceholder } from '../redact/redact-export.ts'
import type { CredentialLink } from '../coverage/surface-ledger-types.ts'

/** One recorded exchange, as `HostFactLog` holds it. */
export interface CredentialWireFact {
  readonly seq: number
  readonly exchangeId: string
  readonly method: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly requestHeaders: Readonly<Record<string, string>> | null
  readonly rawRequestBody: string | null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly rawResponseBody: string | null
  readonly operation: Pick<OperationStamp, 'operationKey' | 'isReadOperation'>
}

/** What the run's host says of its exchanges. */
export interface CredentialWireLog<F extends CredentialWireFact> {
  readonly size: () => number
  /** Every exchange so far, in host order. */
  readonly ordered: () => readonly Readonly<F>[]
  readonly universeOf: (
    fact: Readonly<F>,
  ) =>
    | { readonly kind: 'canonical' | 'unattested' }
    | { readonly kind: 'fork'; readonly forkId: string }
  /** The `seq` of the last exchange the host had recorded when it sent this one. */
  readonly sentAfterSeq: (fact: Readonly<F>) => number
  /** Values the run held before its first request: what its personas sign in as. */
  readonly known: readonly string[]
}

/** Each write's first link, once: the ones the exchanges recorded since the last call show, given the mounts seen by then. */
export type CredentialLinkReader = (mountsOn: SignInMountReader) => readonly CredentialLink[]

interface Writer {
  readonly exchangeId: string
  readonly operationKey: string
  readonly seq: number
}

interface UniverseValues {
  /** What its answers' bodies showed, one set per distinct body, shared by every universe that was served it. */
  readonly bodies: Set<ReadonlySet<string>>
  /** Every other value: `null`, or an operation key while only requests of that operation the app refused sent it. */
  readonly seen: Map<string, string | null>
  readonly writers: Map<string, Writer>
}

/** Whether an answer of the run issued a value that a later request sent (`issued`), and which one did. */
export type IssuedCredentialLink =
  | { readonly kind: 'issued'; readonly issuingExchangeId: string }
  | { readonly kind: 'unissued' }

const UNISSUED: IssuedCredentialLink = Object.freeze({ kind: 'unissued' })

/** Every string below `root`, itself included. */
function stringsOf(root: unknown): string[] {
  if (!isContainer(root)) return typeof root === 'string' ? [root] : []
  const found: string[] = []
  const at = {}
  walkJson(root, at, (_key, value) => {
    if (typeof value === 'string') found.push(value)
    return at
  })
  return found
}

/** The number or boolean that a form field or a query, which know only text, spell (`page=2`, `remember=true`). */
const spellsNoText = (value: string): boolean =>
  value === 'true' || value === 'false' || Number.isFinite(Number(value))

const urlOf = ({ pathAndQuery, origin }: CredentialWireFact): URL | null =>
  URL.parse(pathAndQuery, origin)

const segmentsOf = (url: URL | null): string[] =>
  (url?.pathname ?? '').split('/').map(decodeUrlValue)

/** The strings a GraphQL document spells itself, its inline arguments among them (`[]`: `text` is no document). */
function documentStringsOf(text: string): string[] {
  const document = parseGraphqlExecutableDocument(text, null)
  return document.ok ? document.tokens.flatMap(t => (t.kind === 'string' ? [t.value] : [])) : []
}

/** A recorded request, as the protocol codecs read it. */
type SentRequest = Omit<ProtocolRequestInput, 'headers' | 'body'> & {
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}

const sentRequestOf = (fact: CredentialWireFact): SentRequest => ({
  ...{ origin: fact.origin, method: fact.method, path: fact.pathAndQuery },
  ...(fact.requestHeaders === null ? {} : { headers: fact.requestHeaders }),
  ...(fact.rawRequestBody === null ? {} : { body: fact.rawRequestBody }),
})

/** The values a request sent as input: every string of a JSON body, every field of any other and of the query. */
function sentValuesOf(request: SentRequest, isGraphql: boolean) {
  const view = toRequestView(request)
  const typed = stringsOf(bodyJsonOf(view.body))
  const text = [...sentFormFieldsOf(request), ...view.query.pairs].map(([, value]) => value)
  const inline = isGraphql ? [...new Set([...typed, ...text])].flatMap(documentStringsOf) : []
  return { typed: [...typed, ...inline], text }
}

/** The credentials a request's headers carry, each in every bare form. */
const headerCredentialsOf = ({ requestHeaders }: CredentialWireFact): string[] =>
  [...CREDENTIAL_HEADERS].flatMap(name => {
    const value = headerCI(requestHeaders ?? {}, name)
    if (value === '') return []
    const credentials = parseAuthCredentials(value)
    const userPass =
      credentials?.scheme === 'basic' && 'token68' in credentials
        ? Buffer.from(credentials.token68, 'base64').toString().split(':')
        : []
    return [value, ...credentialBareForms(value), ...userPass]
  })

// @syntactic-regex: lexer `bodyValuesOf` — HTML and ECMAScript: the delimiters around a text node, an attribute value or a string literal
const TEXT_DELIMITERS = /["'`<>]/

/** Every string an answer's body showed: of a JSON document, else each text, attribute value and script literal. */
function bodyValuesOf(body: string): string[] {
  const json = jsonValueOf(body)
  return json === undefined
    ? body.split(TEXT_DELIMITERS).map(part => decodeHtmlCharRefs(part, 'attribute').trim())
    : stringsOf(json)
}

/** The values of the cookies an answer set and of the query its `Location` handed over. */
function headerValuesOf({ responseHeaders }: CredentialWireFact): string[] {
  const location = URL.parse(headerCI(responseHeaders, 'location'), 'http://location.invalid')
  const cookies = setCookiePairs(headerCI(responseHeaders, 'set-cookie')).map(([, value]) => value)
  return [...cookies, ...cookies.map(decodeUrlValue), ...(location?.searchParams.values() ?? [])]
}

/** Whether the app served the request: a `2xx`, unless it is a GraphQL answer that holds errors and no data. */
function isServed(fact: CredentialWireFact, request: DecodedRequest): boolean {
  const { status, responseHeaders: headers, rawResponseBody } = fact
  if (status === null || status < 200 || status > 299) return false
  if (request.transport !== 'graphql') return true
  const answer = decodeProtocolResponse(request, { status, headers, body: rawResponseBody ?? '' })
  return answer.outcome === 'ok' || answer.hasSubstantiveData
}

const isRedirect = (status: number | null): boolean =>
  status !== null && status >= 300 && status < 400

const locationOf = ({ responseHeaders }: CredentialWireFact): string =>
  headerCI(responseHeaders, 'location')

/** Whether the app carried the write out: it served it, or sent the browser on (`302` / `303`) to no sign-in page. */
function isActedWrite(
  fact: CredentialWireFact,
  isServedFact: boolean,
  mountsOn: SignInMountReader,
): boolean {
  if (!isStateChangingMethod(fact.method) || fact.operation.isReadOperation) return false
  if (isServedFact) return true
  const { status, origin } = fact
  const target = { kind: 'location', location: locationOf(fact), origin } as const
  return classifyWriteRedirect({ status, target }, mountsOn(origin)).kind === 'prg_write'
}

/** Whether the answer handed over a credential: a refusal does not, nor a bounce to the sign-in form that sets a cookie. */
function hasIssuedCredential(
  fact: CredentialWireFact,
  isServedFact: boolean,
  mountsOn: SignInMountReader,
): boolean {
  const { method, status, responseHeaders: headers, rawResponseBody } = fact
  if (status === null) return false
  if (!isServedFact) {
    const to = URL.parse(locationOf(fact), urlOf(fact) ?? fact.origin)
    if (!isRedirect(status) || locationOf(fact) === '' || to === null) return false
    const onOrigin = to.origin === fact.origin ? mountsOn(fact.origin) : []
    if (new MountedAuthSinkMatcher(onOrigin).kindOf(to.pathname) === 'login_challenge') return false
  }
  const answer = { method, status, headers, body: rawResponseBody ?? '', undatedAtMs: Date.now() }
  return responseCredentialIssuance(answer) !== 'none'
}

/**
 * The reader of one run's fact log. It folds each exchange once, in host order. No log: a send host that records no facts,
 * which links nothing. Its state lives as long as the send host that holds it.
 */
export function credentialLinkReader<F extends CredentialWireFact>(
  log: CredentialWireLog<F> | null,
): CredentialLinkReader {
  if (log === null) return () => []
  const key = randomBytes(32)
  const digestOf = (value: string): string =>
    createHmac('sha256', key).update(value).digest('base64')
  const digestsOf = (values: Iterable<string>): Set<string> =>
    new Set([...new Set(values)].filter(v => v.trim() !== '' && !holdsPlaceholder(v)).map(digestOf))
  const universes = new Map<string, UniverseValues>()
  const valuesIn = (id: string): UniverseValues => {
    const held = universes.get(id) ?? { bodies: new Set(), seen: new Map(), writers: new Map() }
    universes.set(id, held)
    return held
  }
  const live = valuesIn(CANONICAL_UNIVERSE)
  for (const digest of digestsOf(log.known)) live.seen.set(digest, null)
  /** By the HMAC of the body: one script is served to many forks. */
  const shownByBody = new Map<string, ReadonlySet<string>>()
  const shownIn = (body: string): ReadonlySet<string> => {
    const id = digestOf(body)
    const shown = shownByBody.get(id) ?? digestsOf(bodyValuesOf(body))
    shownByBody.set(id, shown)
    return shown
  }
  const linked = new Set<string>()
  const folded = new Set<string>()

  const fold = (fact: Readonly<F>, mountsOn: SignInMountReader): readonly CredentialLink[] => {
    folded.add(fact.exchangeId)
    const { exchangeId, seq } = fact
    const { operationKey } = fact.operation
    const universe = log.universeOf(fact)
    // What an exchange of no known universe showed is held against every one; it neither sets nor redeems a value.
    const here = universe.kind === 'fork' ? valuesIn(universe.forkId) : live
    const input = sentRequestOf(fact)
    const request = decodeProtocolRequest(input)
    const { typed, text } = sentValuesOf(input, request.transport === 'graphql')
    const segments = segmentsOf(urlOf(fact))
    const sent = digestsOf([...typed, ...text, ...segments, ...headerCredentialsOf(fact)])
    const isServedFact = isServed(fact, request)
    const links: CredentialLink[] = []

    if (universe.kind !== 'unattested' && hasIssuedCredential(fact, isServedFact, mountsOn)) {
      const sentAfter = log.sentAfterSeq(fact)
      for (const digest of sent) {
        const writer = here.writers.get(digest)
        if (writer === undefined || writer.operationKey === operationKey) continue
        if (writer.seq > sentAfter || linked.has(writer.exchangeId)) continue
        linked.add(writer.exchangeId)
        links.push({ writeExchangeId: writer.exchangeId, issuingExchangeId: exchangeId })
      }
    }
    if (universe.kind !== 'unattested' && isActedWrite(fact, isServedFact, mountsOn)) {
      const isFresh = (digest: string): boolean =>
        [here, live].every(({ seen, bodies }) => {
          const by = seen.get(digest)
          const isUnseen = by === undefined || by === operationKey
          return isUnseen && ![...bodies].some(shown => shown.has(digest))
        })
      const fields = [...typed, ...text.filter(value => !spellsNoText(value))]
      for (const digest of digestsOf(fields.filter(value => !segments.includes(value))))
        if (isFresh(digest)) here.writers.set(digest, { exchangeId, operationKey, seq })
    }

    const isRefused = !isServedFact && !isRedirect(fact.status)
    const mark = (digest: string, by: string | null): void => {
      const held = here.seen.get(digest)
      here.seen.set(digest, held === undefined || held === by ? by : null)
    }
    const shown = shownIn(fact.rawResponseBody ?? '')
    // A refusal that repeats what it was sent shows nothing the app held.
    here.bodies.add(isRefused ? new Set([...shown].filter(digest => !sent.has(digest))) : shown)
    for (const digest of digestsOf(headerValuesOf(fact))) mark(digest, null)
    for (const digest of sent) mark(digest, isRefused ? operationKey : null)
    return links
  }

  return mountsOn =>
    log.size() === folded.size
      ? []
      : log
          .ordered()
          .filter(fact => !folded.has(fact.exchangeId))
          .flatMap(fact => fold(fact, mountsOn))
}

/** Every number below `root`, as JSON text: an answer may issue a code as a number that a form sends as text. */
function numeralsOf(root: unknown): string[] {
  if (!isContainer(root)) return typeof root === 'number' ? [String(root)] : []
  const found: string[] = []
  const at = {}
  walkJson(root, at, (_key, value) => {
    if (typeof value === 'number') found.push(String(value))
    return at
  })
  return found
}

/** Every name and value of a recorded header plane. */
const linesOf = (headers: Readonly<Record<string, string>> | null): string[] =>
  Object.entries<string>(headers ?? {}).flat()

/**
 * The other direction of {@link credentialLinkReader}: the answer that issued the value `redeemerId` sent. It is the first
 * exchange of the whole run that held the value on any plane of its request or its answer, in any spelling (`spells`).
 * It counts only when it was served, showed the exact value in its body without having been sent it, and had ended before
 * the redeeming request left, in one and the same known universe. A value the run met anywhere before that (a mailbox,
 * another round, a response header, a script's own guess) is unissued.
 */
export function issuedCredentialLinkOf<F extends CredentialWireFact>(
  log: Pick<CredentialWireLog<F>, 'ordered' | 'universeOf' | 'sentAfterSeq'>,
  redeemerId: string,
  value: string,
  spells: (text: string, value: string) => boolean,
): IssuedCredentialLink {
  const facts = log.ordered()
  const redeemer = facts.find(f => f.exchangeId === redeemerId)
  if (redeemer === undefined || value.trim() === '') return UNISSUED
  const readingOf = (fact: Readonly<F>) => {
    const input = sentRequestOf(fact)
    const request = decodeProtocolRequest(input)
    const { typed, text } = sentValuesOf(input, request.transport === 'graphql')
    const [asked, body] = [fact.rawRequestBody ?? '', fact.rawResponseBody ?? '']
    const sent = [
      ...[asked, fact.pathAndQuery, ...linesOf(fact.requestHeaders)],
      ...[...typed, ...text, ...numeralsOf(jsonValueOf(asked))],
      ...[...segmentsOf(urlOf(fact)), ...headerCredentialsOf(fact)],
    ]
    const shown = [...bodyValuesOf(body), ...numeralsOf(jsonValueOf(body))]
    const handed = [...[body, ...linesOf(fact.responseHeaders)], ...headerValuesOf(fact)]
    return { request, sent, shown, handed }
  }
  const holds = (texts: readonly string[]): boolean => texts.some(t => spells(t, value))
  for (const fact of facts) {
    if (fact.exchangeId === redeemerId) return UNISSUED
    const { request, sent, shown, handed } = readingOf(fact)
    if (![sent, shown, handed].some(holds)) continue
    const [from, to] = [log.universeOf(fact), log.universeOf(redeemer)]
    const isOneUniverse =
      from.kind === 'fork' ? to.kind === 'fork' && to.forkId === from.forkId : from.kind === to.kind
    const isIssuer =
      shown.includes(value) &&
      !holds(sent) &&
      isServed(fact, request) &&
      fact.seq <= log.sentAfterSeq(redeemer) &&
      from.kind !== 'unattested' &&
      isOneUniverse
    return isIssuer ? { kind: 'issued', issuingExchangeId: fact.exchangeId } : UNISSUED
  }
  return UNISSUED
}
