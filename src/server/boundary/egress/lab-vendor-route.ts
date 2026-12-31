/**
 * Lab vendor routes: how Kovo's browsers reach a local-lab project's faked vendor pages (`domain/lab-vendor-routes.ts`).
 * An app in a lab redirects a signed-in persona to `https://checkout.stripe.com`; inside the lab that name is Kovo's
 * Emulate fake, served over HTTPS with a per-lab CA certificate, and the lab's egress gate is the one routing source.
 * Kovo's browsers follow the same route the app's containers take:
 *
 *   match    only an exact registered host of the project's own registered routes, `https:` on port 443; for the lab's
 *            own OpenID Connect provider, plain `http:` on its own port (`labVendorEndpoint`). Anything else is not a vendor hop and keeps its ordinary scope verdict (a non-declared host stays refused).
 *   dial     a proxy `CONNECT <host>:<port>` to the lab gate on the lab network the Kovo server joined; the gate sends it
 *            to the Emulate sidecar's HTTPS front, never out. A refused CONNECT (any non-200) fails closed: the name is
 *            never resolved through ordinary DNS, so real vendor hosts are never reached from a lab context.
 *   trust    TLS verifies the vendor host name against the lab CA alone (`ca` replaces the public roots for this one
 *            connection). Nothing is installed in the browser or the process: other contexts, other projects and
 *            other hosts never trust it.
 *   custody  a vendor hop is credentialless. No Authorization, Cookie or Kovo placeholder header is forwarded, a hop
 *            whose URL, headers or body hold a persona secret is refused before it is sent, and the only cookies a
 *            vendor host ever gets back are the ones it set itself in this session (kept host-side, per host).
 *            Two services are the app's own and no imitation: the lab's Firebase sign-in service and its Firestore. What
 *            each may be sent, and in which one place, is in `lab-firebase-service.ts` and `lab-firestore-service.ts`; the
 *            rest of such a request is searched like any other.
 *   moment   a request is let go once, in `exchangeThroughGate`: judged again when its connection stands, right before its
 *            bytes go. Until its answer is here, `end` of the session or the caller's signal ends that connection.
 *   changes  a change at Firestore that has left is the one exception: Kovo never cuts it off, because the server would make it all the
 *            same. The caller is let go as ever, and the request goes on until its answer is here, whoever is gone by then; only whoever
 *            gives the turns (`lab-firestore-turns.ts`) may cut it, when the run ends. What still waits for its turn does not leave then.
 *            The turn is over when the answer is here, which in a channel is later than the answer to the request. When no page
 *            listens for that one, the session does so itself, at once. `endChanges` lets no new change leave, and waits for those that
 *            did.
 *            One limit: when the gate or the server breaks the connection, the turn ends with it although the server may still make the
 *            change, as for every write of a page that the broker sends (systemic-05bfd04083).
 *
 * A vendor hop is navigation only: it never enters the broker, the exchange recorder or the evidence log, so a vendor
 * page is never a scan target and never yields a finding.
 */
import http from 'node:http'
import net from 'node:net'
import tls from 'node:tls'
import { labVendorEndpoint } from '../../../domain.ts'
import type { LabVendorEndpoint, LabVendorRoutes } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { CREDENTIAL_HEADERS, RFC_CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { CONNECTION_SPECIFIC, HOP_BY_HOP_HEADERS } from '../../core/http/hop-by-hop.ts'
import { asRawCallerHeaders, toLosslessHeaderList } from '../../core/http/header-planes.ts'
import type { LosslessHeaderList, RawCallerHeaders } from '../../core/http/header-planes.ts'
import type { WireBodyCapture } from '../../core/http/wire-contracts.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../run-safety-budgets.ts'
import { parseRawHeadersNullProto } from './gateway-headers.ts'
import {
  asksLabFirebase,
  LabFirebaseCustody,
  staysWithKovo,
  type Asking,
  type FirebaseBrowser,
  type FirebaseCall,
  type Leaving,
} from './lab-firebase-service.ts'
import type { FirestoreListening } from './lab-firestore-listening.ts'
import {
  asksFirestore,
  LabFirestoreCustody,
  type ChangesUnderWay,
  type FirestoreCall,
} from './lab-firestore-service.ts'
import { OUTSIDE_SCAN, type ChangeTurn, type ChangeTurns } from './lab-firestore-turns.ts'
import { searchSecrets, type SentBody } from './secret-search.ts'
import { readWireBody } from './wire-body-reader.ts'

/** The registered routes of a project's lab (the `gate` variant). */
export type LabGateRoutes = Extract<LabVendorRoutes, { kind: 'gate' }>

export type LabVendorMatch =
  | {
      readonly kind: 'vendor'
      readonly host: string
      readonly endpoint: LabVendorEndpoint
      readonly routes: LabGateRoutes
    }
  | { readonly kind: 'not_vendor' }

type VendorMatch = Extract<LabVendorMatch, { kind: 'vendor' }>

const NOT_VENDOR: LabVendorMatch = Object.freeze({ kind: 'not_vendor' })
/** A grant or sign-in with no lab routes. */
export const NO_LAB_VENDOR_ROUTES: LabVendorRoutes = Object.freeze({ kind: 'none' })

/** A host as the gate holds it: lowercase, no trailing dot. */
function bareHost(hostname: string): string {
  let host = hostname.toLowerCase()
  while (host.endsWith('.')) host = host.slice(0, -1)
  return host
}

/** Whether `url` is a vendor hop of `routes`: an exact registered host at the scheme and port it answers on. */
export function matchLabVendorHost(routes: LabVendorRoutes, url: URL): LabVendorMatch {
  switch (routes.kind) {
    case 'none':
      return NOT_VENDOR
    case 'gate': {
      if (url.username !== '' || url.password !== '') return NOT_VENDOR
      const host = bareHost(url.hostname)
      const endpoint = labVendorEndpoint(host)
      const port = url.port === '' ? { 'http:': 80, 'https:': 443 }[url.protocol] : Number(url.port)
      return url.protocol === `${endpoint.scheme}:` &&
        port === endpoint.port &&
        routes.hosts.some(h => h.host === host)
        ? { kind: 'vendor', host, endpoint, routes }
        : NOT_VENDOR
    }
    default:
      return assertNever(routes, 'LabVendorRoutes')
  }
}

/**
 * What no vendor host may be sent: a text wherever it stands, or a one-time code as a whole value. A code `isFor` the app, which made it
 * or shares its seed, or for a sign-in provider, whose published test code it is. The lab may stand in for that provider, so
 * such a code is refused only at the lab's own Firebase services.
 */
export type VendorSecret =
  | string
  | { readonly wholeValue: string; readonly isFor: 'app' | 'provider' }

export interface LabVendorRequest {
  readonly method: string
  readonly url: URL
  /** The browser's request headers (any case); credential and transport-managed headers are dropped here. */
  readonly headers: RawCallerHeaders
  readonly body: Buffer | null
}

export interface LabVendorResponse {
  readonly status: number
  /** Response header lines as sent, without transport-managed headers or `Set-Cookie` (kept host-side). */
  readonly headers: LosslessHeaderList
  readonly body: Buffer
}

export type LabVendorOutcome =
  | { readonly kind: 'answered'; readonly response: LabVendorResponse }
  | { readonly kind: 'refused'; readonly code: LabVendorRefusal; readonly reason: string }

type Refused = Extract<LabVendorOutcome, { kind: 'refused' }>

/** An admitted call to one of the lab's own Firebase services. */
type OwnCall =
  | { readonly at: 'sign_in'; readonly call: FirebaseCall }
  | { readonly at: 'firestore'; readonly call: FirestoreCall }

/** What of a request leaves, judged at that moment. `own`: null for one to an outside company's stand-in. */
interface LetGo {
  readonly kind: 'let_go'
  readonly own: OwnCall | null
  readonly path: string
  readonly headers: ReadonlyMap<string, string>
  readonly body: Buffer | null
}

export type LabVendorRefusal =
  | 'persona_secret_in_request'
  /** A call the lab's Firebase sign-in service or its Firestore gets from no browser of Kovo's, or not now. */
  | 'sign_in_service_refused'
  | 'request_undecodable'
  | 'request_too_large'
  | 'gate_refused'
  | 'gate_unreachable'
  | 'tls_untrusted'
  | 'vendor_unreachable'
  | 'response_too_large'
  | 'aborted'

/**
 * Whether a browser request header is never forwarded to a vendor host: a credential carrier
 * (`core/http/credential-headers.ts`; the session's own vendor cookies are added back) or a transport-managed /
 * connection-specific header Node recomputes (`core/http/hop-by-hop.ts`). `accept-encoding` is among the latter and is
 * set to `identity`, so the page body needs no decoding before the browser gets it.
 */
const droppedRequestHeader = (lower: string): boolean =>
  CREDENTIAL_HEADERS.has(lower) || HOP_BY_HOP_HEADERS.has(lower) || CONNECTION_SPECIFIC.has(lower)
/**
 * Whether a vendor response header never reaches the page: a credential carrier (`set-cookie`, kept host-side) or a
 * transport-managed / connection-specific header (Playwright frames the fulfilled body itself).
 */
const droppedResponseHeader = (lower: string): boolean =>
  RFC_CREDENTIAL_HEADERS.has(lower) ||
  HOP_BY_HOP_HEADERS.has(lower) ||
  CONNECTION_SPECIFIC.has(lower)

/** Whose browser it is, for the lab's own Firebase services; unless told, one that hands them no credential. */
const NO_ACCOUNT: FirebaseBrowser = Object.freeze({ kind: 'no_account' })

/**
 * One browser context's vendor hops: the cookies each vendor host set, sent back only to that host, and its calls to the
 * lab's Firebase sign-in service and its Firestore. Create one per browser context; it holds nothing else.
 */
export class LabVendorSession {
  readonly #jar = new Map<string, Map<string, string>>()
  readonly #firebase: LabFirebaseCustody
  readonly #firestore: LabFirestoreCustody
  readonly #turns: ChangeTurns
  /** The turn of each message with a change that is under way. The library says one again when its answer is late. */
  readonly #turnOf = new Map<string, Turn>()
  /** The turns that are not over, though the requests with their changes have ended; and what ends Kovo's own listening for them. */
  #awaited = { turns: 0, enough: new AbortController() }
  /** A scan's page closes: what still waits for its turn does not leave. A sign-in is over only when each change of it was made. */
  readonly #dropsWaiting: boolean
  readonly #closing = new AbortController()
  readonly #ended = new AbortController()
  /** Where this browser's Firestore is, since it asked something there. */
  #data: { readonly match: VendorMatch; readonly headers: RawCallerHeaders } | null = null
  /** Resolved, and replaced, whenever a request to Firestore has ended. */
  #dataChanged = Promise.withResolvers<void>()

  constructor(browser: FirebaseBrowser = NO_ACCOUNT) {
    this.#firebase = new LabFirebaseCustody(browser)
    this.#firestore = new LabFirestoreCustody(browser, token =>
      this.#firebase.isIdTokenOfItsOwn(token),
    )
    this.#turns = browser.kind === 'no_account' ? OUTSIDE_SCAN : browser.turns
    this.#dropsWaiting = browser.kind === 'scan'
  }

  /** What its pages listen to at the lab's Firestore. */
  get listening(): FirestoreListening {
    return this.#firestore
  }

  /** The browser is gone or was stopped: nothing more leaves, and what is under way ends, but for a change that has left. */
  end(): void {
    this.#ended.abort()
  }

  /**
   * Lets no page change data at Firestore from now on, and waits until every change that was on its way has its answer. Anything but
   * `none`: they did not all get one until `signal` ended the waiting, and one may still be made.
   */
  async endChanges(signal: AbortSignal): Promise<ChangesUnderWay> {
    this.#firestore.closeChanges()
    if (this.#dropsWaiting) this.#closing.abort()
    await this.#changesAnswered(signal)
    this.#firestore.endChanges()
    return this.#firestore.changes()
  }

  async #changesAnswered(signal: AbortSignal): Promise<ChangesUnderWay> {
    const ended = AbortSignal.any([signal, this.#ended.signal])
    const over = whenAborted(ended)
    while (this.#firestore.changes() === 'under_way' && !ended.aborted) {
      await Promise.race([this.#dataChanged.promise, over])
    }
    return this.#firestore.changes()
  }

  /** Listens with `url` for the answer to a change that no page listens for, until there is none any more. */
  async #hear(url: URL): Promise<void> {
    if (this.#data === null) return
    const { match, headers } = this.#data
    const { signal } = this.#awaited.enough
    const req: LabVendorRequest = { method: 'GET', url, headers, body: null }
    const outcome = await this.#exchange(match, req, [], signal, null)
    if (outcome.kind === 'answered' || outcome.code === 'aborted') return
    this.#firestore.cannotHear(url)
    this.#dataEnded()
  }

  /** Lets the change in `call` begin its turn, which {@link #endTurn} ends; null when it changes nothing. */
  async #beginTurn(call: FirestoreCall, signal: AbortSignal): Promise<BegunTurn | Untold | null> {
    if (call.change === null) return null
    const names = this.#firestore.changesIn(call)
    const before = names.flatMap(name => this.#turnOf.get(name) ?? [])
    if (names.length > 0 && before.length === names.length) {
      const turns = await Promise.all(before.map(({ turn }) => turn))
      const cut = AbortSignal.any(before.map(one => one.cut))
      return (
        turns.find(turn => turn.kind === 'refused') ?? { kind: 'begun', over: () => undefined, cut }
      )
    }
    const ends = new AbortController()
    const waits = AbortSignal.any([signal, this.#closing.signal])
    const turn = this.#turns.begin(call.change, waits, () => ends.abort())
    const cut = ends.signal
    for (const name of names) this.#turnOf.set(name, { turn, cut })
    const forget = (): void => names.forEach(name => this.#turnOf.delete(name))
    try {
      const begun = await turn
      if (begun.kind === 'refused') {
        forget()
        return begun
      }
      return { kind: 'begun', over: () => (forget(), begun.over()), cut }
    } catch (error) {
      forget()
      this.#firestore.unanswered(call, false)
      this.#dataEnded()
      throw error
    }
  }

  /**
   * Ends the turn of `call` once each change in it has its answer, or none will come. `gone`: the browser is, and then the server makes
   * no message any more that waits for one before it, or that may never have arrived.
   */
  async #endTurn(call: FirestoreCall, { over, cut }: BegunTurn, gone: AbortSignal): Promise<void> {
    this.#awaited.turns++
    const [isCut, isGone] = [whenAborted(cut), whenAborted(gone)]
    const mayCome = () =>
      gone.aborted ? this.#firestore.willAnswer(call) : !this.#firestore.hasAnswered(call)
    while (!cut.aborted && mayCome()) {
      const { promise } = this.#dataChanged
      for (const url of this.#firestore.unheard()) void this.#hear(url)
      await Promise.race([promise, isCut, ...(gone.aborted ? [] : [isGone])])
    }
    if (--this.#awaited.turns === 0) {
      this.#awaited.enough.abort()
      this.#awaited.enough = new AbortController()
    }
    over()
  }

  #dataEnded(): void {
    const { resolve } = this.#dataChanged
    this.#dataChanged = Promise.withResolvers<void>()
    resolve()
  }

  /**
   * Send one browser request to its vendor host through the lab gate (`match` from {@link matchLabVendorHost}),
   * refusing it when its URL, headers or body hold any of the context's persona `secrets`, or a token the lab's Firebase
   * sign-in service gave this browser. That service and the lab's Firestore get a credential in the one place their files name.
   * `withinMs`: how long it may take from when it may leave, so without the time in which a change waits for its turn; null: as long as
   * `signal` lets it.
   */
  async exchange(
    match: VendorMatch,
    req: LabVendorRequest,
    secrets: readonly VendorSecret[],
    signal: AbortSignal,
    withinMs: number | null = null,
  ): Promise<LabVendorOutcome> {
    return this.#exchange(
      match,
      req,
      secrets,
      AbortSignal.any([signal, this.#ended.signal]),
      withinMs,
    )
  }

  async #exchange(
    match: VendorMatch,
    req: LabVendorRequest,
    secrets: readonly VendorSecret[],
    ended: AbortSignal,
    withinMs: number | null,
  ): Promise<LabVendorOutcome> {
    const inTime = (): AbortSignal =>
      withinMs === null ? ended : AbortSignal.any([ended, AbortSignal.timeout(withinMs)])
    let until = inTime()
    const judged = this.#judge(match, req, secrets, 'first')
    if (judged.kind === 'refused') return judged
    const { own } = judged
    let turn: BegunTurn | null = null
    if (own?.at === 'firestore') {
      this.#data ??= { match, headers: originOf(req.headers) }
      if (this.#firestore.isTooEarly(own.call) && (await this.#changesAnswered(until)) !== 'none')
        return cancelled(match.host)
      this.#firestore.leaves(own.call)
      const begun = await this.#beginTurn(own.call, ended)
      if (begun?.kind === 'refused') {
        this.#firestore.unanswered(own.call, false)
        this.#dataEnded()
        const { reason } = this.#firestore.notBegun(own.call.change?.told ?? '', begun.why)
        return refused('sign_in_service_refused', reason)
      }
      turn = begun
      if (turn !== null) until = inTime()
    }
    if (own?.at === 'sign_in') this.#firebase.leaves(own.call)
    const wire = wireUntil(until, turn)
    const letGo = (): LetGo | Refused => {
      const again = this.#judge(match, req, secrets, 'again')
      if (again.kind === 'refused') return again
      if (this.#firestore.isHeard(req.url)) return cancelled(match.host)
      wire.leaves()
      return again
    }
    const news = own?.at === 'firestore' && own.call.ask.kind === 'wait' ? own.call : null
    const hears = (soFar: string): void => {
      if (news !== null) this.#firestore.hears(news, soFar)
      this.#dataEnded()
    }
    const settled = exchangeThroughGate(match, req, letGo, news && hears, wire.signal).then(
      outcome => {
        wire.ends()
        const answer = outcome.kind === 'answered' ? outcome.response : null
        if (own?.at === 'firestore') {
          if (answer === null) this.#firestore.unanswered(own.call, wire.hasLeft())
          else this.#firestore.answered(own.call, answer.status, answer.body)
          this.#dataEnded()
          if (turn !== null) void this.#endTurn(own.call, turn, ended)
        }
        if (outcome.kind === 'refused') return outcome
        const { status, body } = outcome.response
        if (own?.at === 'sign_in') this.#firebase.answered(own.call, status, body)
        this.#remember(match.host, outcome.setCookies)
        return { kind: 'answered', response: outcome.response } as const
      },
    )
    return Promise.race([settled, wire.goesOn.then(() => cancelled(match.host))])
  }

  /** What one of the lab's own Firebase services gets of `req`; null when it goes to an outside company's stand-in. */
  #toOwnService(
    match: VendorMatch,
    req: LabVendorRequest,
    secrets: readonly VendorSecret[],
    asking: Asking,
  ): { readonly own: OwnCall; readonly leaving: Leaving } | Refused | null {
    if (!asksLabFirebase(match, req.url)) return null
    if (asksFirestore(req.url)) {
      const hidden = [...secrets, ...this.#firebase.issued()]
      const asked = this.#firestore.admit(
        req,
        text => searchSecrets(text, new Map(), { kind: 'none' }, hidden) !== 'clean',
        asking,
      )
      if (asked.kind === 'refused') return refused('sign_in_service_refused', asked.reason)
      return { own: { at: 'firestore', call: asked.call }, leaving: asked.leaving }
    }
    const asked = this.#firebase.admit(req, secrets, asking)
    if (asked.kind === 'refused') return refused('sign_in_service_refused', asked.reason)
    return { own: { at: 'sign_in', call: asked.call }, leaving: asked.leaving }
  }

  /** Whether `req` may leave as things stand now, and what of it does. */
  #judge(
    match: VendorMatch,
    req: LabVendorRequest,
    secrets: readonly VendorSecret[],
    asking: Asking,
  ): LetGo | Refused {
    const asked = this.#toOwnService(match, req, secrets, asking)
    if (asked !== null && 'kind' in asked) return asked
    const { own = null, leaving = null } = asked ?? {}
    const headers = new Map<string, string>()
    for (const [name, value] of Object.entries(req.headers)) {
      const lower = name.toLowerCase()
      if (droppedRequestHeader(lower) || lower.startsWith(':')) continue
      if (leaving === null || !staysWithKovo(lower)) headers.set(lower, value)
    }
    const { body } = leaving ?? req
    const sent: SentBody =
      leaving !== null
        ? { kind: 'texts', texts: leaving.searched.texts }
        : body === null
          ? { kind: 'none' }
          : { kind: 'bytes', bytes: body }
    const hidden = [
      ...secrets.filter(one => typeof one === 'string' || one.isFor === 'app' || own !== null),
      ...this.#firebase.issued(),
    ]
    const scan = searchSecrets(leaving?.searched.address ?? req.url.href, headers, sent, hidden)
    if (scan === 'secret') {
      if (own === null)
        return refused(
          'persona_secret_in_request',
          `Kovo refused to send a persona credential to the faked vendor host ${match.host}.`,
        )
      const reason =
        "it had a password or a token outside the one place where the lab's " +
        `${own.at === 'firestore' ? 'Firestore' : 'Firebase sign-in service'} reads one`
      if (own.at === 'firestore' && own.call.change !== null) this.#firestore.changeHeldBack(reason)
      return refused('sign_in_service_refused', reason)
    }
    if (scan === 'undecodable')
      return refused(
        'request_undecodable',
        `Kovo refused a request to the faked vendor host ${match.host}: its URL or body has a malformed percent ` +
          'escape, so it cannot be checked for persona credentials.',
      )
    // Everything of the page was searched, also what does not leave.
    if (leaving?.withPageHeaders === false) headers.clear()
    for (const [name, value] of leaving?.headers ?? []) headers.set(name, value)
    headers.set('accept-encoding', 'identity')
    const cookies = this.#jar.get(match.host)
    if (cookies !== undefined && cookies.size > 0)
      headers.set('cookie', [...cookies].map(([name, value]) => `${name}=${value}`).join('; '))
    if (body !== null) headers.set('content-length', String(body.length))
    headers.set('host', req.url.host)
    const path = leaving?.path ?? req.url.pathname + req.url.search
    return { kind: 'let_go', own, path, headers, body }
  }

  #remember(host: string, setCookies: readonly string[]): void {
    for (const line of setCookies) {
      const pair = line.split(';', 1)[0] ?? ''
      const eq = pair.indexOf('=')
      if (eq <= 0) continue
      const name = pair.slice(0, eq).trim()
      const value = pair.slice(eq + 1).trim()
      const attrs = line.slice(pair.length).toLowerCase()
      const jar = this.#jar.get(host) ?? new Map<string, string>()
      // A cookie the vendor expires (`Max-Age=0`) or empties is removed; every other attribute keeps host scope.
      if (value === '' || attrs.includes('max-age=0')) jar.delete(name)
      else jar.set(name, value)
      this.#jar.set(host, jar)
    }
  }
}

/** Chromium wrote it, and Firestore's answer names it. */
const originOf = (headers: RawCallerHeaders): RawCallerHeaders =>
  asRawCallerHeaders(
    Object.fromEntries(Object.entries(headers).filter(([name]) => name.toLowerCase() === 'origin')),
  )

type Untold = Extract<ChangeTurn, { readonly kind: 'refused' }>
/** `cut`: aborted when the turn may last no longer, whatever is under way in it. */
type BegunTurn = Extract<ChangeTurn, { readonly kind: 'begun' }> & { readonly cut: AbortSignal }
interface Turn {
  readonly turn: Promise<ChangeTurn>
  readonly cut: AbortSignal
}

/**
 * How long a request may have its connection: until `until`, or, once a change in it has left, as long as its turn may last. `goesOn`
 * resolves when `until` is over and the request goes on without its caller.
 */
function wireUntil(until: AbortSignal, turn: BegunTurn | null) {
  const wire = new AbortController()
  const goesOn = Promise.withResolvers<void>()
  let left = false
  const callerGoes = (): void => (left && turn !== null ? goesOn.resolve() : wire.abort())
  const cut = (): void => wire.abort()
  if (until.aborted || turn?.cut.aborted) wire.abort()
  until.addEventListener('abort', callerGoes, { once: true })
  turn?.cut.addEventListener('abort', cut, { once: true })
  return {
    signal: wire.signal,
    goesOn: goesOn.promise,
    leaves: (): void => void (left = true),
    hasLeft: () => left,
    ends: (): void => {
      until.removeEventListener('abort', callerGoes)
      turn?.cut.removeEventListener('abort', cut)
    },
  }
}

const whenAborted = (signal: AbortSignal): Promise<void> =>
  signal.aborted
    ? Promise.resolve()
    : new Promise(resolve => signal.addEventListener('abort', () => resolve(), { once: true }))

type GateExchange =
  | {
      readonly kind: 'answered'
      readonly response: LabVendorResponse
      readonly setCookies: readonly string[]
    }
  | Refused

const refused = (code: LabVendorRefusal, reason: string): Refused => ({
  kind: 'refused',
  code,
  reason,
})

const cancelled = (host: string): Refused =>
  refused('aborted', `The request to ${host} was cancelled.`)

/** Open the CONNECT tunnel through the lab gate: the raw socket once the gate answered 200, else a refusal. */
function connectThroughGate(
  { routes, host, endpoint }: VendorMatch,
  signal: AbortSignal,
): Promise<{ kind: 'tunnel'; socket: net.Socket } | Refused> {
  return new Promise(resolve => {
    const socket = net.connect({ host: routes.proxy.host, port: routes.proxy.port })
    let head = Buffer.alloc(0)
    const done = (value: { kind: 'tunnel'; socket: net.Socket } | Refused) => {
      socket.off('data', onData)
      signal.removeEventListener('abort', onAbort)
      if (value.kind !== 'tunnel') socket.destroy()
      resolve(value)
    }
    const onAbort = () => done(cancelled(host))
    const onData = (chunk: Buffer) => {
      head = Buffer.concat([head, chunk])
      const end = head.indexOf('\r\n\r\n')
      if (end < 0) return
      const statusLine = head.subarray(0, head.indexOf('\r\n')).toString('latin1')
      const status = statusLine.split(' ')[1]
      // The client speaks first in the tunnel; a gate never sends bytes after its 200 before the client speaks.
      if (status === '200' && end + 4 === head.length) return done({ kind: 'tunnel', socket })
      done(refused('gate_refused', `The lab egress gate refused ${host}: ${statusLine}.`))
    }
    if (signal.aborted) return onAbort()
    signal.addEventListener('abort', onAbort, { once: true })
    socket.on('data', onData)
    socket.once('error', error =>
      done(
        refused(
          'gate_unreachable',
          `The lab egress gate is unreachable (${errorCode(error)}); is the lab running?`,
        ),
      ),
    )
    socket.once('connect', () =>
      socket.write(
        `CONNECT ${host}:${endpoint.port} HTTP/1.1\r\nhost: ${host}:${endpoint.port}\r\n\r\n`,
      ),
    )
  })
}

function errorCode(error: unknown): string {
  if (error instanceof Error) return (error as NodeJS.ErrnoException).code ?? error.message
  return String(error)
}

/** The page's whole body, or why there is none: a browser is never given a cut or unreadable vendor page. */
function vendorPageBody(
  host: string,
  capture: WireBodyCapture,
): { readonly kind: 'page'; readonly bytes: Buffer } | Refused {
  switch (capture.kind) {
    case 'bodiless':
      return { kind: 'page', bytes: Buffer.alloc(0) }
    case 'complete':
      return { kind: 'page', bytes: capture.rawBytes }
    case 'stream_horizon':
      return capture.horizon.linksTruncated
        ? refused('vendor_unreachable', `The faked vendor host ${host} never ended its stream.`)
        : { kind: 'page', bytes: capture.rawBytes }
    case 'truncated':
      return refused(
        'response_too_large',
        `The faked vendor page at ${host} exceeded ${capture.capBytes} bytes.`,
      )
    case 'unsupported_encoding':
    case 'decode_error':
      return refused(
        'vendor_unreachable',
        `The faked vendor page at ${host} is not readable as ${capture.contentEncoding}.`,
      )
    default:
      return assertNever(capture, 'WireBodyCapture')
  }
}

/**
 * `letGo` is asked once the connection stands, and what it says then is what leaves. `hears`, if anybody does, gets all of the answer so
 * far.
 */
async function exchangeThroughGate(
  match: VendorMatch,
  req: Pick<LabVendorRequest, 'method'>,
  letGo: () => LetGo | Refused,
  hears: ((soFar: string) => void) | null,
  signal: AbortSignal,
): Promise<GateExchange> {
  const { caPem } = match.routes
  const secured = match.endpoint.scheme === 'https'
  if (secured && caPem === null)
    return refused('tls_untrusted', `The lab has no CA certificate to check ${match.host} against.`)
  const tunnel = await connectThroughGate(match, signal)
  if (tunnel.kind !== 'tunnel') return tunnel
  return new Promise<GateExchange>(resolve => {
    let phase: 'handshaking' | 'connected' | 'over' = secured ? 'handshaking' : 'connected'
    const finish = (value: GateExchange) => {
      if (phase === 'over') return
      phase = 'over'
      signal.removeEventListener('abort', onAbort)
      if (value.kind !== 'answered') stream.destroy()
      resolve(value)
    }
    const stream: net.Socket =
      secured && caPem !== null
        ? tls.connect({
            socket: tunnel.socket,
            servername: match.host,
            ca: [caPem],
            rejectUnauthorized: true,
            ALPNProtocols: ['http/1.1'],
          })
        : tunnel.socket
    const onAbort = () => finish(cancelled(match.host))
    signal.addEventListener('abort', onAbort, { once: true })
    stream.once('error', error => {
      const code = errorCode(error)
      switch (phase) {
        case 'handshaking':
          // Inside the gate's tunnel, an error before the handshake completed is the handshake refusing the certificate.
          return finish(
            refused(
              'tls_untrusted',
              `${match.host} did not present a lab-CA certificate for its name (${code}).`,
            ),
          )
        case 'connected':
          return finish(
            refused(
              'vendor_unreachable',
              `The faked vendor host ${match.host} did not answer (${code}).`,
            ),
          )
        case 'over':
          return
        default:
          return assertNever(phase, 'vendor exchange phase')
      }
    })
    const send = (): void => {
      if (phase === 'over') return
      phase = 'connected'
      const going = letGo()
      if (going.kind === 'refused') return finish(going)
      const request = http.request({
        createConnection: () => stream,
        method: req.method,
        path: going.path,
        headers: Object.fromEntries(going.headers),
      })
      request.once('error', error =>
        finish(
          refused(
            'vendor_unreachable',
            `The faked vendor host ${match.host} did not answer (${errorCode(error)}).`,
          ),
        ),
      )
      request.once('response', res => {
        const rawHeaders = parseRawHeadersNullProto(res.rawHeaders)
        const status = res.statusCode ?? 502
        const brokeOff = (error: unknown) =>
          refused(
            'vendor_unreachable',
            `The faked vendor host ${match.host} broke off (${errorCode(error)}).`,
          )
        if (hears !== null) {
          let soFar = Buffer.alloc(0)
          res.on('data', (part: Buffer) => hears((soFar = Buffer.concat([soFar, part])).toString()))
        }
        readWireBody({
          wire: res,
          exchange: { method: req.method, status },
          headers: rawHeaders,
          cap: BROKER_RESPONSE_BODY_HARD_MAX_BYTES,
          wholeBodyMaxBytes: null,
          label: 'Lab vendor response',
          isDone: () => phase === 'over',
          wireComplete: () => res.complete,
          cancelWire: () => res.destroy(),
          trailers: () => res.trailers,
          fail: error => finish(brokeOff(error)),
          settle: (capture, headers) => {
            const body = vendorPageBody(match.host, capture)
            if (body.kind === 'refused') return finish(body)
            const lines: Array<readonly [string, string]> = []
            for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) {
              const name = res.rawHeaders[i]!
              const lower = name.toLowerCase()
              // `headers` describes the settled body: a decoded one no longer has its coding.
              if (!droppedResponseHeader(lower) && Object.hasOwn(headers, lower))
                lines.push([name, res.rawHeaders[i + 1]!])
            }
            finish({
              kind: 'answered',
              response: { status, headers: toLosslessHeaderList(lines), body: body.bytes },
              setCookies: rawHeaders['set-cookie'] ?? [],
            })
            stream.end()
          },
        })
      })
      if (going.body !== null) request.end(going.body)
      else request.end()
    }
    // It may have been cancelled since the tunnel opened, when nobody listened.
    if (signal.aborted) return onAbort()
    if (secured) stream.once('secureConnect', send)
    else send()
  })
}

/** The Playwright `Route` surface a vendor hop is answered through (both browsers' `context.route` handlers). */
export interface LabVendorRouteHandle {
  fulfill(options: { status: number; headers: Record<string, string>; body: Buffer }): Promise<void>
  abort(errorCode: string): Promise<void>
}

/**
 * Answer one routed browser request with its vendor host's page through the lab gate, or abort it when the hop was
 * refused (never `continue()`: the browser's own network would resolve the real vendor host).
 */
export async function answerLabVendorHop(
  route: LabVendorRouteHandle,
  session: LabVendorSession,
  match: VendorMatch,
  req: LabVendorRequest,
  secrets: readonly VendorSecret[],
  signal: AbortSignal,
  withinMs: number | null = null,
): Promise<LabVendorOutcome> {
  const outcome = await session.exchange(match, req, secrets, signal, withinMs)
  if (outcome.kind === 'answered') {
    const { status, headers, body } = outcome.response
    await route.fulfill({ status, headers: fulfillHeaders(headers), body }).catch(() => undefined)
  } else {
    await route.abort('blockedbyclient').catch(() => undefined)
  }
  return outcome
}

/**
 * The Playwright `fulfill` edge takes one value per header name: repeated lines of a name are joined with `, ` (RFC
 * 9110 §5.3 list syntax; `Set-Cookie`, the one header that cannot be joined, never reaches the page).
 */
function fulfillHeaders(lines: LosslessHeaderList): Record<string, string> {
  const folded = new Map<string, string>()
  for (const [name, value] of lines) {
    const lower = name.toLowerCase()
    const seen = folded.get(lower)
    folded.set(lower, seen === undefined ? value : `${seen}, ${value}`)
  }
  return Object.fromEntries(folded)
}
