/**
 * What Kovo's browsers may ask of the lab's Firebase sign-in service (`packages/cli/assets/lab-firebase/`). Every other host the
 * lab routes imitates an outside company and never gets a credential (`lab-vendor-route.ts`). This one is the app's own sign-in
 * server, run by Kovo in the lab, so it alone gets what a test account signs in with:
 *
 *   call                   browser    what may pass
 *   sign in by password    sign-in    once, in a step in which Kovo typed the password: exactly that password, for the account
 *                                     Kovo typed, without an ID token beside it. An answer with an error leaves the one time
 *                                     open; any other answer, or none, uses it up
 *   read the account       both       the ID token in the body's `idToken`: in a sign-in browser one the service gave it, in a
 *                                     scan browser one that says it is an ID token of Firebase ({@link isIdToken}). One that
 *                                     its account came with passes as the service made it, whatever it holds. Any other is a
 *                                     text of the page: neither a secret nor, in what it encodes, a password may stand in it
 *   read the settings      both       no credential
 *   renew the session      sign-in    the form the library sends and nothing beside it: `grant_type=refresh_token`, and as
 *                                     `refresh_token` one that the service gave this very browser. An app may ask for a fresh
 *                                     token right after the sign-in, before it hands one to its server. A scan browser gets a
 *                                     fresh session from Kovo, which signs the account in again. No header of the page leaves
 *                                     with it, and its address says nothing of the form ({@link renewalSearch})
 *   everything else        none       refused: a new account, a change, mail, Google
 *
 * A credential is taken out of its one place here; the caller searches everything else of the request for secrets, the tokens
 * the service gave included, as it does for every vendor. What leaves is the JSON or form that was read and judged, written anew,
 * so a field that stands twice in a body or is spelled with escapes cannot hide one from the judge. Of the headers, those that the
 * browser and the unchanged library write whoever signs in do not leave ({@link staysWithKovo}).
 *
 * The service is known by the lab's own route (`firebase`) and by nothing else. On `www.googleapis.com` it shares the host with
 * the lab's stand-in for Google: only the sign-in paths of the old libraries are its own there. On `oauth2.googleapis.com`
 * only the app's server asks for Firebase, and a browser gets the rules of every stand-in. In a lab without a stand-in for Google
 * it is this service that answers there, a browser too. The lab's Firestore has the same route and a file of its own, which
 * says what it gets (`lab-firestore-service.ts`).
 *
 * Not known as tokens: one in an answer with an error, and one in a field other than those of the service's two answers that
 * give any ({@link firebaseTokensOf}). A renewal token says nothing of itself that would tell it from any other text.
 */
import type { LabVendorRoutes } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isRfcShapingHeader } from '../../core/http/credential-headers.ts'
import { toLosslessHeaderList, type LosslessHeaderList } from '../../core/http/header-planes.ts'
import { decodeJwtClaims } from '../../core/http/jwt-claims.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { parseCompactJws } from '../transport/broker-wire-custody.ts'
import type { ChangeTurns } from './lab-firestore-turns.ts'
import { searchSecrets, type SoughtSecret } from './secret-search.ts'

/** The vendor of its routes (`FIREBASE.routes` in `packages/cli/src/lab-firebase.mjs`). */
const VENDOR = 'firebase'
const SHARED_HOST = 'www.googleapis.com'
/** Led to the service for the app's own server alone (`SHARED_HOSTS` in `packages/cli/assets/lab-firebase/hosts.mjs`). */
const SERVER_HOST = 'oauth2.googleapis.com'
const TOKEN_HOST = 'securetoken.googleapis.com'
/** Where the lab's Firestore answers: the app's data, and nobody signs in there. */
export const FIRESTORE_HOST = 'firestore.googleapis.com'
const OLD_PATH = '/identitytoolkit/v3/relyingparty/'

export type FirebaseCall = 'password_sign_in' | 'account_lookup' | 'project_settings' | 'renewal'

/** The path as the service reads it (`pathOf` in its `server.mjs`), or null when it has a malformed escape. */
function readPath({ pathname }: URL): string | null {
  try {
    return decodeURIComponent(pathname)
  } catch (error) {
    if (error instanceof URIError) return null
    throw error
  }
}

/** Whether the lab's Firebase sign-in service answers at `origin`, alone or beside the stand-in for Google. */
export function isLabFirebaseOrigin(routes: LabVendorRoutes, origin: CanonicalOrigin): boolean {
  return (
    routes.kind === 'gate' &&
    routes.hosts.some(
      ({ host, vendor }) =>
        vendor === VENDOR &&
        host !== SERVER_HOST &&
        host !== FIRESTORE_HOST &&
        origin === `https://${host}`,
    )
  )
}

/** Whether the lab signs users in at Kovo's own Firebase service. */
export const hasLabFirebase = (routes: LabVendorRoutes): boolean =>
  routes.kind === 'gate' && routes.hosts.some(({ vendor }) => vendor === VENDOR)

/** Whether a request to the routed `host` is one to the lab's Firebase sign-in service, or to its Firestore. */
export function asksLabFirebase(
  { routes, host }: { readonly routes: LabVendorRoutes; readonly host: string },
  url: URL,
): boolean {
  if (routes.kind !== 'gate' || host === SERVER_HOST) return false
  if (!routes.hosts.some(routed => routed.host === host && routed.vendor === VENDOR)) return false
  return host !== SHARED_HOST || (readPath(url)?.startsWith(OLD_PATH) ?? true)
}

/**
 * Which call a request to the service is, or null for one that no browser of Kovo's makes. All but the renewal have two
 * addresses: the one the libraries use from version 9 on, and that of the ones before.
 */
export function firebaseCallOf(method: string, { host, pathname }: URL): FirebaseCall | null {
  switch (`${method} ${host}${pathname}`) {
    case 'POST identitytoolkit.googleapis.com/v1/accounts:signInWithPassword':
    case `POST ${SHARED_HOST}${OLD_PATH}verifyPassword`:
      return 'password_sign_in'
    case 'POST identitytoolkit.googleapis.com/v1/accounts:lookup':
    case `POST ${SHARED_HOST}${OLD_PATH}getAccountInfo`:
      return 'account_lookup'
    case 'GET identitytoolkit.googleapis.com/v1/projects':
    case `GET ${SHARED_HOST}${OLD_PATH}getProjectConfig`:
      return 'project_settings'
    case `POST ${TOKEN_HOST}/v1/token`:
      return 'renewal'
    default:
      return null
  }
}

// @syntactic-regex: wire-grammar RFC 6749 §6 — the two form fields of a token refresh
const RENEWAL_FIELDS: ReadonlySet<string> = new Set(['grant_type', 'refresh_token'])

/** The query a renewal leaves with: the page's own without the form's fields, which the service reads from the body alone. */
function renewalSearch({ searchParams }: URL): string {
  const kept = [...searchParams].filter(([name]) => !RENEWAL_FIELDS.has(name.toLowerCase()))
  return kept.length === 0 ? '' : `?${new URLSearchParams(kept)}`
}

const SIGNS_IN_AGAIN = 'Kovo signs the account in again itself, so no page renews its session'
const RENEWS =
  "only Kovo's sign-in browser renews a session, with exactly the form of Firebase's library and a renewal token that the " +
  "lab's Firebase sign-in service had given this browser"

/** Why a call that {@link firebaseCallOf} does not know is refused. */
export const refusedFirebaseCall = ({ hostname }: URL): string =>
  hostname === TOKEN_HOST
    ? RENEWS
    : "Kovo's browsers ask the lab's Firebase sign-in service only to sign in with the password Kovo typed and to read the " +
      'signed-in account and the project; a new account, a change to one, mail and other ways to sign in are refused'

/** What the library adds to its calls: its version, the public id of the app, the language and App Check, which no lab has. */
// @syntactic-regex: wire-grammar `HttpHeader` of the `firebase` library — exact request header names it sends
const LIBRARY_HEADERS: ReadonlySet<string> = new Set([
  'x-client-version',
  'x-firebase-client',
  'x-firebase-gmpid',
  'x-firebase-locale',
  'x-firebase-appcheck',
])

/**
 * Whether a request header (`lower`: its name) is one the browser or the unchanged library writes whoever signs in. The service
 * reads none of them, so none is sent to it, and nothing a page put in one gets out: a simple password that is also a part of
 * one is no reason to refuse.
 */
export const staysWithKovo = (lower: string): boolean =>
  LIBRARY_HEADERS.has(lower) || isRfcShapingHeader(lower)

const ISSUER = 'https://securetoken.google.com/'

/**
 * Whether `value` says of itself that it is an ID token of Firebase: a signed token (RFC 7515) whose issuer is that of the
 * project it is for. Whether the signature is right, the service says.
 */
function isIdToken(value: string): boolean {
  if ((parseCompactJws(value)?.signatureBytes ?? 0) === 0) return false
  const { iss, aud } = decodeJwtClaims(value) ?? {}
  return typeof aud === 'string' && aud !== '' && iss === ISSUER + aud
}

/** Whether one of `passwords` stands in what a part of the token `value` encodes: its header, its claims or its signature. */
function encodesPassword(value: string, passwords: readonly string[]): boolean {
  const texts = value.split('.').map(part => Buffer.from(part, 'base64url').toString('utf8'))
  return searchSecrets('', new Map(), { kind: 'texts', texts }, passwords) === 'secret'
}

/** The tokens of an answer that signed somebody in or renewed a session, by the fields that hold them. */
export interface FirebaseTokens {
  readonly idTokens: readonly string[]
  readonly refreshTokens: readonly string[]
}

export function firebaseTokensOf(answer: string): FirebaseTokens {
  const read = jsonObject(answer)
  const fields = (...names: string[]): string[] =>
    names.flatMap(name => (typeof read?.[name] === 'string' && read[name] ? [read[name]] : []))
  return {
    // A sign-in names them the first way, a renewal the others: its access token is the ID token once more.
    idTokens: fields('idToken', 'id_token', 'access_token'),
    refreshTokens: fields('refreshToken', 'refresh_token'),
  }
}

/** What Kovo typed: the password and the account's name. */
export interface TypedFirebaseAccount {
  readonly password: string
  readonly account: string
}

/** What a browser of Kovo's may hand to the service. */
export type FirebaseBrowser =
  /** Nobody said whose browser it is: no credential passes. */
  | { readonly kind: 'no_account' }
  /** `typed`: what Kovo typed in the sign-in step under way, or null when none is; `turns`: what a change at Firestore waits for. */
  | {
      readonly kind: 'sign_in'
      readonly typed: () => TypedFirebaseAccount | null
      readonly turns: ChangeTurns
    }
  | ScanBrowser

/** A browser that shows the pages of a scan, as one account or as a visitor. */
export interface ScanBrowser {
  readonly kind: 'scan'
  /** What the accounts of the scan sign in with, which is no token. */
  readonly passwords: () => readonly string[]
  /** Whether a text is one that the account came with whose pages these are. A visitor came with none. */
  readonly isOwn: (text: string) => boolean
  /** Whether pages of `origin` are the app's. */
  readonly isApp: (origin: string) => boolean
  /** Who judges each change of its pages at the lab's Firestore, and lets it wait its turn. */
  readonly turns: ChangeTurns
  /** A page wanted to change data in the lab's Firestore, and that did not leave. `reason` names at most the place. */
  readonly onHeldBack: (reason: string) => void
}

/** What leaves of an admitted request to one of the lab's own Firebase services, written anew, and what is searched before. */
export interface Leaving {
  /** Path and query. */
  readonly path: string
  readonly body: Buffer | null
  /** Headers that Kovo writes itself, once everything was searched. */
  readonly headers: LosslessHeaderList
  /** Whether the page's other headers leave too. They are searched either way. */
  readonly withPageHeaders: boolean
  /** Every text of the page in it but the known credential in its one place: of the address, and of the body. */
  readonly searched: { readonly address: string; readonly texts: readonly string[] }
}

export type FirebaseAdmission =
  | { readonly kind: 'refused'; readonly reason: string }
  | { readonly kind: 'admitted'; readonly call: FirebaseCall; readonly leaving: Leaving }

export type JsonObject = Readonly<Record<string, unknown>>

export function jsonObject(text: string): JsonObject | null {
  try {
    const value: unknown = JSON.parse(text)
    return value !== null && typeof value === 'object' && !Array.isArray(value)
      ? (value as JsonObject)
      : null
  } catch (error) {
    if (error instanceof SyntaxError) return null
    throw error
  }
}

/** `again`: the same request, asked about once more right before its bytes go. */
export type Asking = 'first' | 'again'

const NOT_GIVEN =
  "the ID token in it was not one that the lab's Firebase sign-in service had given this browser"

/** The body of a call was written anew: a renewal is a form, every other one JSON. */
export const JSON_TYPE = toLosslessHeaderList([['content-type', 'application/json']])
export const FORM_TYPE = toLosslessHeaderList([
  ['content-type', 'application/x-www-form-urlencoded'],
])

export const refuse = (reason: string) => ({ kind: 'refused', reason }) as const

/** The calls of ONE browser to the service, and the tokens it got there. */
export class LabFirebaseCustody {
  readonly #browser: FirebaseBrowser
  /** The one sign-in of this browser. */
  #signIn: 'open' | 'used' = 'open'
  readonly #idTokens = new Set<string>()
  readonly #refreshTokens = new Set<string>()

  constructor(browser: FirebaseBrowser) {
    this.#browser = browser
  }

  /** The tokens the service gave this browser: secrets for every other host. */
  issued(): string[] {
    return [...this.#idTokens, ...this.#refreshTokens]
  }

  /** Whether `token` is an ID token of the account in this browser: one the service gave it here, or that a scan's page came with. */
  isIdTokenOfItsOwn(token: string): boolean {
    switch (this.#browser.kind) {
      case 'no_account':
        return false
      case 'sign_in':
        return this.#idTokens.has(token)
      case 'scan':
        return isIdToken(token) && this.#browser.isOwn(token)
      default:
        return assertNever(this.#browser)
    }
  }

  /**
   * Whether a request to the service may leave, and as what. It changes nothing: {@link leaves} does. `secrets`: those of the
   * browser's accounts, the tokens they came with included.
   */
  admit(
    {
      method,
      url,
      body,
    }: { readonly method: string; readonly url: URL; readonly body: Buffer | null },
    secrets: readonly SoughtSecret[],
    asking: Asking,
  ): FirebaseAdmission {
    const call = firebaseCallOf(method, url)
    if (call === null) return refuse(refusedFirebaseCall(url))
    // Host and path of a call are the same whoever signs in, so only what the page adds to them is searched.
    const { pathname, search } = url
    const plain = { path: pathname + search, withPageHeaders: true }
    if (call === 'project_settings') {
      const searched = { address: search, texts: [] }
      return {
        ...{ kind: 'admitted', call },
        leaving: { ...plain, body: null, headers: toLosslessHeaderList([]), searched },
      }
    }
    if (call === 'renewal') {
      const renewal = this.#renewal(body?.toString('utf8') ?? '')
      if (typeof renewal === 'string') return refuse(renewal)
      const form = { body: Buffer.from(String(renewal)), headers: FORM_TYPE }
      return {
        ...{ kind: 'admitted', call },
        leaving: {
          ...{ ...form, path: pathname + renewalSearch(url), withPageHeaders: false },
          searched: { address: search, texts: [] },
        },
      }
    }
    const asked = jsonObject(body?.toString('utf8') ?? '')
    if (asked === null || Object.values(asked).some(value => typeof value === 'object'))
      return refuse(
        "the lab's Firebase sign-in service is asked with one JSON object of texts and flags, and this was none",
      )
    const rest =
      call === 'password_sign_in'
        ? this.#withoutTyped(asked, asking)
        : this.#withoutToken(asked, secrets)
    if (typeof rest === 'string') return refuse(rest)
    const texts = [...Object.entries(rest).flat().map(String), JSON.stringify(rest)]
    const written = Buffer.from(JSON.stringify(asked))
    return {
      ...{ kind: 'admitted', call },
      leaving: {
        ...plain,
        body: written,
        headers: JSON_TYPE,
        searched: { address: search, texts },
      },
    }
  }

  /** The form that renews this browser's session, written anew, or why it may not leave. */
  #renewal(asked: string): URLSearchParams | string {
    if (this.#browser.kind !== 'sign_in') return SIGNS_IN_AGAIN
    const form = new URLSearchParams(asked)
    const token = form.get('refresh_token')
    const isWhole = form.size === 2 && form.get('grant_type') === 'refresh_token'
    return isWhole && token !== null && this.#refreshTokens.has(token) ? form : RENEWS
  }

  /** A sign-in without the two fields that hold what Kovo typed, or why it may not leave. */
  #withoutTyped({ email, password, ...rest }: JsonObject, asking: Asking): JsonObject | string {
    if (this.#browser.kind !== 'sign_in')
      return "only Kovo's sign-in browser signs in at the lab's Firebase sign-in service"
    if (asking === 'first' && this.#signIn === 'used')
      return "this browser had already signed in at the lab's Firebase sign-in service, which it does once"
    const typed = this.#browser.typed()
    if (typed === null) return 'no sign-in step was under way in which Kovo had typed the password'
    if (Object.hasOwn(rest, 'idToken')) return 'the sign-in had an ID token beside the password'
    if (password !== typed.password) return 'the password in it was not the one Kovo had typed'
    // An address names the same account in small and capital letters.
    if (typeof email !== 'string' || email.toLowerCase() !== typed.account.toLowerCase())
      return 'it named another account than the one Kovo had typed'
    return rest
  }

  /**
   * A read without its ID token when that is one the service gave, or why it may not leave. Whatever else stands in that field
   * stays, and is searched like the rest.
   */
  #withoutToken(asked: JsonObject, secrets: readonly SoughtSecret[]): JsonObject | string {
    const { idToken, ...rest } = asked
    if (typeof idToken !== 'string') return asked
    switch (this.#browser.kind) {
      case 'no_account':
        return asked
      case 'sign_in':
        return this.#idTokens.has(idToken) ? rest : NOT_GIVEN
      case 'scan':
        if (isIdToken(idToken) && secrets.includes(idToken)) return rest
        return encodesPassword(idToken, this.#browser.passwords())
          ? 'the ID token in it held a password'
          : asked
      default:
        return assertNever(this.#browser)
    }
  }

  /** An admitted request is on its way. Until its answer says otherwise, a sign-in is used up, whether or not it got there. */
  leaves(call: FirebaseCall): void {
    if (call === 'password_sign_in') this.#signIn = 'used'
  }

  /** The service answered `call`. */
  answered(call: FirebaseCall, status: number, body: Buffer): void {
    if (call !== 'password_sign_in' && call !== 'renewal') return
    if (status >= 400) {
      if (call === 'password_sign_in') this.#signIn = 'open'
      return
    }
    const { idTokens, refreshTokens } = firebaseTokensOf(body.toString('utf8'))
    for (const token of idTokens) this.#idTokens.add(token)
    for (const token of refreshTokens) this.#refreshTokens.add(token)
  }
}
