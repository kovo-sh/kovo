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
 *                                     scan browser anything but a password
 *   read the settings      both       no credential
 *   everything else        none       refused: a new account, a change, mail, Google, a renewed session
 *
 * A credential is taken out of its one place here; the caller searches everything else of the request for secrets, the tokens
 * the service gave included, as it does for every vendor. What leaves is the JSON that was read and judged, written anew, so a
 * field that stands twice in a body or is spelled with escapes cannot hide one from the judge.
 *
 * The service is known by the lab's own route (`firebase`) and by nothing else. On `www.googleapis.com` it shares the host with
 * the lab's stand-in for Google: only the sign-in paths of the old libraries are its own there.
 */
import type { LabVendorRoutes } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'

/** The vendor of its routes (`withFirebaseRoutes` in `packages/cli/src/lab-firebase.mjs`). */
const VENDOR = 'firebase'
const SHARED_HOST = 'www.googleapis.com'
const OLD_PATH = '/identitytoolkit/v3/relyingparty/'

export type FirebaseCall = 'password_sign_in' | 'account_lookup' | 'project_settings'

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
    routes.hosts.some(({ host, vendor }) => vendor === VENDOR && origin === `https://${host}`)
  )
}

/** Whether a request to the routed `host` is one to the lab's Firebase sign-in service. */
export function asksLabFirebase(
  { routes, host }: { readonly routes: LabVendorRoutes; readonly host: string },
  url: URL,
): boolean {
  if (routes.kind !== 'gate') return false
  if (!routes.hosts.some(routed => routed.host === host && routed.vendor === VENDOR)) return false
  return host !== SHARED_HOST || (readPath(url)?.startsWith(OLD_PATH) ?? true)
}

/**
 * Which call a request to the service is, or null for one that no browser of Kovo's makes. Each has two addresses: the one the
 * libraries use from version 9 on, and that of the ones before.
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
    default:
      return null
  }
}

const SIGNS_IN_AGAIN = 'Kovo signs the account in again itself, so no page renews its session'

/** Why a call that {@link firebaseCallOf} does not know is refused. */
export const refusedFirebaseCall = ({ hostname }: URL): string =>
  hostname === 'securetoken.googleapis.com'
    ? SIGNS_IN_AGAIN
    : "Kovo's browsers ask the lab's Firebase sign-in service only to sign in with the password Kovo typed and to read the " +
      'signed-in account and the project; a new account, a change to one, mail and other ways to sign in are refused'

/** The tokens of an answer that signed somebody in, by the fields that hold them. */
export interface FirebaseTokens {
  readonly idTokens: readonly string[]
  readonly refreshTokens: readonly string[]
}

export function firebaseTokensOf(answer: string): FirebaseTokens {
  const read = jsonObject(answer)
  const field = (name: string): string[] =>
    typeof read?.[name] === 'string' && read[name] !== '' ? [read[name]] : []
  return { idTokens: field('idToken'), refreshTokens: field('refreshToken') }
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
  /** `typed`: what Kovo typed in the sign-in step under way, or null when none is. */
  | { readonly kind: 'sign_in'; readonly typed: () => TypedFirebaseAccount | null }
  /** `passwords`: what its accounts sign in with, which is no token. */
  | { readonly kind: 'scan'; readonly passwords: () => readonly string[] }

export type FirebaseAdmission =
  | { readonly kind: 'refused'; readonly reason: string }
  /** `body`: what leaves. `searched`: every text of it but the credential in its one place. */
  | {
      readonly kind: 'admitted'
      readonly call: FirebaseCall
      readonly body: Buffer | null
      readonly searched: readonly string[]
    }

type JsonObject = Readonly<Record<string, unknown>>

function jsonObject(text: string): JsonObject | null {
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

/** Every text of a JSON value, names of fields included. */
function textsOf(value: unknown): string[] {
  if (value === null || typeof value !== 'object') return [String(value)]
  return Object.entries(value).flatMap(([name, inner]) => [name, ...textsOf(inner)])
}

const refuse = (reason: string) => ({ kind: 'refused', reason }) as const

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

  /** Whether a request to the service may leave, and as what. It changes nothing: {@link leaves} does. */
  admit(method: string, url: URL, body: Buffer | null): FirebaseAdmission {
    const call = firebaseCallOf(method, url)
    if (call === null) return refuse(refusedFirebaseCall(url))
    if (call === 'project_settings') return { kind: 'admitted', call, body: null, searched: [] }
    const asked = jsonObject(body?.toString('utf8') ?? '')
    if (asked === null)
      return refuse(
        "the lab's Firebase sign-in service is asked in JSON, and this request was none",
      )
    const taken = call === 'password_sign_in' ? this.#passwordIn(asked) : this.#idTokenIn(asked)
    if (typeof taken === 'string') return refuse(taken)
    const rest = Object.fromEntries(Object.entries(asked).filter(([name]) => !taken.has(name)))
    return {
      ...{ kind: 'admitted', call, body: Buffer.from(JSON.stringify(asked)) },
      searched: [...textsOf(rest), JSON.stringify(rest)],
    }
  }

  /** The fields that hold what Kovo typed, or why they may not leave. */
  #passwordIn({ email, password, idToken }: JsonObject): ReadonlySet<string> | string {
    if (this.#browser.kind !== 'sign_in')
      return "only Kovo's sign-in browser signs in at the lab's Firebase sign-in service"
    if (this.#signIn === 'used')
      return "this browser had already signed in at the lab's Firebase sign-in service, which it does once"
    const typed = this.#browser.typed()
    if (typed === null) return 'no sign-in step was under way in which Kovo had typed the password'
    if (idToken !== undefined) return 'the sign-in had an ID token beside the password'
    if (password !== typed.password) return 'the password in it was not the one Kovo had typed'
    // An address names the same account in small and capital letters.
    if (typeof email !== 'string' || email.toLowerCase() !== typed.account.toLowerCase())
      return 'it named another account than the one Kovo had typed'
    return new Set(['email', 'password'])
  }

  /** The field that holds the ID token; none when it holds something else, which is then searched like the rest. */
  #idTokenIn({ idToken }: JsonObject): ReadonlySet<string> {
    const isToken = typeof idToken === 'string' && this.#mayRead(idToken)
    return new Set(isToken ? ['idToken'] : [])
  }

  #mayRead(value: string): boolean {
    switch (this.#browser.kind) {
      case 'no_account':
        return false
      case 'sign_in':
        return this.#idTokens.has(value)
      case 'scan':
        return !this.#browser.passwords().some(secret => secret !== '' && value.includes(secret))
      default:
        return assertNever(this.#browser)
    }
  }

  /** An admitted request leaves now. Until its answer says otherwise, a sign-in is used up. */
  leaves(call: FirebaseCall): void {
    if (call === 'password_sign_in') this.#signIn = 'used'
  }

  /** The service answered `call`. */
  answered(call: FirebaseCall, status: number, body: Buffer): void {
    if (call !== 'password_sign_in') return
    if (status >= 400) {
      this.#signIn = 'open'
      return
    }
    const { idTokens, refreshTokens } = firebaseTokensOf(body.toString('utf8'))
    for (const token of idTokens) this.#idTokens.add(token)
    for (const token of refreshTokens) this.#refreshTokens.add(token)
  }
}
