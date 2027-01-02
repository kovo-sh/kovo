import type {
  LabGateway,
  PersonaAuthKind,
  PersonaCustodyPolicy,
  PersonaLifecycle,
  PersonaLoginConfig,
  PersonaPlantedRow,
  PersonaSavedRequest,
  PersonaPrivilege,
} from '../../../domain.ts'
import type { SignInHeaderCustody } from './custody-manifest-schema.ts'
import type { CustodyHeaderMap, MintedPersonaSession } from './vault-bundle.ts'

export interface LoginCredentialFilePayload {
  v: 1
  email: string
  password: string
}

/** Playwright `context.storageState()` cookie shape. */
export interface PlaywrightStorageCookie {
  name: string
  value: string
  domain: string
  path: string
  expires: number
  httpOnly: boolean
  secure: boolean
  sameSite: 'Strict' | 'Lax' | 'None'
  /** Issued with CHIPS `Partitioned`. */
  partitioned?: boolean
  /** The top-level site Playwright reported the CHIPS cookie keyed to. */
  partitionKey?: string
  /** Wire-attested issued `SameSite` (`PersonaCookieRecord.issuedSameSite`); only a host capture sets it. */
  issuedSameSite?: 'Strict' | 'Lax' | 'None' | 'omitted'
}

/** One database of a Playwright IndexedDB snapshot; opaque to custody, restored by Playwright itself. */
export type PlaywrightIndexedDb = Readonly<Record<string, unknown>>

/** Playwright `context.storageState()` per-origin web storage shape. */
export interface PlaywrightStorageOrigin {
  origin: string
  localStorage: Array<{ name: string; value: string }>
  /** Absent when the origin has no database. */
  indexedDB?: readonly PlaywrightIndexedDb[]
  /** Kovo's own addition (Playwright's snapshot has no `sessionStorage`); absent when the origin has none. */
  sessionStorage?: Array<{ name: string; value: string }>
}

/** Full Playwright `storageState` JSON payload (cookies across app + IdP domains + web storage). */
export interface PlaywrightStorageState {
  cookies: PlaywrightStorageCookie[]
  origins: PlaywrightStorageOrigin[]
}

/** Paired GET observations from the same captured verification URL. */
export interface BrowserLivenessCalibration {
  url: string
  /** Missing on older fingerprints produced from the rendered DOM. */
  bodySource?: 'response' | undefined
  expectedStatus: number
  anonymousStatus: number
  authenticatedBodyFp: string
  loginShellFp?: string | undefined
  spaCatchallFp?: string | undefined
}

/** One `(origin, method, path)` endpoint whose response minted a credential the app sent during login capture. */
export interface CustodyTuple {
  origin: string
  method: string
  path: string
}

/** Proactive refresh point derived from an observed JWT credential's own `iat` / `exp` claims. */
export interface ExpRefreshPoint {
  issuedAtMs: number
  expiresAtMs: number
  refreshAtMs: number
}

/** Which of a signed-in session's credentials a request carries: its cookies, its bearer token, or both. */
export type CredentialPlace = 'cookie' | 'token' | 'both'

/** What the signed-in page's requests of one method to one path carried; it says nothing of another method there. */
export interface CredentialUse extends CustodyTuple {
  place: CredentialPlace
}

/** A static `GET` page that stored a cookie before the sign-in was sent, and the scopes of its cookies (never a value). */
export interface GuestEntryRoute extends CustodyTuple {
  cookieDomains: string[]
}

/** Login-capture custody manifest (`observed-custody-manifest.ts`); holds no credential values. */
export interface ObservedCustodyManifest {
  v: 1
  capturedAt: number
  refreshTuples: CustodyTuple[]
  expRefresh?: ExpRefreshPoint | undefined
  /** `GET` documents whose page issued a request to a captured minter (its `Referer`): the login form entry pages. */
  loginEntryRoutes: CustodyTuple[]
  /** Routes the capture's wire attested to end a session (`core/http/session-end-wire.ts`); never login routes. */
  sessionEndRoutes: CustodyTuple[]
  /** Where the capture's `3xx` answers sent the client on their own origin; absent: none, or captured before the field. */
  redirectTargets?: CustodyTuple[] | undefined
  /** Where the capture saw a visitor get a cookie before the sign-in was sent; absent: nowhere, or captured before the field. */
  guestEntryRoutes?: GuestEntryRoute[] | undefined
  /** Where the signed-in page sent its bearer token and where it did not (`pageCredentialUses`); absent: it sent none. */
  credentialUses?: CredentialUse[] | undefined
  /** Names of the cookies a sign-in write handed out and the app then sent; absent: none, or captured before the field. */
  sessionCookieNames?: string[] | undefined
  /** Capture dropped exchanges/bodies over `CREDENTIAL_PROVENANCE_BUDGET` (unrecorded minters are never admitted). */
  truncated: boolean
}

/**
 * The interchange form of a `capture_full` snapshot: Playwright `storageState` plus what a sign-in capture observed. It
 * is what an operator imports, a persona file carries and the persona's 0600 credential file holds.
 */
export interface CaptureDocument {
  v: 1
  kind: 'browser_session'
  targetOrigin: string
  capturedAt: number
  storageState: PlaywrightStorageState
  livenessCalibration?: BrowserLivenessCalibration
  /** Authorization / custom auth headers observed on target-origin requests. */
  observedHeaders?: CustodyHeaderMap
  observedHeadersByOrigin?: Readonly<Record<string, Readonly<Record<string, string>>>>
  /** Login-capture custody manifest: unattended-refresh minter allowlist + JWT `exp` refresh point. */
  custodyManifest?: ObservedCustodyManifest
  /** Which observed headers the sign-in proved to be its session; absent when it had none to prove. */
  headerCustody?: SignInHeaderCustody
}

export type BrowserSessionLoginConfig = Omit<PersonaLoginConfig, 'adapter'> & {
  adapter: 'browser_session'
  /** Optional path on targetOrigin visited during headless storageState auto-refresh (default '/'). */
  verifyPath?: string
}

/**
 * A captured browser-session persona (credential file = `CaptureDocument`). A `browser_session` persona that
 * carries a login email is a browser credential login instead (credential file = email + password): captured
 * configs are written by the capture/vault paths without an email, and the login schema requires one.
 */
export function isBrowserSessionConfig(
  config: { adapter?: string; email?: string | undefined } | null | undefined,
): config is BrowserSessionLoginConfig {
  return Boolean(config && config.adapter === 'browser_session' && !config.email)
}

/**
 * A persona's login config as the vault stores it: `totpSeed` (base32 or an `otpauth://` URI) is its enrolled TOTP
 * factor, read only in host custody (`personaTotpSeed`).
 */
export type VaultLoginConfig = PersonaLoginConfig & { readonly totpSeed?: string | undefined }

export interface ResolvedPersona {
  id: string
  handle: string
  roleLabel: string
  tenantRef?: string | null
  /** Operator-declared parent tenant (vault/seed custody only, never the wire); absent / `null` = none. */
  parentTenantRef?: string | null
  /** Operator-attested platform (cross-tenant) scope (vault/seed custody only, never the wire); absent = `false`. */
  platformScope?: boolean
  privilege?: PersonaPrivilege | null
  /** Vault `.lifecycle` sidecar (`persona-lifecycle-sidecar.ts`); absent = `shared` (a hand-built grant persona). */
  lifecycle?: PersonaLifecycle
  /** Vault `.lifecycle` sidecar custody policy; absent (a hand-built grant persona) = `shared_any`, like a v1 sidecar. */
  custody?: PersonaCustodyPolicy
  originAllowlist: string[]
  authKind: PersonaAuthKind
  headerName: string | null
  loginConfig?: VaultLoginConfig | null
  livenessCalibration?: BrowserLivenessCalibration
  /** The path the operator checks this persona's sign-in on; absent = none (a login persona's is in `loginConfig`). */
  verifyPath?: string
  /** The request saved when a sign-in check passed on it; absent = none. */
  verifyRequest?: PersonaSavedRequest
  /**
   * Login-capture custody (`deriveObservedAuthCustodyFacts` input): a captured browser bundle's manifest, else the
   * host credential login's minted-session manifest. Absent = no login capture proved any minter.
   */
  custodyManifest?: ObservedCustodyManifest
  credentialId?: string
  secret: string
  canaryMarkers: string[]
  /** Host-attested DB-plant row handles naming `canaryMarkers` (`.planted-rows` sidecar); absent => none planted. */
  plantedRows?: PersonaPlantedRow[]
  secretPath?: string
  secretMtimeMs?: number
  secretIno?: number
  secretHistory?: string[]
  sessionPath?: string | undefined
  sessionMtimeMs?: number | undefined
  sessionIno?: number | undefined
  session?: MintedPersonaSession | null
  /**
   * Needles retired by persona edits (`<credentialId>.retired` sidecar), kept while a run that approved the
   * persona before the edit exists so that run's read-time redaction still scrubs them. Absent = none retired.
   */
  retiredNeedles?: readonly string[]
  /**
   * Operator-supplied extra headers (0600 `.headers` sidecar): literal values beside a static persona's primary
   * credential; for a login persona, `$ref(capture:...)` templates resolved against the live session at frame time.
   */
  extraHeaders?: CustodyHeaderMap
  /**
   * Operator-declared non-credential routing headers (0600 `.routing` sidecar, `persona-routing-headers.ts`): sent on
   * the persona's wire requests, never exact-secret needles, and attested for anonymous-control replay.
   */
  routingHeaders?: CustodyHeaderMap
  /**
   * Operator-declared principal of a static cookie, bearer or header persona (0600 `.principal` sidecar,
   * `persona-principal-sidecar.ts`): attested as its prober identity only while the vault holds its credential. Absent =
   * undeclared (an opaque credential then attests no identity, fail closed).
   */
  principalIdentifier?: string
  /** The gateway of the project's lab, which may take some tokens only (`lab-gateway.ts`). Absent = the project has none. */
  labGateway?: Extract<LabGateway, { kind: 'gateway' }>
}
