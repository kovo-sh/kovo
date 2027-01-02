/**
 * THE persona session snapshot (v3): one lossless shape for a signed-in session at rest. `capture_full` is the whole
 * browser state of a sign-in (identity-provider cookies included) and is read only by the owner-only store and the
 * headless refresher; `allowlist_scoped` is what the persona's own origins may use, and the only scope probes see.
 */
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { CustodyHeaderMap, PersonaOriginAttachment, TokenHolder } from './vault-bundle.ts'
import type { SignInHeaderCustody } from './custody-manifest-schema.ts'
import type {
  BrowserLivenessCalibration,
  ObservedCustodyManifest,
  PlaywrightIndexedDb,
} from './vault-types.ts'

declare const epochMsBrand: unique symbol
/** Integer Unix time in milliseconds. Seconds exist only inside the Playwright wire adapter. */
export type EpochMs = number & { readonly [epochMsBrand]: true }

/** Last date a cookie-date can spell (RFC 6265 §5.1.1: four-digit year), and the last expiry browsers accept. */
export const LAST_COOKIE_DATE_MS = Date.UTC(9999, 11, 31, 23, 59, 59)

/** Mint an {@link EpochMs}; `null` for a value that is no positive finite time. */
export function epochMs(value: unknown): EpochMs | null {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) return null
  return Math.floor(value) as EpochMs
}

/** The time now. */
export const nowEpochMs = (): EpochMs => Date.now() as EpochMs

/** The {@link CanonicalOrigin} of `raw`; `null` for anything but a plain http(s) origin (a glob is a rule, not an origin). */
export function canonicalOrigin(raw: unknown): CanonicalOrigin | null {
  const url = typeof raw === 'string' ? URL.parse(raw.trim()) : null
  if (url === null || (url.protocol !== 'https:' && url.protocol !== 'http:')) return null
  if (url.username || url.password || url.hostname.includes('*')) return null
  return toCanonicalOrigin(url.origin)
}

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

/**
 * The IndexedDB databases of one `storageState` origin, kept verbatim: Playwright owns the snapshot format and
 * validates it when it restores a context. Anything but a list of database objects is rejected, never dropped.
 */
export function normalizeOriginIndexedDb(
  raw: unknown,
  origin: CanonicalOrigin,
): readonly PlaywrightIndexedDb[] {
  if (raw === undefined || raw === null) return []
  if (!Array.isArray(raw) || !raw.every(isRecord))
    throw new Error(`storageState indexedDB for ${origin} must be an array of database objects.`)
  return raw
}

export type SameSite = 'Strict' | 'Lax' | 'None'

/** One cookie as custody holds it: every attribute is stated, none is guessed. */
export interface CustodyCookie {
  readonly name: string
  readonly value: string
  readonly scope:
    | { readonly kind: 'host_only'; readonly host: string }
    | { readonly kind: 'domain'; readonly domain: string }
  /** Verbatim, trailing slash included. */
  readonly path: string
  readonly secure: boolean
  readonly httpOnly: boolean
  /** `wire_attested`: read off the cookie's own `Set-Cookie`; `browser_reported`: a jar's view, defaults included. */
  readonly sameSite:
    | { readonly kind: 'wire_attested'; readonly issued: SameSite | 'omitted' }
    | { readonly kind: 'browser_reported'; readonly value: SameSite }
    | { readonly kind: 'unknown' }
  /** CHIPS: `declared` = issued `Partitioned`, its top-level site not recorded. */
  readonly partition:
    | { readonly kind: 'none' }
    | { readonly kind: 'keyed'; readonly topLevelSite: string }
    | { readonly kind: 'declared' }
  readonly lifetime: { readonly kind: 'session' } | { readonly kind: 'until'; readonly at: EpochMs }
}

/** The web storage of one exact origin. */
export interface OriginState {
  readonly localStorage: Readonly<Record<string, string>>
  readonly sessionStorage: Readonly<Record<string, string>>
  readonly indexedDB: readonly PlaywrightIndexedDb[]
}

/** The credential that leads an `allowlist_scoped` session's requests. */
export type SessionPrimary =
  | { readonly kind: 'cookie'; readonly value: string }
  | { readonly kind: 'bearer'; readonly value: string }
  | { readonly kind: 'header'; readonly name: string | null; readonly value: string }
  /** The session lives in web storage or IndexedDB alone: a page can use it, a plain request carries nothing. */
  | { readonly kind: 'storage_only' }

interface SnapshotCore {
  readonly v: 3
  readonly capturedAt: EpochMs
  readonly cookies: readonly CustodyCookie[]
  /** Keyed by {@link CanonicalOrigin}. */
  readonly origins: Readonly<Record<string, OriginState>>
  readonly custodyManifest: ObservedCustodyManifest | null
}

interface CaptureFullSnapshot extends SnapshotCore {
  readonly scope: 'capture_full'
  readonly targetOrigin: CanonicalOrigin
  /** Auth headers observed on the target origin's requests. */
  readonly observedHeaders: CustodyHeaderMap
  readonly observedHeadersByOrigin: Readonly<Record<string, Readonly<Record<string, string>>>>
  readonly livenessCalibration: BrowserLivenessCalibration | null
  /** Absent (never `null`) without one, so a server that predates it still reads the file. */
  readonly headerCustody?: SignInHeaderCustody
}

interface AllowlistScopedSnapshot extends SnapshotCore {
  readonly scope: 'allowlist_scoped'
  readonly adapterUsed: string
  readonly primary: SessionPrimary
  /** `null` = no known expiry. */
  readonly expiresAt: EpochMs | null
  /** Headers of every attached origin. */
  readonly headers: CustodyHeaderMap
  readonly attachments: readonly PersonaOriginAttachment[]
  readonly headerCustody: SignInHeaderCustody | null
  /** `MintedPersonaSession.signedInAs`; absent (never `null`) without one, as above. */
  readonly signedInAs?: TokenHolder
}

export type SnapshotScope = 'capture_full' | 'allowlist_scoped'

export type PersonaSessionSnapshot<S extends SnapshotScope = SnapshotScope> = Extract<
  CaptureFullSnapshot | AllowlistScopedSnapshot,
  { readonly scope: S }
>
