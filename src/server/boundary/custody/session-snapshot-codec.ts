/**
 * The one codec of {@link PersonaSessionSnapshot}: Playwright `storageState` and capture documents in, the snapshot in
 * the middle, and its projections out (the HTTP session a persona's requests ride, the `storageState` a browser is
 * seeded with). Every cookie expiry crosses the seconds / milliseconds line here and nowhere else.
 */
import { z } from 'zod'
import { SESSION_LIVENESS_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { everyChar, isAsciiHex } from '../../core/text/ascii-chars.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { CUSTODY_MANIFEST, SIGN_IN_HEADER_CUSTODY } from './custody-manifest-schema.ts'
import { admitSessionSnapshot } from './persona-session-snapshot-budget.ts'
import {
  canonicalOrigin,
  type CustodyCookie,
  type EpochMs,
  epochMs,
  LAST_COOKIE_DATE_MS,
  normalizeOriginIndexedDb,
  nowEpochMs,
  type OriginState,
  type PersonaSessionSnapshot,
  type SessionPrimary,
} from './persona-session-snapshot.ts'
import {
  admitCustodyCookie,
  cleanCookieDomain,
  type CookieSlotKey,
  cookieSlotKey,
  isIssuedSameSite,
  type MintedPersonaSession,
  normalizePersonaBundle,
  type PersonaCookieRecord,
  type PersonaCredentialBundle,
  type PersonaStorageSnapshot,
  sanitizeHeaders,
  sanitizeHeadersByOrigin,
} from './vault-bundle.ts'
import type {
  CaptureDocument,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
} from './vault-types.ts'

export type CaptureSnapshot = PersonaSessionSnapshot<'capture_full'>
type ScopedSnapshot = PersonaSessionSnapshot<'allowlist_scoped'>

const isSameSite = (value: unknown): value is 'Strict' | 'Lax' | 'None' =>
  value === 'Strict' || value === 'Lax' || value === 'None'

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

// ---------------------------------------------------------------------------------------------
// Cookies
// ---------------------------------------------------------------------------------------------

/** Playwright's cookie expiry (Unix seconds; `-1` = session cookie) as {@link EpochMs}. */
function wireSecondsToEpochMs(seconds: unknown): EpochMs | null {
  return typeof seconds === 'number' && seconds > 0
    ? epochMs(Math.min(seconds * 1000, LAST_COOKIE_DATE_MS))
    : null
}

const lifetimeOf = (at: EpochMs | null): CustodyCookie['lifetime'] =>
  at === null ? { kind: 'session' } : { kind: 'until', at }

/** The leading-dot (`Domain`) or bare (host-only) spelling of a cookie's scope. */
export const recordedDomainOf = ({ scope }: Pick<CustodyCookie, 'scope'>): string =>
  scope.kind === 'domain' ? `.${scope.domain}` : scope.host

export const custodyScopeOf = (recordedDomain: string): CustodyCookie['scope'] =>
  recordedDomain.startsWith('.')
    ? { kind: 'domain', domain: recordedDomain.slice(1) }
    : { kind: 'host_only', host: recordedDomain }

const sameSiteOf = (cookie: {
  readonly sameSite?: 'Strict' | 'Lax' | 'None'
  readonly issuedSameSite?: 'Strict' | 'Lax' | 'None' | 'omitted'
}): CustodyCookie['sameSite'] =>
  cookie.issuedSameSite !== undefined
    ? { kind: 'wire_attested', issued: cookie.issuedSameSite }
    : cookie.sameSite !== undefined
      ? { kind: 'browser_reported', value: cookie.sameSite }
      : { kind: 'unknown' }

/** The attribute a browser attaches `cookie` under; `undefined` when none was issued or it is unknown. */
export function attachedSameSite({
  sameSite,
}: Pick<CustodyCookie, 'sameSite'>): 'Strict' | 'Lax' | 'None' | undefined {
  switch (sameSite.kind) {
    case 'wire_attested':
      return sameSite.issued === 'omitted' ? undefined : sameSite.issued
    case 'browser_reported':
      return sameSite.value
    case 'unknown':
      return undefined
    default:
      return assertNever(sameSite, 'CustodyCookie.sameSite')
  }
}

const partitionOf = (
  cookie: Pick<PersonaCookieRecord, 'partitioned' | 'partitionKey'>,
): CustodyCookie['partition'] =>
  cookie.partitionKey !== undefined
    ? { kind: 'keyed', topLevelSite: cookie.partitionKey }
    : { kind: cookie.partitioned === true ? 'declared' : 'none' }

export function custodyCookieOfRecord(cookie: PersonaCookieRecord): CustodyCookie {
  return {
    name: cookie.name,
    value: cookie.value,
    scope: custodyScopeOf(cookie.domain),
    path: cookie.path,
    secure: cookie.secure === true,
    httpOnly: cookie.httpOnly === true,
    sameSite: sameSiteOf(cookie),
    partition: partitionOf(cookie),
    lifetime: lifetimeOf(epochMs(cookie.expires)),
  }
}

export function recordOfCustodyCookie(cookie: CustodyCookie): PersonaCookieRecord {
  const sameSite = attachedSameSite(cookie)
  return {
    name: cookie.name,
    value: cookie.value,
    domain: recordedDomainOf(cookie),
    path: cookie.path,
    ...(cookie.httpOnly ? { httpOnly: true } : {}),
    ...(cookie.secure ? { secure: true } : {}),
    ...(sameSite !== undefined ? { sameSite } : {}),
    ...(cookie.sameSite.kind === 'wire_attested' ? { issuedSameSite: cookie.sameSite.issued } : {}),
    ...(cookie.partition.kind !== 'none' ? { partitioned: true } : {}),
    ...(cookie.partition.kind === 'keyed' ? { partitionKey: cookie.partition.topLevelSite } : {}),
    ...(cookie.lifetime.kind === 'until' ? { expires: cookie.lifetime.at } : {}),
  }
}

function custodyCookieOfPlaywright(cookie: PlaywrightStorageCookie): CustodyCookie {
  const record = custodyCookieOfRecord({ ...cookie, expires: 0 })
  return {
    ...record,
    lifetime: lifetimeOf(wireSecondsToEpochMs(cookie.expires)),
  }
}

/** `cookie` as Playwright's `storageState` / `addCookies` spells it. */
export function playwrightCookieOf(cookie: CustodyCookie): PlaywrightStorageCookie {
  return {
    name: cookie.name,
    value: cookie.value,
    domain: recordedDomainOf(cookie),
    path: cookie.path,
    expires: cookie.lifetime.kind === 'until' ? Math.floor(cookie.lifetime.at / 1000) : -1,
    httpOnly: cookie.httpOnly,
    secure: cookie.secure,
    sameSite: attachedSameSite(cookie) ?? 'Lax',
    ...(cookie.partition.kind !== 'none' ? { partitioned: true } : {}),
    ...(cookie.partition.kind === 'keyed' ? { partitionKey: cookie.partition.topLevelSite } : {}),
    ...(cookie.sameSite.kind === 'wire_attested' ? { issuedSameSite: cookie.sameSite.issued } : {}),
  }
}

// ---------------------------------------------------------------------------------------------
// Playwright storageState
// ---------------------------------------------------------------------------------------------

function normalizeCookies(input: unknown): PlaywrightStorageCookie[] {
  const cookies = new Map<CookieSlotKey, PlaywrightStorageCookie>()
  for (const c of Array.isArray(input) ? input : []) {
    if (!isRecord(c) || typeof c.name !== 'string' || typeof c.value !== 'string') continue
    if (!admitCustodyCookie(c.name, c.value) || typeof c.domain !== 'string') continue
    const domain = cleanCookieDomain(c.domain)
    if (!domain) continue
    // @syntactic-regex: rfc RFC 6265 §4.1.1 path-value: any CHAR except CTLs or `;`
    const isPath = typeof c.path === 'string' && /^\/[^\r\n;]*$/.test(c.path)
    const path = isPath ? String(c.path) : '/'
    const partitionKey = typeof c.partitionKey === 'string' ? c.partitionKey : undefined
    const partition = {
      ...(partitionKey !== undefined || c.partitioned === true ? { partitioned: true } : {}),
      ...(partitionKey !== undefined ? { partitionKey } : {}),
    }
    const key = cookieSlotKey({ name: c.name, domain, path, ...partition })
    if (cookies.has(key)) continue
    cookies.set(key, {
      name: c.name,
      value: c.value,
      domain,
      path,
      expires: typeof c.expires === 'number' && Number.isFinite(c.expires) ? c.expires : -1,
      httpOnly: c.httpOnly === true,
      secure: c.secure === true,
      sameSite: isSameSite(c.sameSite) ? c.sameSite : 'Lax',
      ...partition,
      ...(isIssuedSameSite(c.issuedSameSite) ? { issuedSameSite: c.issuedSameSite } : {}),
    })
  }
  return [...cookies.values()]
}

const storagePairs = (input: unknown): Array<{ name: string; value: string }> =>
  (Array.isArray(input) ? input : []).flatMap(pair =>
    isRecord(pair) && typeof pair.name === 'string' && pair.name && typeof pair.value === 'string'
      ? [{ name: pair.name, value: pair.value }]
      : [],
  )

/** Validate and sanitize an untrusted Playwright `storageState` object. */
export function normalizePlaywrightStorageState(input: unknown): PlaywrightStorageState {
  if (!isRecord(input)) {
    throw new Error('storageState must be a JSON object with cookies and/or origins.')
  }
  if (!Array.isArray(input.cookies) && !Array.isArray(input.origins)) {
    throw new Error('storageState must contain a "cookies" or "origins" array.')
  }
  const origins = new Map<string, PlaywrightStorageOrigin>()
  for (const o of Array.isArray(input.origins) ? input.origins : []) {
    const origin = isRecord(o) ? canonicalOrigin(o.origin) : null
    if (origin === null || origins.has(origin)) continue
    const indexedDB = normalizeOriginIndexedDb(o.indexedDB, origin)
    const sessionStorage = storagePairs(o.sessionStorage)
    origins.set(origin, {
      origin,
      localStorage: storagePairs(o.localStorage),
      ...(indexedDB.length ? { indexedDB } : {}),
      ...(sessionStorage.length ? { sessionStorage } : {}),
    })
  }
  return { cookies: normalizeCookies(input.cookies), origins: [...origins.values()] }
}

/** Own-property map of storage pairs (`fromEntries` defines, so a `__proto__` key stays a key). */
const pairMap = (pairs: readonly { name: string; value: string }[]): Record<string, string> =>
  Object.fromEntries(pairs.map(({ name, value }) => [name, value]))

const mapPairs = (map: Readonly<Record<string, string>>): Array<{ name: string; value: string }> =>
  Object.entries(map).map(([name, value]) => ({ name, value }))

/** The Playwright `storageState` a browser is seeded with to continue `snapshot`. */
export function playwrightStorageStateOf(
  snapshot: Pick<PersonaSessionSnapshot, 'cookies' | 'origins'>,
): PlaywrightStorageState {
  return {
    cookies: snapshot.cookies.map(playwrightCookieOf),
    origins: Object.entries(snapshot.origins).map(([origin, state]) => ({
      origin,
      localStorage: mapPairs(state.localStorage),
      ...(state.indexedDB.length ? { indexedDB: state.indexedDB } : {}),
      ...(Object.keys(state.sessionStorage).length
        ? { sessionStorage: mapPairs(state.sessionStorage) }
        : {}),
    })),
  }
}

/** Marks a tab whose `sessionStorage` was already seeded: a later document keeps what the app made of it. */
export const SEEDED_MARK = '__kovo_session_seeded'

/**
 * Init script that seeds `sessionStorage` once per tab and origin (Playwright's `storageState` has none). Only a
 * document of the exact origin reads its entries; `null` when there is nothing to seed.
 */
export function sessionStorageInitScript(
  origins: ReadonlyMap<string, Readonly<Record<string, string>>>,
): string | null {
  const entries = [...origins].filter(([, values]) => Object.keys(values).length > 0)
  if (entries.length === 0) return null
  const byOrigin = entries.map(([origin, values]) => [origin, Object.entries(values)])
  // JSON may hold U+2028 / U+2029, legal inside a string literal since ES2019.
  return `(() => {
  const own = ${JSON.stringify(byOrigin)}.find(([origin]) => origin === location.origin)
  if (!own) return
  try {
    if (sessionStorage.getItem(${JSON.stringify(SEEDED_MARK)}) !== null) return
    sessionStorage.setItem(${JSON.stringify(SEEDED_MARK)}, '1')
    for (const [name, value] of own[1]) sessionStorage.setItem(name, value)
  } catch (error) {
    console.warn('sessionStorage unavailable: ' + error)
  }
})()`
}

/** `sessionStorage` entries as the app wrote them (the seeding mark is Kovo's). */
export const appSessionStorage = (
  values: Readonly<Record<string, string>>,
): Record<string, string> =>
  Object.fromEntries(Object.entries(values).filter(([name]) => name !== SEEDED_MARK))

// ---------------------------------------------------------------------------------------------
// Capture documents
// ---------------------------------------------------------------------------------------------

/** A 128-bit body fingerprint in lower-case hex. */
const BODY_FP = z
  .string()
  .length(32)
  .refine(fp => everyChar(fp, isAsciiHex) && fp === fp.toLowerCase())
const LIVENESS_CALIBRATION = z.object({
  url: z.url(),
  bodySource: z.literal('response').optional(),
  expectedStatus: z.number().int().min(200).max(299),
  anonymousStatus: z.number().int().min(200).max(499),
  authenticatedBodyFp: BODY_FP,
  loginShellFp: BODY_FP.optional(),
  spaCatchallFp: BODY_FP.optional(),
})

function calibrationFor(
  raw: unknown,
  targetOrigin: string,
): CaptureSnapshot['livenessCalibration'] {
  if (raw === undefined) return null
  const parsed = LIVENESS_CALIBRATION.safeParse(raw)
  if (!parsed.success) throw new Error('Invalid browser session liveness calibration.')
  const url = new URL(parsed.data.url)
  if (
    url.origin !== targetOrigin ||
    url.username ||
    url.password ||
    url.hash ||
    url.pathname.length + url.search.length > SESSION_LIVENESS_BUDGET.maxVerifyPathChars
  ) {
    throw new Error(
      'Browser session liveness calibration must match the bundle origin and a valid verification path.',
    )
  }
  return { ...parsed.data, url: url.href }
}

function parsedJson(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    throw new Error('Browser session storageState must be valid JSON.')
  }
}

/**
 * Read an untrusted capture: a raw Playwright `storageState` or a {@link CaptureDocument}, as an object or JSON text.
 * Throws when it is malformed or the snapshot, IndexedDB included, is over the snapshot budget.
 */
export function decodeCapture(
  input: unknown,
  fallbackTargetOrigin?: string,
  extraObservedHeaders?: HeaderBag,
): CaptureSnapshot {
  const rec = typeof input === 'string' ? parsedJson(input) : input
  if (!isRecord(rec)) throw new Error('Browser session bundle must be a JSON object.')
  const doc = rec.kind === 'browser_session' && isRecord(rec.storageState) ? rec : null
  const state = normalizePlaywrightStorageState(doc ? doc.storageState : rec)
  const declaredTarget =
    typeof rec.targetOrigin === 'string' && rec.targetOrigin.trim()
      ? rec.targetOrigin
      : fallbackTargetOrigin
  const targetOrigin = canonicalOrigin(declaredTarget) ?? canonicalOrigin(state.origins[0]?.origin)
  if (targetOrigin === null) {
    throw new Error('Browser session bundle requires a valid HTTP(S) targetOrigin.')
  }
  const manifest =
    doc?.custodyManifest === undefined ? null : CUSTODY_MANIFEST.safeParse(doc.custodyManifest)
  if (manifest && !manifest.success) throw new Error('Invalid browser session custody manifest.')
  const headerCustody =
    doc?.headerCustody === undefined ? null : SIGN_IN_HEADER_CUSTODY.safeParse(doc.headerCustody)
  if (headerCustody && !headerCustody.success)
    throw new Error('Invalid browser session header custody.')
  const observed = isRecord(doc?.observedHeaders) ? doc.observedHeaders : {}
  return admitSessionSnapshot('browser_storage', {
    v: 3,
    scope: 'capture_full',
    targetOrigin,
    capturedAt: epochMs(rec.capturedAt) ?? nowEpochMs(),
    cookies: state.cookies.map(({ issuedSameSite, ...cookie }) =>
      custodyCookieOfPlaywright({
        ...cookie,
        // Only a host login capture (it always carries its manifest) saw the raw `Set-Cookie` lines.
        ...(manifest && issuedSameSite !== undefined ? { issuedSameSite } : {}),
      }),
    ),
    origins: Object.fromEntries(
      state.origins.map(entry => [
        entry.origin,
        {
          localStorage: pairMap(entry.localStorage),
          sessionStorage: appSessionStorage(pairMap(entry.sessionStorage ?? [])),
          indexedDB: entry.indexedDB ?? [],
        },
      ]),
    ),
    observedHeaders: sanitizeHeaders({ ...observed, ...(extraObservedHeaders ?? {}) }),
    observedHeadersByOrigin: sanitizeHeadersByOrigin(doc?.observedHeadersByOrigin),
    livenessCalibration: calibrationFor(doc?.livenessCalibration, targetOrigin),
    custodyManifest: manifest?.data ?? null,
    ...(headerCustody ? { headerCustody: headerCustody.data } : {}),
  })
}

/** The interchange document {@link decodeCapture} reads back to the same snapshot. */
export function captureDocumentOf(snapshot: CaptureSnapshot): CaptureDocument {
  const { livenessCalibration, custodyManifest, observedHeaders, observedHeadersByOrigin } =
    snapshot
  const { headerCustody } = snapshot
  return {
    v: 1,
    kind: 'browser_session',
    targetOrigin: snapshot.targetOrigin,
    capturedAt: snapshot.capturedAt,
    storageState: playwrightStorageStateOf(snapshot),
    ...(livenessCalibration ? { livenessCalibration } : {}),
    ...(Object.keys(observedHeaders).length ? { observedHeaders } : {}),
    ...(Object.keys(observedHeadersByOrigin).length ? { observedHeadersByOrigin } : {}),
    ...(custodyManifest ? { custodyManifest } : {}),
    ...(headerCustody ? { headerCustody } : {}),
  }
}

// ---------------------------------------------------------------------------------------------
// The HTTP session view
// ---------------------------------------------------------------------------------------------

/** The placeholder-free value of a session that no request can carry. */
const STORAGE_ONLY_VALUE = ''

function primaryOf(session: MintedPersonaSession): SessionPrimary {
  if (session.value === STORAGE_ONLY_VALUE) return { kind: 'storage_only' }
  switch (session.headerType) {
    case 'cookie':
    case 'bearer':
      return { kind: session.headerType, value: session.value }
    case 'header':
      return { kind: 'header', name: session.headerName ?? null, value: session.value }
    default:
      return assertNever(session.headerType, 'MintedPersonaSession.headerType')
  }
}

export function sessionCredentialOf(
  primary: SessionPrimary,
): Pick<MintedPersonaSession, 'headerType' | 'headerName' | 'value'> {
  switch (primary.kind) {
    case 'cookie':
    case 'bearer':
      return { headerType: primary.kind, value: primary.value }
    case 'header':
      return {
        headerType: 'header',
        ...(primary.name !== null ? { headerName: primary.name } : {}),
        value: primary.value,
      }
    case 'storage_only':
      return { headerType: 'header', value: STORAGE_ONLY_VALUE }
    default:
      return assertNever(primary, 'SessionPrimary')
  }
}

const originStateOf = (storage: PersonaStorageSnapshot): OriginState => ({
  localStorage: storage.localStorage ?? {},
  sessionStorage: storage.sessionStorage ?? {},
  indexedDB: storage.indexedDB ?? [],
})

function storageOf(state: OriginState): PersonaStorageSnapshot | null {
  const storage: PersonaStorageSnapshot = {
    ...(Object.keys(state.localStorage).length ? { localStorage: { ...state.localStorage } } : {}),
    ...(Object.keys(state.sessionStorage).length
      ? { sessionStorage: { ...state.sessionStorage } }
      : {}),
    ...(state.indexedDB.length ? { indexedDB: state.indexedDB } : {}),
  }
  return Object.keys(storage).length ? storage : null
}

export const storageByOriginOf = (
  origins: PersonaSessionSnapshot['origins'],
): Record<string, PersonaStorageSnapshot> =>
  Object.fromEntries(
    Object.entries(origins).flatMap(([origin, state]) => {
      const storage = storageOf(state)
      return storage ? [[origin, storage] as const] : []
    }),
  )

/** The stored form of a minted session. */
export function snapshotOfSession(
  session: MintedPersonaSession,
  nowMs: EpochMs = nowEpochMs(),
): ScopedSnapshot {
  const bundle = normalizePersonaBundle(session.bundle)
  return {
    v: 3,
    scope: 'allowlist_scoped',
    capturedAt: nowMs,
    adapterUsed: session.adapterUsed,
    primary: primaryOf(session),
    expiresAt: epochMs(session.expiresAt),
    cookies: (bundle?.cookies ?? []).map(custodyCookieOfRecord),
    headers: sanitizeHeaders(bundle?.headers),
    attachments: bundle?.attachments ?? [],
    origins: Object.fromEntries(
      Object.entries(bundle?.storageByOrigin ?? {}).map(([origin, storage]) => [
        origin,
        originStateOf(storage),
      ]),
    ),
    custodyManifest: session.custodyManifest ?? null,
    headerCustody: session.headerCustody ?? null,
    // Only a lab whose gateway asks has it: an older server refuses a file with a field that it does not know.
    ...(session.signedInAs === undefined ? {} : { signedInAs: session.signedInAs }),
  }
}

/** The session a persona's requests ride, read back from its stored form. */
export function sessionOfSnapshot(snapshot: ScopedSnapshot): MintedPersonaSession {
  const bundle = normalizePersonaBundle({
    cookies: snapshot.cookies.map(recordOfCustodyCookie),
    headers: snapshot.headers,
    attachments: [...snapshot.attachments],
    storageByOrigin: storageByOriginOf(snapshot.origins),
  } satisfies PersonaCredentialBundle)
  return {
    ...sessionCredentialOf(snapshot.primary),
    ...(snapshot.expiresAt !== null ? { expiresAt: snapshot.expiresAt } : {}),
    adapterUsed: snapshot.adapterUsed,
    ...(bundle ? { bundle } : {}),
    ...(snapshot.custodyManifest ? { custodyManifest: snapshot.custodyManifest } : {}),
    ...(snapshot.headerCustody ? { headerCustody: snapshot.headerCustody } : {}),
    ...(snapshot.signedInAs === undefined ? {} : { signedInAs: snapshot.signedInAs }),
  }
}

// ---------------------------------------------------------------------------------------------
// The stored file
// ---------------------------------------------------------------------------------------------

/** One persona's session file: its minted session and, for a captured browser session, the full browser state. */
export interface StoredSessionFile {
  readonly v: 3
  /** Commits so far, this one included. */
  readonly revision: number
  readonly updatedAt: number
  /** `null` = signed out by an edit; the persona signs in afresh. */
  readonly session: ScopedSnapshot | null
  readonly capture: CaptureSnapshot | null
  /** Every secret any generation held, for redaction. */
  readonly scrubTokens: readonly string[]
}

const TEXT_MAP = z.record(z.string(), z.string())
const TIME = z.number().int().positive()
const COOKIE = z.strictObject({
  name: z.string().min(1),
  value: z.string(),
  scope: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('host_only'), host: z.string().min(1) }),
    z.strictObject({ kind: z.literal('domain'), domain: z.string().min(1) }),
  ]),
  path: z.string().startsWith('/'),
  secure: z.boolean(),
  httpOnly: z.boolean(),
  sameSite: z.discriminatedUnion('kind', [
    z.strictObject({
      kind: z.literal('wire_attested'),
      issued: z.enum(['Strict', 'Lax', 'None', 'omitted']),
    }),
    z.strictObject({
      kind: z.literal('browser_reported'),
      value: z.enum(['Strict', 'Lax', 'None']),
    }),
    z.strictObject({ kind: z.literal('unknown') }),
  ]),
  partition: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('none') }),
    z.strictObject({ kind: z.literal('keyed'), topLevelSite: z.string() }),
    z.strictObject({ kind: z.literal('declared') }),
  ]),
  lifetime: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('session') }),
    z.strictObject({ kind: z.literal('until'), at: TIME }),
  ]),
})
const ORIGIN = z.string().refine(origin => canonicalOrigin(origin) === origin)
const CORE = {
  v: z.literal(3),
  capturedAt: TIME,
  cookies: z.array(COOKIE),
  origins: z.record(
    ORIGIN,
    z.strictObject({
      localStorage: TEXT_MAP,
      sessionStorage: TEXT_MAP,
      indexedDB: z.array(z.record(z.string(), z.unknown())),
    }),
  ),
  custodyManifest: CUSTODY_MANIFEST.nullable(),
}
/** A new field has to be optional, and no secret's only place: the way back leaves it out (`storage/files-for-older-kovo.ts`). */
export const STORED_FILE = z.strictObject({
  v: z.literal(3),
  revision: z.number().int().positive(),
  updatedAt: TIME,
  session: z
    .strictObject({
      ...CORE,
      scope: z.literal('allowlist_scoped'),
      adapterUsed: z.string(),
      primary: z.discriminatedUnion('kind', [
        z.strictObject({ kind: z.literal('cookie'), value: z.string().min(1) }),
        z.strictObject({ kind: z.literal('bearer'), value: z.string().min(1) }),
        z.strictObject({
          kind: z.literal('header'),
          name: z.string().nullable(),
          value: z.string().min(1),
        }),
        z.strictObject({ kind: z.literal('storage_only') }),
      ]),
      expiresAt: TIME.nullable(),
      headers: TEXT_MAP,
      attachments: z.array(
        z.strictObject({
          origin: z.string(),
          cookies: z.array(z.string()).optional(),
          headers: TEXT_MAP.optional(),
          storage: z.union([z.enum(['local', 'session', 'both']), z.literal(false)]).optional(),
        }),
      ),
      headerCustody: SIGN_IN_HEADER_CUSTODY.nullable(),
      signedInAs: z.strictObject({ issuer: z.string(), subject: z.string() }).optional(),
    })
    .nullable(),
  capture: z
    .strictObject({
      ...CORE,
      scope: z.literal('capture_full'),
      targetOrigin: ORIGIN,
      observedHeaders: TEXT_MAP,
      observedHeadersByOrigin: z.record(ORIGIN, TEXT_MAP),
      livenessCalibration: LIVENESS_CALIBRATION.nullable(),
      headerCustody: SIGN_IN_HEADER_CUSTODY.optional(),
    })
    .nullable(),
  scrubTokens: z.array(z.string()),
})

/** Read a stored v3 file; anything off its schema fails closed (its redaction needles must never be lost silently). */
export function parseStoredSessionFile(json: unknown): StoredSessionFile {
  if (!STORED_FILE.safeParse(json).success)
    throw new Error('Persona session snapshot is corrupted.')
  // The strict schema proves the shape; its brands (`EpochMs`, `CanonicalOrigin`, `CustodyHeaderMap`) are type-only.
  return json as StoredSessionFile
}
