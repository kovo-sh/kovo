import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { z } from 'zod'
import { SESSION_LIVENESS_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { recordedCookieAdmitsHost } from '../../core/http/cookie-scope.ts'
import type {
  BrowserStorageBundle,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
} from './vault-types.ts'
import {
  admitCustodyCookie,
  cleanCookieDomain,
  isIssuedSameSite,
  type MintedPersonaSession,
  normalizePersonaBundle,
  type PersonaCookieRecord,
  type PersonaOriginAttachment,
  type PersonaStorageSnapshot,
  sanitizeHeaders,
  sanitizeHeadersByOrigin,
} from './vault-bundle.ts'
import {
  readLegacyIssuedHeaderNeedles,
  readVerifiedSecretFile,
  readVerifiedSessionFile,
} from './vault-credential-files.ts'
import { rollHeaderCustody } from './vault-header-custody.ts'
import { admitSessionSnapshot } from './persona-session-snapshot-budget.ts'
import { normalizeOriginIndexedDb } from './vault-indexeddb.ts'
import { CUSTODY_MANIFEST } from './custody-manifest-schema.ts'
import {
  bundleSecrets,
  createSecretNeedleBuilder,
  looksLikeCookieHeaderString,
} from './vault-secret-needles.ts'

const BODY_FP = z.string().regex(/^[0-9a-f]{32}$/)
const LIVENESS_CALIBRATION = z.object({
  url: z.url(),
  bodySource: z.literal('response').optional(),
  expectedStatus: z.number().int().min(200).max(299),
  anonymousStatus: z.number().int().min(200).max(499),
  authenticatedBodyFp: BODY_FP,
  loginShellFp: BODY_FP.optional(),
  spaCatchallFp: BODY_FP.optional(),
})

/** Validate and sanitize an untrusted Playwright `storageState` object. */
export function normalizePlaywrightStorageState(input: unknown): PlaywrightStorageState {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('storageState must be a JSON object with cookies and/or origins.')
  }
  const rec = input as { cookies?: unknown; origins?: unknown }
  if (!Array.isArray(rec.cookies) && !Array.isArray(rec.origins)) {
    throw new Error('storageState must contain a "cookies" or "origins" array.')
  }

  const cookies: PlaywrightStorageCookie[] = []
  const seenCookies = new Set<string>()
  if (Array.isArray(rec.cookies)) {
    for (const raw of rec.cookies) {
      if (!raw || typeof raw !== 'object') continue
      const c = raw as Record<string, unknown>
      if (typeof c.name !== 'string' || typeof c.value !== 'string') continue
      if (!admitCustodyCookie(c.name, c.value)) continue
      if (typeof c.domain !== 'string') continue
      const domain = cleanCookieDomain(c.domain)
      if (!domain) continue
      const path =
        typeof c.path === 'string' && c.path.startsWith('/') && !/[\r\n;]/.test(c.path)
          ? c.path
          : '/'
      const key = `${c.name}\0${domain}\0${path}`
      if (seenCookies.has(key)) continue
      seenCookies.add(key)
      const expires =
        typeof c.expires === 'number' && Number.isFinite(c.expires)
          ? c.expires > 1e12
            ? Math.floor(c.expires / 1000)
            : c.expires
          : -1
      const sameSite: 'Strict' | 'Lax' | 'None' =
        c.sameSite === 'Strict' || c.sameSite === 'Lax' || c.sameSite === 'None'
          ? c.sameSite
          : 'Lax'
      cookies.push({
        name: c.name,
        value: c.value,
        domain,
        path,
        expires,
        httpOnly: c.httpOnly === true,
        secure: c.secure === true,
        sameSite,
        ...(typeof c.partitionKey === 'string' || c.partitioned === true
          ? { partitioned: true }
          : {}),
        ...(isIssuedSameSite(c.issuedSameSite) ? { issuedSameSite: c.issuedSameSite } : {}),
      })
    }
  }

  const origins: PlaywrightStorageOrigin[] = []
  const seenOrigins = new Set<string>()
  if (Array.isArray(rec.origins)) {
    for (const rawOrigin of rec.origins) {
      if (!rawOrigin || typeof rawOrigin !== 'object') continue
      const o = rawOrigin as { origin?: unknown; localStorage?: unknown; indexedDB?: unknown }
      if (typeof o.origin !== 'string') continue
      let origin: string
      try {
        const parsed = new URL(o.origin)
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') continue
        origin = parsed.origin
      } catch {
        continue
      }
      if (seenOrigins.has(origin)) continue
      seenOrigins.add(origin)
      const localStorage: Array<{ name: string; value: string }> = []
      if (Array.isArray(o.localStorage)) {
        for (const item of o.localStorage) {
          if (!item || typeof item !== 'object') continue
          const pair = item as { name?: unknown; value?: unknown }
          if (typeof pair.name !== 'string' || !pair.name) continue
          if (typeof pair.value !== 'string') continue
          localStorage.push({ name: pair.name, value: pair.value })
        }
      }
      const indexedDB = normalizeOriginIndexedDb(o.indexedDB, origin)
      origins.push({ origin, localStorage, ...(indexedDB.length ? { indexedDB } : {}) })
    }
  }

  return { cookies, origins }
}

/**
 * Normalize either a raw Playwright `storageState` JSON object or a wrapped `BrowserStorageBundle`. Throws when the
 * normalized bundle, IndexedDB included, is over the snapshot budget.
 */
export function normalizeBrowserStorageBundle(
  input: unknown,
  fallbackTargetOrigin?: string,
  extraObservedHeaders?: HeaderBag,
): BrowserStorageBundle {
  let rawObj: unknown = input
  if (typeof input === 'string') {
    try {
      rawObj = JSON.parse(input)
    } catch {
      throw new Error('Browser session storageState must be valid JSON.')
    }
  }
  if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) {
    throw new Error('Browser session bundle must be a JSON object.')
  }
  const rec = rawObj as Record<string, unknown>
  const isWrapped =
    rec.kind === 'browser_session' && rec.storageState && typeof rec.storageState === 'object'
  const claimedState = normalizePlaywrightStorageState(isWrapped ? rec.storageState : rec)
  const rawTarget =
    typeof rec.targetOrigin === 'string' && rec.targetOrigin.trim()
      ? rec.targetOrigin.trim()
      : (fallbackTargetOrigin?.trim() ?? '')
  let targetOrigin = ''
  if (rawTarget) {
    try {
      const parsed = new URL(rawTarget)
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') targetOrigin = parsed.origin
    } catch {
      // Fall back to first origin below.
    }
  }
  if (!targetOrigin && claimedState.origins[0]?.origin) {
    targetOrigin = claimedState.origins[0].origin
  }
  if (!targetOrigin) {
    throw new Error('Browser session bundle requires a valid HTTP(S) targetOrigin.')
  }
  const mergedHeaders = sanitizeHeaders({
    ...(isWrapped && rec.observedHeaders && typeof rec.observedHeaders === 'object'
      ? (rec.observedHeaders as Record<string, unknown>)
      : {}),
    ...(extraObservedHeaders ?? {}),
  })
  const observedHeadersByOrigin = isWrapped
    ? sanitizeHeadersByOrigin(rec.observedHeadersByOrigin)
    : {}
  const calibration =
    isWrapped && rec.livenessCalibration !== undefined
      ? LIVENESS_CALIBRATION.safeParse(rec.livenessCalibration)
      : undefined
  if (calibration && !calibration.success)
    throw new Error('Invalid browser session liveness calibration.')
  const livenessCalibration = calibration?.data
  const custody =
    isWrapped && rec.custodyManifest !== undefined
      ? CUSTODY_MANIFEST.safeParse(rec.custodyManifest)
      : undefined
  if (custody && !custody.success) throw new Error('Invalid browser session custody manifest.')
  const custodyManifest = custody?.data
  // Only a host login capture (it always carries its manifest) saw the raw `Set-Cookie` lines; an imported jar did not.
  const storageState = custodyManifest
    ? claimedState
    : {
        ...claimedState,
        cookies: claimedState.cookies.map(({ issuedSameSite: _claimed, ...cookie }) => cookie),
      }
  if (livenessCalibration) {
    const url = new URL(livenessCalibration.url)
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
    livenessCalibration.url = url.href
  }
  return admitSessionSnapshot('browser_storage', {
    v: 1,
    kind: 'browser_session',
    targetOrigin,
    capturedAt:
      typeof rec.capturedAt === 'number' && Number.isFinite(rec.capturedAt)
        ? Math.floor(rec.capturedAt)
        : Date.now(),
    storageState,
    ...(livenessCalibration ? { livenessCalibration } : {}),
    ...(Object.keys(mergedHeaders).length ? { observedHeaders: mergedHeaders } : {}),
    ...(Object.keys(observedHeadersByOrigin).length ? { observedHeadersByOrigin } : {}),
    ...(custodyManifest ? { custodyManifest } : {}),
  })
}

/** Collect sensitive auth/session tokens, cookies, and headers inside a `BrowserStorageBundle` for redaction. */
export function extractBrowserBundleSecrets(bundle: BrowserStorageBundle): string[] {
  const builder = createSecretNeedleBuilder()
  builder.addBrowserBundle('[browser_bundle]', bundle, 'heuristic_derived')
  return builder.values()
}

export function readBrowserSessionCredentialFile(path: string): {
  bundle: BrowserStorageBundle
  mtimeMs: number
  ino: number
} {
  const { secret: raw, mtimeMs, ino } = readVerifiedSecretFile(path)
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new Error('Persona browser session credential file is corrupted.')
  }
  const bundle = normalizeBrowserStorageBundle(parsed)
  return { bundle, mtimeMs, ino }
}

/** Atomically persist a `BrowserStorageBundle` to the persona's mode-0600 credential file. */
export function writeBrowserSessionCredentialFile(
  path: string,
  bundle: BrowserStorageBundle,
): BrowserStorageBundle {
  const normalized = normalizeBrowserStorageBundle(bundle)
  const dir = dirname(path)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  chmodSync(dir, 0o700)
  const tmpPath = `${path}.${randomUUID()}.tmp`
  try {
    writeFileSync(tmpPath, JSON.stringify(normalized), { mode: 0o600, flag: 'wx' })
    chmodSync(tmpPath, 0o600)
    renameSync(tmpPath, path)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
  return normalized
}

function decodeJwtExpiryMs(jwt: string): number | undefined {
  try {
    const parts = jwt.split('.')
    if (parts.length < 2) return undefined
    const b64 = parts[1]!.replace(/-/g, '+').replace(/_/g, '/')
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4))
    const parsed = JSON.parse(Buffer.from(b64 + pad, 'base64').toString('utf8')) as {
      exp?: unknown
    }
    if (typeof parsed.exp === 'number' && Number.isFinite(parsed.exp) && parsed.exp > 0) {
      return Math.floor(parsed.exp * 1000)
    }
  } catch {
    // Non-JWT token
  }
  return undefined
}

/**
 * Project a universal `BrowserStorageBundle` into a `MintedPersonaSession` scoped to
 * `originAllowlist` (combining cookies, observed Authorization/auth headers, and localStorage).
 */
export function buildSessionFromBrowserBundle(
  bundle: BrowserStorageBundle,
  originAllowlist: readonly string[],
  extraScrubTokens: readonly string[] = [],
): MintedPersonaSession {
  const allowedOrigins: Array<{ origin: string; url: URL }> = []
  for (const entry of originAllowlist) {
    try {
      const parsed = new URL(entry)
      allowedOrigins.push({ origin: parsed.origin, url: parsed })
    } catch {
      // Ignore malformed entries.
    }
  }

  const nowMs = Date.now()
  const scopedCookies: PersonaCookieRecord[] = []
  for (const c of bundle.storageState.cookies) {
    if (!c.name || !c.value) continue
    const expiresMs =
      typeof c.expires === 'number' && c.expires > 0
        ? c.expires < 1e12
          ? Math.floor(c.expires * 1000)
          : Math.floor(c.expires)
        : undefined
    if (expiresMs && expiresMs < nowMs) continue
    const matchesAny = allowedOrigins.some(({ url }) =>
      recordedCookieAdmitsHost(c.domain, url.hostname),
    )
    if (!matchesAny) continue
    scopedCookies.push({
      name: c.name,
      value: c.value,
      domain: c.domain,
      path: c.path || '/',
      ...(c.httpOnly ? { httpOnly: true } : {}),
      ...(c.secure ? { secure: true } : {}),
      ...(c.sameSite ? { sameSite: c.sameSite } : {}),
      ...(c.issuedSameSite ? { issuedSameSite: c.issuedSameSite } : {}),
      ...(c.partitioned === true ? { partitioned: true } : {}),
      ...(expiresMs ? { expires: expiresMs } : {}),
    })
  }

  const storageByOrigin: Record<string, PersonaStorageSnapshot> = {}
  const storageOrigins: string[] = []
  const indexedDbOrigins: string[] = []
  for (const originEntry of bundle.storageState.origins) {
    if (!allowedOrigins.some(a => a.origin === originEntry.origin)) continue
    if (originEntry.indexedDB?.length) indexedDbOrigins.push(originEntry.origin)
    if (!originEntry.localStorage.length) continue
    const perOriginLocal: Record<string, string> = {
      ...(storageByOrigin[originEntry.origin]?.localStorage ?? {}),
      ...Object.fromEntries(originEntry.localStorage.map(pair => [pair.name, pair.value])),
    }
    if (Object.keys(perOriginLocal).length) {
      storageByOrigin[originEntry.origin] = { localStorage: perOriginLocal }
      if (!storageOrigins.includes(originEntry.origin)) storageOrigins.push(originEntry.origin)
    }
  }

  const observedHeaders = sanitizeHeaders(bundle.observedHeaders ?? {})
  const observedHeadersByOrigin = sanitizeHeadersByOrigin(bundle.observedHeadersByOrigin)
  const hasPerOriginHeaders = Object.keys(observedHeadersByOrigin).length > 0
  const primaryOrigin =
    allowedOrigins.find(a => a.origin === bundle.targetOrigin) ?? allowedOrigins[0]
  const primaryOriginHeaders = primaryOrigin
    ? (observedHeadersByOrigin[primaryOrigin.origin] ??
      (Object.keys(observedHeaders).length ? observedHeaders : undefined))
    : Object.keys(observedHeaders).length
      ? observedHeaders
      : undefined
  const effectiveTopHeaders =
    primaryOriginHeaders ?? Object.values(observedHeadersByOrigin)[0] ?? {}
  const authHeaderEntry = Object.entries(effectiveTopHeaders).find(
    ([k]) => k.toLowerCase() === 'authorization',
  )
  const bearerMatch = authHeaderEntry ? /^Bearer\s+(\S+)$/i.exec(authHeaderEntry[1].trim()) : null
  const bearerToken = bearerMatch?.[1]?.trim() || null

  const attachments: PersonaOriginAttachment[] = allowedOrigins.map(({ origin }) => {
    const originHeaders =
      observedHeadersByOrigin[origin] ??
      (!hasPerOriginHeaders && Object.keys(observedHeaders).length ? observedHeaders : undefined)
    return {
      origin,
      ...(originHeaders && Object.keys(originHeaders).length
        ? { headers: { ...originHeaders } }
        : {}),
      ...(storageOrigins.includes(origin) ? { storage: 'both' as const } : {}),
    }
  })

  const hasStorage = storageOrigins.length > 0
  const hasAnyHeaders = Object.keys(observedHeaders).length > 0 || hasPerOriginHeaders
  if (!scopedCookies.length && !hasAnyHeaders && !hasStorage) {
    throw new Error(
      'Browser session contains no usable cookies, auth headers, or localStorage for the allowed origins.' +
        (indexedDbOrigins.length
          ? ` Its only state is IndexedDB (${indexedDbOrigins.join(', ')}), which probes cannot carry.`
          : ''),
    )
  }
  if (indexedDbOrigins.length) {
    // The stored bundle keeps the databases and the session refresher restores them; a persona frame has no carrier.
    console.warn(
      JSON.stringify({ type: 'custody.indexeddb.refresh_only', origins: indexedDbOrigins }),
    )
  }

  const primaryCookies = primaryOrigin
    ? scopedCookies.filter(c => recordedCookieAdmitsHost(c.domain, primaryOrigin.url.hostname))
    : scopedCookies
  const cookieHeader = (primaryCookies.length ? primaryCookies : scopedCookies)
    .map(c => `${c.name}=${c.value}`)
    .join('; ')

  const primaryStorage = primaryOrigin ? storageByOrigin[primaryOrigin.origin] : undefined
  const fallbackStorage =
    primaryStorage ?? (storageOrigins[0] ? storageByOrigin[storageOrigins[0]] : undefined)

  const personaBundle = normalizePersonaBundle({
    cookies: scopedCookies,
    ...(!hasPerOriginHeaders && Object.keys(observedHeaders).length
      ? { headers: observedHeaders }
      : {}),
    ...(hasStorage
      ? {
          ...(fallbackStorage ? { storage: fallbackStorage } : {}),
          storageOrigins,
          storageByOrigin,
        }
      : {}),
    attachments,
  })

  // Estimate earliest expiry from observed Bearer JWT or JWT-shaped cookies
  let expiresAt: number | undefined
  if (bearerToken) {
    expiresAt = decodeJwtExpiryMs(bearerToken)
  }
  for (const c of scopedCookies) {
    if (c.value.startsWith('eyJ')) {
      const jwtExp = decodeJwtExpiryMs(c.value)
      if (jwtExp && (!expiresAt || jwtExp < expiresAt)) expiresAt = jwtExp
    } else if (c.expires && c.expires > nowMs && (!expiresAt || c.expires < expiresAt)) {
      expiresAt = c.expires
    }
  }

  const headerType: 'cookie' | 'bearer' | 'header' = bearerToken
    ? 'bearer'
    : cookieHeader
      ? 'cookie'
      : 'header'
  const firstCustomHeader = Object.entries(effectiveTopHeaders)[0]
  const value = bearerToken
    ? bearerToken
    : cookieHeader || firstCustomHeader?.[1] || 'browser-session-state'
  const headerName =
    headerType === 'header' ? (firstCustomHeader?.[0] ?? 'Authorization') : undefined

  const scrubTokens = [
    ...new Set([
      ...extractBrowserBundleSecrets(bundle),
      ...bundleSecrets(personaBundle),
      ...extraScrubTokens.filter(Boolean),
    ]),
  ]

  return {
    headerType,
    ...(headerName ? { headerName } : {}),
    value,
    ...(expiresAt ? { expiresAt } : {}),
    adapterUsed: 'browser_session',
    scrubTokens,
    ...(personaBundle ? { bundle: personaBundle } : {}),
  }
}

export function writePersonaSessionFile(
  sessionPath: string,
  session: MintedPersonaSession,
): MintedPersonaSession {
  ensureSessionDir(sessionPath)

  // Preserve every historical minted session value, extra scrub token (e.g. __client, prior JWTs), and prior bundle
  // so personaSecrets() scrubs every prior & current token after rotation. No count cap: each generation's needles are
  // kept until the persona's session file is unlinked (edit/delete). A header whose value changed between the prior and
  // the new bundle on the same origin becomes a needle (generation variance). An unreadable or corrupt prior session
  // file fails closed: overwriting it would silently drop its needles.
  const builder = createSecretNeedleBuilder()
  const addToken = (tok: string | undefined, treatAsCookieHeader = false) => {
    if (!tok) return
    if (treatAsCookieHeader || looksLikeCookieHeaderString(tok)) {
      builder.addCookieHeader('[session]', tok, 'heuristic_derived')
      return
    }
    builder.addRaw('[session]', tok, 'heuristic_derived')
  }

  const existing = readVerifiedSessionFile(sessionPath)
  if (existing) {
    addToken(existing.session.value, existing.session.headerType === 'cookie')
    for (const tok of existing.session.scrubTokens ?? []) addToken(tok)
    builder.addBundle('[session]', existing.session.bundle, 'heuristic_derived')
  }

  addToken(session.value, session.headerType === 'cookie')
  for (const tok of session.scrubTokens ?? []) addToken(tok)
  const bundle = normalizePersonaBundle(session.bundle)
  builder.addBundle('[session]', bundle, 'heuristic_derived')
  const mergedScrub = builder.values()
  // Issued headers keep their tier across rotations: the shape gate above would drop a short retired token. A file this
  // version drains is no session, but all it recorded is retired the same way.
  const drained = existing ? [] : readLegacyIssuedHeaderNeedles(sessionPath)
  const prior =
    drained.length > 0
      ? { headerCustody: { minted: {}, companions: {}, retired: drained } }
      : (existing?.session ?? null)
  const headerCustody = rollHeaderCustody(prior, {
    ...(bundle ? { bundle } : {}),
    ...(session.headerCustody ? { headerCustody: session.headerCustody } : {}),
  })

  const payload: MintedPersonaSession = {
    headerType: session.headerType,
    ...(session.headerName ? { headerName: session.headerName } : {}),
    value: session.value,
    ...(session.expiresAt !== undefined ? { expiresAt: session.expiresAt } : {}),
    adapterUsed: session.adapterUsed,
    scrubTokens: mergedScrub,
    ...(bundle ? { bundle } : {}),
    // Login-capture custody: `readVerifiedSessionFile` -> `resolveRunPersonas` -> run custody facts read it back.
    ...(session.custodyManifest ? { custodyManifest: session.custodyManifest } : {}),
    ...(headerCustody ? { headerCustody } : {}),
    updatedAt: Date.now(),
  }

  writeSessionPayload(sessionPath, payload)
  return payload
}

function ensureSessionDir(sessionPath: string): void {
  const dir = dirname(sessionPath)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  chmodSync(dir, 0o700)
}

/** Replace the owner-only session file atomically. */
function writeSessionPayload(sessionPath: string, payload: MintedPersonaSession): void {
  const tmpPath = `${sessionPath}.${randomUUID()}.tmp`
  try {
    writeFileSync(tmpPath, JSON.stringify(payload), { mode: 0o600, flag: 'wx' })
    chmodSync(tmpPath, 0o600)
    renameSync(tmpPath, sessionPath)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
}
