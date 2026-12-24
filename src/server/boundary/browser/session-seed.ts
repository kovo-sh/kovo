/**
 * Persona session seeding primitives for scoped browser contexts.
 *
 * - Storage hydration init scripts (origin-locked) plus a content fingerprint and the persona auth epoch, so a
 *   pooled context created with a pre-refresh token / pre-rotation auth epoch is retired instead of reused.
 * - Cookie normalization for Playwright `context.addCookies`: epoch-ms `expires` -> Unix seconds,
 *   `SameSite=None` without `Secure` repaired (Chromium otherwise rejects the WHOLE batch): marked `Secure` on a
 *   trustworthy origin (`https:` / loopback), downgraded to `Lax` elsewhere. A cookie's recorded domain is
 *   seeded as is: a leading `.` is a `Domain` cookie, a bare host a host-only one.
 */
import { recordedCookieAdmitsHost } from '../../core/http/cookie-scope.ts'
import { isTrustworthyCookieOrigin } from '../custody/vault-bundle.ts'
import type { BrowserSeedCookie, BrowserSessionBundle } from './scoped-browser.ts'

/** Wrap any storage hydration script so it executes ONLY when `window.location.origin === targetOrigin`. */
export function originLockInitScript(script: string, targetOrigin: string): string {
  const originJson = JSON.stringify(targetOrigin)
  return `(() => {
  try {
    if (window.location.origin !== ${originJson}) return;
  } catch { return; }
  ${script}
})();`
}

export function seedStorageInitScript(bundle: BrowserSessionBundle | null, origin: string): string | null {
  if (!bundle) return null
  if (bundle.initScript) {
    return originLockInitScript(bundle.initScript, origin)
  }
  const local = bundle.localStorage ?? {}
  const session = bundle.sessionStorage ?? {}
  if (Object.keys(local).length === 0 && Object.keys(session).length === 0) return null
  const payload = JSON.stringify({ origin, local, session })
  return `(() => {
  try {
    const seed = ${payload};
    if (window.location.origin !== seed.origin) return;
    const apply = (store, entries) => {
      for (const key of Object.keys(entries || {})) {
        try { if (store.getItem(key) === null) store.setItem(key, entries[key]); } catch {}
      }
    };
    apply(window.localStorage, seed.local);
    apply(window.sessionStorage, seed.session);
  } catch {}
})();`
}

/**
 * Strictly filter bundle cookies to those applicable to `targetOrigin` (H9):
 * - Host-only cookies (no leading `.`) require exact hostname match.
 * - Domain cookies (leading `.`) require domain or subdomain match (never IP suffix matches).
 * - `Secure` cookies are never hydrated onto untrustworthy origins (plain `http:` off loopback).
 */
export function filterCookiesForOrigin(
  cookies: readonly BrowserSeedCookie[],
  targetOrigin: string,
): BrowserSeedCookie[] {
  let parsed: URL
  try {
    parsed = new URL(targetOrigin)
  } catch {
    return []
  }
  const trustworthy = isTrustworthyCookieOrigin(parsed)
  return cookies.filter(
    cookie =>
      cookie.name !== '' &&
      !(cookie.secure && !trustworthy) &&
      recordedCookieAdmitsHost(cookie.domain.trim(), parsed.hostname),
  )
}

/**
 * Normalize one cookie for Playwright `context.addCookies` on `origin`; returns `null` for an
 * already-expired cookie. `expires` is accepted in epoch ms (`> 1e11`) or Unix seconds.
 */
export function toPlaywrightSeedCookie<T extends BrowserSeedCookie>(cookie: T, origin: string, nowMs = Date.now()): T | null {
  const { expires: rawExpires, ...rest } = cookie
  let expires: number | undefined
  if (typeof rawExpires === 'number' && Number.isFinite(rawExpires) && rawExpires > 0) {
    expires = Math.floor(rawExpires > 1e11 ? rawExpires / 1000 : rawExpires)
    if (expires * 1000 <= nowMs) return null
  }
  let trustworthy = false
  try { trustworthy = isTrustworthyCookieOrigin(new URL(origin)) } catch { trustworthy = false }
  let secure = cookie.secure === true
  let sameSite = cookie.sameSite
  if (sameSite === 'None' && !secure) {
    if (trustworthy) secure = true
    else sameSite = 'Lax'
  }
  return {
    ...(rest as T),
    secure,
    ...(sameSite ? { sameSite } : {}),
    ...(expires !== undefined ? { expires } : {}),
  }
}
