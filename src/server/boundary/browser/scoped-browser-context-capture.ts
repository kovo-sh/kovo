import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { filterCookiesForOrigin, toPlaywrightSeedCookie } from './session-seed.ts'
import type { PlaywrightContext, BrowserSessionBundle } from './scoped-browser-types.ts'
import type { BrowserWirePlaceholderVault } from './scoped-browser-wire-vault.ts'

/**
 * Seed `context` with the persona bundle scoped to the visit origin: the `CanonicalOrigin` of `targetUrl` (any URL on
 * the visit origin). A URL without a tuple origin throws before any cookie or header is bound (fail closed).
 */
export async function hydrateContextSession(
  context: PlaywrightContext,
  bundle: BrowserSessionBundle | null,
  targetUrl: string,
  wireVault?: BrowserWirePlaceholderVault,
  allowedOrigins?: readonly string[],
): Promise<void> {
  if (!bundle) return
  const origin = toCanonicalOrigin(targetUrl)
  if (origin === null)
    throw new Error('Browser session hydration requires an http(s) visit origin.')
  const prepared = wireVault
    ? wireVault.prepareSeedBundle(bundle, origin, allowedOrigins)
    : { cookies: filterCookiesForOrigin(bundle.cookies ?? [], origin), placeholderHeaders: {} }
  // `Authorization` + non-`Authorization` persona headers (tenant context plain, credential custom headers as
  // origin-scoped placeholders swapped by the wire vault / stripped by the WireTap before the broker).
  const extraHeaders: Record<string, string> = {}
  for (const [name, value] of Object.entries(prepared.placeholderHeaders)) {
    extraHeaders[name === 'authorization' ? 'Authorization' : name] = value
  }
  if (context.setExtraHTTPHeaders && Object.keys(extraHeaders).length > 0) {
    try {
      await context.setExtraHTTPHeaders(extraHeaders)
    } catch {
      // Best-effort placeholder header binding; never fail a visit if mock context refuses.
    }
  }
  const seeded = prepared.cookies.flatMap(
    cookie =>
      toPlaywrightSeedCookie(
        {
          name: cookie.name,
          value: cookie.value,
          domain: cookie.domain,
          path: cookie.path,
          ...(cookie.secure !== undefined ? { secure: cookie.secure } : {}),
          httpOnly: cookie.httpOnly === true,
          ...(cookie.sameSite ? { sameSite: cookie.sameSite } : {}),
          ...(cookie.expires !== undefined ? { expires: cookie.expires } : {}),
        },
        origin,
      ) ?? [],
  )
  if (!context.addCookies || !seeded.length) return
  try {
    await context.addCookies(seeded)
  } catch {
    // Hydration is best-effort: a rejected cookie must never fail a visit.
  }
}
