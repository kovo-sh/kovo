/**
 * Built-in `browser_session` auth adapter: every browser-driven persona. A captured storageState is refreshed in a
 * hardened, scope-guarded Chromium context (preferring the configured `verifyOrigin` only when it is exactly one of
 * the persona's allowlisted origins); an email+password persona logs in through the universal headless-Chromium
 * login (structural, locale-agnostic affordances; same-origin or allowlisted cross-origin IdP).
 */
import type { BrowserSessionAuthAdapter, BrowserSessionAuthRequest } from '../spi.ts'

function preferredVerifyOrigin(request: BrowserSessionAuthRequest): string | null {
  const verifyOrigin = request.config.verifyOrigin
  if (typeof verifyOrigin !== 'string' || !verifyOrigin.trim()) return null
  try {
    const normalizedVerify = new URL(verifyOrigin.trim()).origin
    for (const allowed of request.persona.originAllowlist) {
      try { if (new URL(allowed).origin === normalizedVerify) return normalizedVerify } catch { /* ignore malformed entry */ }
    }
  } catch { /* fallback to the default target origin */ }
  return null
}

export const browserSessionAuthAdapter: BrowserSessionAuthAdapter = Object.freeze({
  id: 'browser_session',
  description: 'Browser login or captured browser-session refresh in a hardened, scope-guarded Chromium context',
  requestKind: 'browser_session',
  authenticate: (request, context) =>
    request.kind === 'credential'
      ? context.host.authenticateBrowserLogin(request)
      : context.host.authenticateBrowserSession(request, preferredVerifyOrigin(request) ?? request.defaultTargetOrigin),
} satisfies BrowserSessionAuthAdapter)
