/**
 * The names of the host's own cookies in a scan browser (`browser/browser-credentials-mode.ts`): random, one set per
 * process. No app ever receives one: the broker forwards none of Chromium's cookies, and the proxy takes them out of
 * every `ws:` upgrade it reads (`plaintext-ws-tunnel-gate.ts`).
 */
import { randomBytes } from 'node:crypto'

const PREFIX = `m${randomBytes(12).toString('hex')}`
export const STRICT_MARKER = `${PREFIX}s`
export const LAX_MARKER = `${PREFIX}l`
export const NONE_MARKER = `${PREFIX}n`

/** A `Cookie` header's value without the host's own cookies, every other byte as it was; `null` when nothing is left. */
export function withoutHostMarkers(cookie: string): string | null {
  if (!cookie.includes(PREFIX)) return cookie
  const own = cookie.split(';').filter(pair => !pair.trim().startsWith(PREFIX))
  return own.length === 0 ? null : own.join(';').trim()
}
