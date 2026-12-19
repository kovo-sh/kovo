/**
 * Host-recorded request/response exchange (`layer: core`): the shared wire record every verify path
 * (trace-proof compiler, `CodingProveHost` prior-run grants, engine live adapters) cites, plus the pure
 * duplicate-JSON-key scanner that decides whether a recorded request body has a single JSON reading.
 * Dependency-free so verify consumers never import a legacy compiler module for the type.
 */

export interface RecordedRequestExchange {
  exchangeId: string
  origin: string
  method: string
  pathAndQuery: string
  persona?: string
  requestHeaders?: Record<string, string>
  requestBody?: string
  requestJson?: unknown
  followRedirects?: boolean
  status: number
  mediaType?: string
  responseHeaders?: Record<string, string>
  setCookies?: string[]
  responseBody?: string
  responseJson?: unknown
  timestampMs: number
}

/**
 * Zero-RegExp O(n) scanner returning true when a raw JSON object or array body repeats any key in the
 * same object scope (array roots such as batched `[{...}]` bodies are scanned per element object).
 */
export function hasDuplicateJsonKey(raw?: string): boolean {
  if (typeof raw !== 'string') return false
  const s = raw.trim()
  if (s.length < 7 || (s[0] !== '{' && s[0] !== '[')) return false
  const scopes: Array<Set<string> | null> = []
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i)
    if (c === 123) {
      scopes.push(new Set())
      continue
    }
    if (c === 91) {
      scopes.push(null)
      continue
    }
    if (c === 125 || c === 93) {
      scopes.pop()
      continue
    }
    if (c !== 34) continue
    const start = i + 1
    let end = start
    while (end < s.length) {
      const ch = s.charCodeAt(end)
      if (ch === 92) {
        end += 2
        continue
      }
      if (ch === 34) break
      end += 1
    }
    const rawStr = s.slice(start, end)
    i = end
    let j = end + 1
    while (
      j < s.length &&
      (s.charCodeAt(j) === 32 ||
        s.charCodeAt(j) === 9 ||
        s.charCodeAt(j) === 10 ||
        s.charCodeAt(j) === 13)
    )
      j += 1
    const top = scopes[scopes.length - 1]
    if (top && j < s.length && s.charCodeAt(j) === 58) {
      // Compare DECODED keys: `"sub"` and `"s\u0075b"` are one JSON member name. Malformed escape fails closed.
      let str: string
      try {
        str = JSON.parse(`"${rawStr}"`) as string
      } catch {
        return true
      }
      if (top.has(str)) return true
      top.add(str)
    }
  }
  return false
}

/**
 * Canonical readback field each role-defining effect kind changes (effect kind -> changed field). Keys mirror the
 * kernel's `RoleDefiningEffectKind` union (core imports nothing upward; parity is pinned by
 * `tests/recorded-exchange-port-canonical.test.ts`). Host-recorded before/after readbacks are matched against these
 * fields to attest which role-defining effect a rejected attempt actually produced.
 */
export const DEFAULT_EFFECT_FIELD = Object.freeze({
  org_delete: 'deleted',
  owner_invite_or_remove: 'membership',
  api_key_rotation: 'keys',
  role_change: 'role',
  billing_change: 'plan',
  sso_config_change: 'sso_config',
} as const)
