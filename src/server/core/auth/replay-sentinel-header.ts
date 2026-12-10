/**
 * C15-A — Pure compiled-replay credential header predicates (shared by the `verify` trace compiler, its persona /
 * format helpers, and engine narratives; lives in `core` so every layer imports one authoritative copy).
 *
 * Compiled replay scripts/specs NEVER carry real credentials: every `CREDENTIAL_HEADERS` name (`Authorization`,
 * `Proxy-Authorization`, `Cookie`, `X-API-Key`, ...) is stripped (auth is re-bound through persona handles / sealed
 * `cap:*` capabilities at replay time). The single exception is the fixed low-entropy synthetic invalid-Bearer sentinel
 * (`SYNTHETIC_INVALID_BEARER_SENTINEL` in `boundary/transport/request-admission.ts`; drift-guarded by tests) on an
 * anonymous hop: it is the variant arm of the header-presence-only auth-guard differential and the broker only admits
 * it when no persona handle is attached.
 */
import { CREDENTIAL_HEADERS } from '../http/credential-headers.ts'

const AUTHORIZATION_NAME_RE = /^authorization$/i
/** Strict exact match (ASCII space/tab separator only, no surrounding padding, no suffix). */
const EXACT_SYNTHETIC_SENTINEL_AUTH_RE = /^Bearer[ \t]+kovo-invalid-probe$/i

/** True for the credential-bearing request headers compiled replays strip by default (the one broker vocabulary). */
function isReplayCredentialHeader(name: string): boolean {
  return CREDENTIAL_HEADERS.has(name.trim().toLowerCase())
}

/** Anonymous hop = no persona handle at all, or the explicit `anon` / `anonymous` label (mirrors the broker's anon set). */
export function isAnonReplayPersona(personaId: string | undefined): boolean {
  const norm = (personaId ?? '').trim().toLowerCase()
  return norm === '' || norm === 'anon' || norm === 'anonymous'
}

/** True ONLY for an `Authorization` header whose value is exactly the synthetic sentinel (persona-independent). */
export function isSyntheticSentinelAuthorizationHeader(name: string, value: string): boolean {
  return AUTHORIZATION_NAME_RE.test(name) && typeof value === 'string' && EXACT_SYNTHETIC_SENTINEL_AUTH_RE.test(value)
}

/** True ONLY for `Authorization` carrying exactly the synthetic sentinel on an anonymous hop. */
export function isAnonSyntheticSentinelHeader(name: string, value: string, personaId: string | undefined): boolean {
  return isSyntheticSentinelAuthorizationHeader(name, value) && isAnonReplayPersona(personaId)
}

/**
 * True when an anonymous hop's ONLY credential header is the exact synthetic sentinel (no cookie, proxy auth, API key,
 * or any other Authorization value) — the variant arm of a header-presence-only differential.
 */
export function isAnonSentinelOnlyRequest(headers: Readonly<Record<string, string>> | undefined, personaId: string | undefined): boolean {
  if (!isAnonReplayPersona(personaId)) return false
  const creds = Object.entries(headers ?? {}).filter(([name]) => isReplayCredentialHeader(name))
  return creds.length > 0 && creds.every(([name, value]) => isSyntheticSentinelAuthorizationHeader(name, value))
}
