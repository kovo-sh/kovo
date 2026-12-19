/**
 * Wire-truth credential precedence (split from `session-liveness.ts`): per-origin, a wire-observed bearer-class
 * header (opaque OR JWT) > wire cookies / anti-forgery replay > storage tokens, where storage tokens rank
 * access > unknown > `id_token`. A credential observed for one origin never binds to another.
 *
 * Header classes read the one canonical credential vocabulary (`core/http/credential-headers.ts`) by exact lowercase
 * equality; `Authorization` values parse through the RFC 6750 `bearerToken68` grammar (`core/http/auth-credentials.ts`).
 */
import {
  ANTI_FORGERY_HEADER_NAMES,
  CREDENTIAL_HEADERS,
} from '../../core/http/credential-headers.ts'
import { bearerToken68 } from '../../core/http/auth-credentials.ts'
import { headerCI } from '../../core/http/header-read.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { PlaywrightStorageState } from '../custody/vault-types.ts'
import { bindBearerToOrigin } from './persona-cookie-jar.ts'
import { decodeJwtPayloadObject, isJwtTokenCharCode } from './persona-auth-tokens.ts'

export type StorageTokenKind = 'access' | 'unknown' | 'id'
export interface StorageTokenCandidate {
  origin: string
  keyPath: string
  value: string
  kind: StorageTokenKind
}

/** The per-origin credential pick; carries the token only (never a copy of the observed header bag). */
export type WireTruthCredential =
  | { origin: string; source: 'wire_bearer'; token: string; tokenShape: 'jwt' | 'opaque' }
  | { origin: string; source: 'wire_session' }
  | { origin: string; source: 'storage_token'; token: string; kind: StorageTokenKind }

/**
 * Bearer-class wire carrier: the canonical credential vocabulary minus the jar `cookie` (session class) and the
 * next-hop `proxy-authorization` (RFC 9110 §11.7.2: never an origin credential).
 */
function isWireBearerHeader(name: string): boolean {
  const lower = name.trim().toLowerCase()
  return CREDENTIAL_HEADERS.has(lower) && lower !== 'cookie' && lower !== 'proxy-authorization'
}

/** Session-class wire carrier: the jar `cookie` plus the canonical anti-forgery replay names. */
function isWireSessionHeader(name: string): boolean {
  const lower = name.trim().toLowerCase()
  return lower === 'cookie' || ANTI_FORGERY_HEADER_NAMES.includes(lower)
}

const OPAQUE_TOKEN_RE = /^[A-Za-z0-9._~+/=-]{16,8192}$/
const KIND_RANK: Record<StorageTokenKind, number> = { access: 0, unknown: 1, id: 2 }
const byKindRank = (a: StorageTokenCandidate, b: StorageTokenCandidate) =>
  KIND_RANK[a.kind] - KIND_RANK[b.kind]
/** JSON nesting walked inside one storage value. */
const MAX_STORAGE_SCAN_DEPTH = 3
/** Storage values larger than this are never parsed for tokens. */
const MAX_STORAGE_VALUE_BYTES = 65_536

/** One JWT-shape predicate (storage scan, wire bearer, login-body discovery): JSON header + decodable object payload. */
export function isJwtShaped(value: string): boolean {
  if (value.length <= 40 || value.length >= 8192 || !value.startsWith('eyJ')) return false
  const parts = value.split('.')
  if (parts.length !== 3 || parts[0]!.length < 8 || parts[1]!.length < 8) return false
  for (let index = 0; index < value.length; index += 1) {
    if (!isJwtTokenCharCode(value.charCodeAt(index))) return false
  }
  return decodeJwtPayloadObject(value) !== null
}

/** Claims (`token_use` / `typ`) beat key names; `scope`/`scp` marks access, `nonce` without scope marks ID. */
export function classifyStorageToken(keyPath: string, value: string): StorageTokenKind {
  const claims = isJwtShaped(value) ? decodeJwtPayloadObject(value) : null
  const use = String(claims?.token_use ?? claims?.typ ?? '').toLowerCase()
  if (use === 'id') return 'id'
  if (use === 'access' || use === 'at+jwt') return 'access'
  const segments = keyPath.split(/[^A-Za-z0-9_-]+/).filter(Boolean)
  const keyIs = (flat: string, camel: RegExp) =>
    segments.some(seg => seg.replace(/[-_]/g, '').toLowerCase() === flat || camel.test(seg))
  if (keyIs('idtoken', /[a-z]IdToken$/)) return 'id'
  if (keyIs('accesstoken', /[a-z]AccessToken$/)) return 'access'
  if (claims && (claims.scope !== undefined || claims.scp !== undefined)) return 'access'
  return claims && claims.nonce !== undefined ? 'id' : 'unknown'
}

/**
 * JWTs under any key, plus opaque values only under an explicit access-token key; best kind first. `storageUrl` is any
 * URL on the storage's origin; candidates are labeled with its `CanonicalOrigin`, and an opaque-origin storage (no
 * tuple origin, e.g. `about:` / `file:`) yields none rather than aliasing every such page onto the shared `"null"`.
 */
export function collectStorageTokenCandidates(
  storageUrl: string,
  entries: Iterable<readonly [string, string]>,
): StorageTokenCandidate[] {
  const origin = toCanonicalOrigin(storageUrl)
  if (origin === null) return []
  const out = new Map<string, StorageTokenCandidate>()
  const push = (keyPath: string, value: string) => {
    const kind = classifyStorageToken(keyPath, value)
    const prior = out.get(value)
    if (!prior || KIND_RANK[kind] < KIND_RANK[prior.kind])
      out.set(value, { origin, keyPath, value, kind })
  }
  const visit = (value: unknown, keyPath: string, depth: number): void => {
    if (depth > MAX_STORAGE_SCAN_DEPTH || value === null || value === undefined) return
    if (Array.isArray(value))
      return value.forEach((item, index) => visit(item, `${keyPath}[${index}]`, depth + 1))
    if (typeof value === 'object') {
      for (const [key, nested] of Object.entries(value as Record<string, unknown>))
        visit(nested, `${keyPath}.${key}`, depth + 1)
      return
    }
    if (typeof value !== 'string') return
    const trimmed = value.trim()
    if (isJwtShaped(trimmed)) return push(keyPath, trimmed)
    if (classifyStorageToken(keyPath, '') === 'access' && OPAQUE_TOKEN_RE.test(trimmed))
      return push(keyPath, trimmed)
    if (/^[{["]/.test(trimmed) && trimmed.length <= MAX_STORAGE_VALUE_BYTES) {
      try {
        visit(JSON.parse(trimmed), keyPath, depth + 1)
      } catch {
        /* plain string, not JSON */
      }
    }
  }
  for (const [key, value] of entries) {
    if (typeof value === 'string' && value.length <= MAX_STORAGE_VALUE_BYTES) visit(value, key, 0)
  }
  return [...out.values()].sort(byKindRank)
}

/** Storage token candidates of `storageState`, restricted to the given origins. */
export function storageStateTokenCandidates(
  storageState: PlaywrightStorageState,
  origins: ReadonlySet<string>,
): StorageTokenCandidate[] {
  return storageState.origins
    .filter(entry => origins.has(entry.origin))
    .flatMap(entry =>
      collectStorageTokenCandidates(
        entry.origin,
        entry.localStorage.map(item => [item.name, item.value] as const),
      ),
    )
}

/** Per-origin precedence: wire bearer-class header > wire cookies/CSRF > best-ranked storage token. */
export function selectWireTruthCredential(
  wireCreds: Readonly<Record<string, Readonly<Record<string, string>>>>,
  storageCreds: readonly StorageTokenCandidate[],
): Map<string, WireTruthCredential> {
  const out = new Map<string, WireTruthCredential>()
  for (const [origin, raw] of Object.entries(wireCreds)) {
    const present = Object.entries(raw).filter(
      ([, value]) => typeof value === 'string' && value.trim().length > 0,
    )
    const bearer = present.find(([name]) => isWireBearerHeader(name))
    if (bearer) {
      const token = bearerToken68(bearer[1]) ?? bearer[1].trim()
      out.set(origin, {
        origin,
        source: 'wire_bearer',
        token,
        tokenShape: isJwtShaped(token) ? 'jwt' : 'opaque',
      })
    } else if (present.some(([name]) => isWireSessionHeader(name))) {
      out.set(origin, { origin, source: 'wire_session' })
    }
  }
  for (const { origin, value: token, kind } of [...storageCreds].sort(byKindRank)) {
    if (!out.has(origin)) out.set(origin, { origin, source: 'storage_token', token, kind })
  }
  return out
}

/**
 * Refresh-time storage fallback for `targetOrigin`: `null` whenever a wire-observed bearer (fresh, or a
 * prior one that did not originate from storage) exists, so storage — least of all an `id_token` —
 * never overwrites wire truth. A prior bearer copied from storage is refreshed from fresh storage.
 */
export function wireTruthStorageBearer(params: {
  targetOrigin: string
  priorHeaders?: HeaderBag
  freshHeaders: HeaderBag
  priorStorage: PlaywrightStorageState
  freshStorage: PlaywrightStorageState
  origins: ReadonlySet<string>
}): string | null {
  const priorStorageTokens = new Set(
    storageStateTokenCandidates(params.priorStorage, params.origins).map(c => c.value),
  )
  const priorBearer = headerCI(params.priorHeaders, 'authorization')
  const priorFromStorage = Boolean(
    priorBearer && priorStorageTokens.has(bearerToken68(priorBearer) ?? ''),
  )
  const wire: Record<string, string> = priorFromStorage
    ? Object.fromEntries(
        Object.entries(params.freshHeaders ?? {}).filter(([name]) => isWireBearerHeader(name)),
      )
    : { ...params.priorHeaders, ...params.freshHeaders }
  const storage = storageStateTokenCandidates(params.freshStorage, new Set([params.targetOrigin]))
  const pick = selectWireTruthCredential({ [params.targetOrigin]: wire }, storage).get(
    params.targetOrigin,
  )
  return pick?.source === 'storage_token' ? pick.token : null
}

/**
 * Login-time: record a wire `Authorization: Bearer` (opaque or JWT) per in-scope origin. Returns the
 * token (any origin) so callers can still scrub it; out-of-scope origins never contribute a credential.
 */
export function observeWireBearer(
  sink: Map<string, Record<string, string>>,
  reqUrl: string,
  headers: HeaderBag,
  inScope: (origin: string) => boolean,
): string | null {
  const token = bearerToken68(headerCI(headers, 'authorization'))
  if (!token || !OPAQUE_TOKEN_RE.test(token)) return null
  const origin = URL.canParse(reqUrl) ? new URL(reqUrl).origin : null
  if (origin && inScope(origin))
    sink.set(origin, { ...sink.get(origin), Authorization: `Bearer ${token}` })
  return token
}

/** Dump `localStorage` + `sessionStorage` of the current page as storage token candidates. */
export async function harvestStorageTokenCandidates(page: {
  url(): string
  evaluate<T>(fn: () => T | Promise<T>): Promise<T>
}): Promise<StorageTokenCandidate[]> {
  const pageUrl = page.url()
  if (!URL.canParse(pageUrl)) return [] // no page origin: storage tokens cannot be bound to any origin
  const entries = await page
    .evaluate(() => {
      const dump: Array<[string, string]> = []
      for (const read of [() => window.localStorage, () => window.sessionStorage]) {
        let store: Storage
        try {
          store = read()
        } catch {
          continue
        }
        for (let i = 0; i < store.length; i += 1) {
          const key = store.key(i)
          const value = key ? store.getItem(key) : null
          if (key && value && value.length <= 65_536) dump.push([key, value])
        }
      }
      return dump
    })
    .catch(() => [] as Array<[string, string]>) // storage blocked on opaque origins: cookie-only login stays valid
  return Array.isArray(entries) ? collectStorageTokenCandidates(pageUrl, entries) : []
}

/**
 * Per-origin login bearers: each origin keeps its own wire-truth credential. `primary` (bearer-only
 * sessions) prefers the target origin's pick, then any wire bearer, then any storage token.
 */
export function selectLoginWireTruthBearers(
  targetOrigin: string,
  wireByOrigin: ReadonlyMap<string, Record<string, string>>,
  storage: readonly StorageTokenCandidate[],
): { primary: string | null; byOrigin: Map<string, string>; storageTokens: string[] } {
  const picks = [...selectWireTruthCredential(Object.fromEntries(wireByOrigin), storage).values()]
  const tokenPicks = picks.flatMap(pick => (pick.source === 'wire_session' ? [] : [pick]))
  const byOrigin = new Map(tokenPicks.map(pick => [pick.origin, pick.token] as const))
  const fallback = tokenPicks.find(pick => pick.source === 'wire_bearer') ?? tokenPicks[0]
  return {
    primary: byOrigin.get(targetOrigin) ?? fallback?.token ?? null,
    byOrigin,
    storageTokens: storage.map(c => c.value),
  }
}

/** Bind each origin's own login bearer to that origin's header bucket (never cross-origin). */
export function bindWireTruthBearers(
  headersByOrigin: Map<string, Record<string, string>>,
  byOrigin: ReadonlyMap<string, string>,
  inScope: (origin: string) => boolean,
): Map<string, Record<string, string>> {
  for (const [origin, token] of byOrigin)
    if (inScope(origin)) bindBearerToOrigin(headersByOrigin, origin, token)
  return headersByOrigin
}
