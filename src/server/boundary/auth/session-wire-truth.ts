/**
 * Wire-truth credential precedence (split from `session-liveness.ts`): per-origin, a wire-observed bearer-class
 * header (opaque OR JWT) > wire cookies / anti-forgery replay > storage tokens, where storage tokens rank
 * access > unknown > `id_token`. A credential observed for one origin never binds to another.
 *
 * Header classes read the one canonical credential vocabulary (`core/http/credential-headers.ts`) by exact lowercase
 * equality; `Authorization` values parse through the one bearer reader (`bearerOf`, `auth-credential-codec.ts`).
 */
import {
  ANTI_FORGERY_HEADER_NAMES,
  CREDENTIAL_HEADERS,
} from '../../core/http/credential-headers.ts'
import { PERSONA_TOKEN_DISCOVERY_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { headerCI } from '../../core/http/header-read.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { indexedDbEntries } from '../custody/indexeddb-records.ts'
import type {
  CredentialUse,
  ObservedCustodyManifest,
  PlaywrightStorageState,
} from '../custody/vault-types.ts'
import {
  bearerOf,
  bindBearerToOrigin,
  decodeJwtClaims,
  isJwtShaped,
} from './auth-credential-codec.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { bearerCredentialValue } from './credential-values.ts'

export { isJwtShaped }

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

export const KIND_RANK: Record<StorageTokenKind, number> = { access: 0, unknown: 1, id: 2 }
const byKindRank = (a: StorageTokenCandidate, b: StorageTokenCandidate) =>
  KIND_RANK[a.kind] - KIND_RANK[b.kind]

/** Claims (`token_use` / `typ`) beat key names; `scope`/`scp` marks access, `nonce` without scope marks ID. */
export function classifyStorageToken(keyPath: string, value: string): StorageTokenKind {
  const claims = isJwtShaped(value) ? decodeJwtClaims(value) : null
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

/** One pending value of a storage entry's breadth-first walk. */
interface StorageNode {
  readonly value: unknown
  readonly keyPath: string
  readonly depth: number
}

/**
 * JWTs under any key, plus opaque values only under an explicit access-token key; best kind first. `storageUrl` is any
 * URL on the storage's origin; candidates are labeled with its `CanonicalOrigin`, and an opaque-origin storage (no
 * tuple origin, e.g. `about:` / `file:`) yields none rather than aliasing every such page onto the shared `"null"`.
 *
 * Each entry is walked breadth-first under its own `PERSONA_TOKEN_DISCOVERY_BUDGET` depth / node bound, so one huge
 * cached document never starves another entry's token; a clipped walk reports `auth.storage_scan.truncated`.
 */
export function collectStorageTokenCandidates(
  storageUrl: string,
  entries: Iterable<readonly [string, unknown]>,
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
  const { maxDepth, maxNodes } = PERSONA_TOKEN_DISCOVERY_BUDGET
  let truncatedEntries = 0
  for (const [entryKey, entryValue] of entries) {
    const queue: StorageNode[] = [{ value: entryValue, keyPath: entryKey, depth: 0 }]
    let nodes = 0
    let truncated = false
    // `queue` grows while it is iterated: children are appended, so shallow nodes are always read first.
    for (const { value, keyPath, depth } of queue) {
      if (value === null || value === undefined) continue
      if (nodes >= maxNodes) {
        truncated = true
        break
      }
      if (depth > maxDepth) {
        truncated = true
        continue
      }
      nodes += 1
      if (Array.isArray(value)) {
        for (const [index, item] of value.entries())
          queue.push({ value: item, keyPath: `${keyPath}[${index}]`, depth: depth + 1 })
      } else if (typeof value === 'object') {
        for (const [key, nested] of Object.entries(value))
          queue.push({ value: nested, keyPath: `${keyPath}.${key}`, depth: depth + 1 })
      } else if (typeof value === 'string') {
        const trimmed = value.trim()
        const opaqueAccess = () =>
          classifyStorageToken(keyPath, '') === 'access' && bearerCredentialValue(trimmed) !== null
        if (isJwtShaped(trimmed) || opaqueAccess()) {
          push(keyPath, trimmed)
        } else if (/^[{["]/.test(trimmed)) {
          let nested: unknown
          try {
            nested = JSON.parse(trimmed)
          } catch {
            continue // a plain string, not JSON
          }
          queue.push({ value: nested, keyPath, depth: depth + 1 })
        }
      }
    }
    if (truncated) truncatedEntries += 1
  }
  if (truncatedEntries > 0) {
    // Counts only: a storage key can itself carry a user identifier.
    console.warn(
      JSON.stringify({
        type: 'auth.storage_scan.truncated',
        ...{ origin, truncatedEntries, maxDepth, maxNodes },
      }),
    )
  }
  return [...out.values()].sort(byKindRank)
}

/**
 * Storage token candidates of the `storageState` origins `inScope` admits, read from `localStorage`, `sessionStorage`
 * and IndexedDB. Each candidate stays labeled with the origin that stored it.
 */
export function storageStateTokenCandidates(
  storageState: PlaywrightStorageState,
  inScope: (origin: string) => boolean,
): StorageTokenCandidate[] {
  return storageState.origins
    .filter(entry => inScope(entry.origin))
    .flatMap(({ origin, localStorage, sessionStorage, indexedDB }) =>
      collectStorageTokenCandidates(origin, [
        ...[...localStorage, ...(sessionStorage ?? [])].map(
          ({ name, value }) => [name, value] as const,
        ),
        ...indexedDbEntries(indexedDB ?? []),
      ]),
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
      const token = bearerOf(bearer[1]) ?? bearer[1].trim()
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
    storageStateTokenCandidates(params.priorStorage, origin => params.origins.has(origin)).map(
      c => c.value,
    ),
  )
  const priorBearer = headerCI(params.priorHeaders, 'authorization')
  const priorFromStorage = Boolean(
    priorBearer && priorStorageTokens.has(bearerOf(priorBearer) ?? ''),
  )
  const wire: Record<string, string> = priorFromStorage
    ? Object.fromEntries(
        Object.entries(params.freshHeaders ?? {}).filter(([name]) => isWireBearerHeader(name)),
      )
    : { ...params.priorHeaders, ...params.freshHeaders }
  const storage = storageStateTokenCandidates(
    params.freshStorage,
    origin => origin === params.targetOrigin,
  )
  const pick = selectWireTruthCredential({ [params.targetOrigin]: wire }, storage).get(
    params.targetOrigin,
  )
  return pick?.source === 'storage_token' ? pick.token : null
}

/** The bearer token a request carried; null for none. */
const wireBearerOf = (headers: HeaderBag): string | null =>
  bearerCredentialValue(bearerOf(headerCI(headers, 'authorization')) ?? '')

/** A request whose headers the page's own script chose: a navigation or an image can carry no token at all. */
const isScripted = ({ resourceType }: CapturedExchange): boolean =>
  resourceType === undefined || resourceType === 'fetch' || resourceType === 'xhr'

/**
 * Where the signed-in page sent its token (`bearers`: every one it had, so a token that changes stays one token) and
 * where it sent its cookies without it. Only what the page did while it had a token for that origin counts, and only what
 * the app did not refuse: before that the page had nothing to send. The last request of a method to a path decides for that
 * method alone: a read open to everyone goes out without the token on a path whose writes need it.
 */
function pageCredentialUses(
  exchanges: readonly CapturedExchange[],
  bearers: ReadonlySet<string>,
): CredentialUse[] {
  const holds = new Set<string>()
  const uses = new Map<string, CredentialUse>()
  for (const exchange of exchanges) {
    const url = URL.parse(exchange.url)
    if (url === null || !isScripted(exchange)) continue
    const { origin, pathname: path } = url
    const { status, requestHeaders } = exchange
    const method = exchange.method.toUpperCase()
    const bearer = wireBearerOf(requestHeaders)
    const sent = bearer !== null && bearers.has(bearer)
    if (sent) holds.add(origin)
    // A write Kovo held back has no answer: it still shows that the page signs such a request.
    const accepted = status === undefined ? sent : status < 400
    if (!holds.has(origin) || !accepted) continue
    const withheld =
      headerCI(requestHeaders, 'authorization') === '' && headerCI(requestHeaders, 'cookie') !== ''
    if (sent || withheld)
      uses.set(`${method} ${origin}${path}`, {
        ...{ origin, method, path },
        place: sent ? 'both' : 'cookie',
      })
  }
  return [...uses.values()]
}

/** `manifest` with what the same capture says of the page's token ({@link pageCredentialUses}). */
export function withCredentialUses(
  manifest: ObservedCustodyManifest,
  exchanges: readonly CapturedExchange[],
  bearers: ReadonlySet<string>,
): ObservedCustodyManifest {
  const credentialUses = pageCredentialUses(exchanges, bearers)
  return credentialUses.length === 0 ? manifest : { ...manifest, credentialUses }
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
  const token = wireBearerOf(headers)
  if (token === null) return null
  const origin = URL.canParse(reqUrl) ? new URL(reqUrl).origin : null
  if (origin && inScope(origin))
    sink.set(origin, { ...sink.get(origin), Authorization: `Bearer ${token}` })
  return token
}

/**
 * Per-origin login bearers: each origin keeps its own wire-truth credential. `primary` (bearer-only
 * sessions) prefers the target origin's pick, then any wire bearer, then any storage token.
 */
export function selectLoginWireTruthBearers(
  targetOrigin: string,
  wireByOrigin: ReadonlyMap<string, Record<string, string>>,
  storage: readonly StorageTokenCandidate[],
): { primary: string | null; byOrigin: Map<string, string> } {
  const picks = [...selectWireTruthCredential(Object.fromEntries(wireByOrigin), storage).values()]
  const tokenPicks = picks.flatMap(pick => (pick.source === 'wire_session' ? [] : [pick]))
  const byOrigin = new Map(tokenPicks.map(pick => [pick.origin, pick.token] as const))
  const fallback = tokenPicks.find(pick => pick.source === 'wire_bearer') ?? tokenPicks[0]
  return {
    primary: byOrigin.get(targetOrigin) ?? fallback?.token ?? null,
    byOrigin,
  }
}

/** Bind each origin's own login bearer to that origin's header bucket (never cross-origin). */
export function bindWireTruthBearers(
  headersByOrigin: Map<string, Record<string, string>>,
  byOrigin: ReadonlyMap<string, string>,
  inScope: (origin: string) => boolean,
): Map<string, Record<string, string>> {
  for (const [origin, token] of byOrigin)
    if (inScope(origin)) bindBearerToOrigin(headersByOrigin, toCanonicalOrigin(origin), token)
  return headersByOrigin
}
