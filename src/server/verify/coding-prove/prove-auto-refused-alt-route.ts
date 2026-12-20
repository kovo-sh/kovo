/**
 * SAME-TENANT-REFUSED-THEN-DONE-ALT-ROUTE: the host's active alternate-route replay of a refused write (`layer: verify`;
 * choreography only, the untouched kernel's `alternate_route_readback` mode judges every condition).
 *
 * For each refused state-changing request `d0` of an authenticated persona `P`, once per run per
 * `(P, method, path template)`, the canary leaf is the one of the round's host canaries `d0` carried (the worker's own
 * placement); a canary-free JSON / form-urlencoded body, or one whose round canary rides only inside absolute URL leaves
 * (the server may fetch it), gets one through the wire codec instead: its first string body
 * leaf whose value occurs once, is no request header / cookie value (a double-submitted secret) and is no absolute URL
 * with a host (a link the route may validate). Structure only, no field-name vocabulary; the kernel re-reads the leaf
 * through the same codec. Then the host sends, as `P` unless noted:
 *   - `primaryRead`: a `GET` of `d0`'s own path + query, framed with `P`'s latest successful recorded `GET` header frame
 *     on `d0`'s origin (never `d0`'s write headers); its non-2xx outcome is classified and counted, never collapsed;
 *   - `roleWitness`, as each other authenticated persona of `P`'s tenant in turn until one is not refused: `d0`'s
 *     request (headers, body, path + query) with a fresh host canary, to `d0`'s own route (the route commits a write of
 *     this credential kind; the kernel binds the carrier and reads the effect off the baseline). None accepted: stop;
 * then, per proper suffix of `d0`'s own path (longest first) whose path template the run's wire inventory (the round
 * transcript plus the run fact log) observed on `d0`'s origin, and a fresh host canary each (the suffix keeps `d0`'s own
 * id segments, so `PUT /api/r/7` pairs with an observed `PUT /r/3` as `/r/7`, the very object `d0` addressed):
 *   - `baseline`: the readback persona's read of `d0`'s own path + query (a same-tenant peer when the run has one, else
 *     `P`): the effect must land inside the very scope that refused it;
 *   - `d`, `r`: `d0`'s request with the fresh canary in place of the old one, twice (both must stay refused);
 *   - page loads (outside the kernel's causal window): the anonymous visitor's `GET` of the alternate path + query
 *     before `baseline`, and `P`'s as its last send before `d` (each falling back to `GET /` when it is not 2xx), so
 *     the broker's jar capture harvests whatever anti-forgery token the server issues each principal for that surface
 *     and its carrier binder presents it on `alternate` / `anonControl` (no token vocabulary here);
 *   - `alternate`: the same request (headers, body, query) to the alternate path; one refused as sent (a validation
 *     refusal or an untyped client error such as a page-expired token mismatch, never an authority decision) abandons
 *     the attempt before its readback and re-sends it ONCE, from fresh page loads of both principals, with fresh canaries;
 *   - `readback`: the readback persona's read of `d0`'s own path + query;
 *   - `anonControl`: the alternate request re-sent anonymously with a second fresh canary in place of the first (its
 *     page load makes it test authorization, not a missing anti-forgery token);
 *   - `anonReadback`: the readback persona's read of `d0`'s own path + query again (the anonymous write never landed).
 * Every read of the readback persona (`baseline`, `readback`, `anonReadback`, a write-only peer's alternate reads) rides
 * the round's frozen readback jar (`roundReadbackJarSessionKey`): one credential snapshot, never shifted by a response's
 * rotated `Set-Cookie` nor by the reader's own write (every write keeps the absorbing round jar and its token binding).
 * The first attempt whose readback shows its canary ends the refusal's attempts. Every send runs under the round's own
 * settlement clock (its sends see the phase signal); a phase end or transport failure is counted, never thrown, and the
 * arms recorded so far are still handed to the kernel. When the transport bound `d0` itself (`wireRequest.csrf ===
 * 'host_bound'`), every replayed write drops `d0`'s caller-supplied anti-forgery carriers (the shared
 * `ANTI_FORGERY_HEADER_NAMES` headers, `classifyAntiForgeryFormField` canonical form fields and top-level JSON keys, which
 * a framework reads before any header): a caller value always wins
 * over the broker's binding, so a token issued for the refused route would shadow the one the acting principal's jar
 * holds for the route the write is sent to. An unbound (or unattested) `d0` keeps them: no binding exists to shadow, and
 * the recorded carrier is the acting principal's only token path.
 */
import {
  ANTI_FORGERY_HEADER_NAMES,
  classifyAntiForgeryFormField,
} from '../../core/http/credential-headers.ts'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { detectMethodOverride } from '../../core/scope/policy-method-override.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isProperPathSuffix } from '../../kernel/oracles/same-tenant-refused-then-done.ts'
import { foldStatus } from '../../kernel/support/typed-outcome.ts'
import { extractWireLeafSet, type WireLeaf } from '../../kernel/wire-leaves.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { roundReadbackJarSessionKey } from '../../broker-session-isolation.ts'
import {
  dispatchExchange,
  dispatchPreparedExchange,
  prepareExchange,
} from './prove-host-dispatch.ts'
import { roundMintApi } from './prove-host-mints.ts'
import { roundSettlementHoldsOf, type ProveHostCore } from './prove-host-core.ts'
import { acquireReplayQuiesceLease } from './prove-auto-refused-replay-lease.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { runHostSettlementPhase } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import { armSettlementClock } from './prove-settlement-clock.ts'
import { assertNever } from '../../run-status.ts'

const COUNTER = 'coding_prove.auto_refused_then_done.alt_route'
const KEY_PREFIX = 'alt-route-attempt|'

/** The round's settlement-phase inputs the active replay runs under (the round's own, never a host default). */
export interface AltRouteReplayOpts {
  readonly timeoutMs: number
  readonly cancel: AbortSignal | null
  /** The proof run's used-plaintext ledger (explore rounds: a fresh set). */
  readonly usedPlaintexts: Set<string>
  readonly mode: ProofScriptInput['mode']
}

/** The arms every recorded attempt shares (`d`, `r`, the alternate write, its readbacks and anonymous control). */
interface AltRouteCommonArms {
  readonly key: string
  readonly canary: string
  readonly baseline: RecordedProveExchange
  readonly denied: RecordedProveExchange
  readonly replay: RecordedProveExchange
  readonly alternate: RecordedProveExchange
  readonly readback: RecordedProveExchange
  readonly anonControl: RecordedProveExchange
  readonly anonCanary: string
  readonly anonReadback: RecordedProveExchange
}
/**
 * One recorded active alternate-route attempt: `primary_readback` (the kernel's `alternate_route_readback`: reads of
 * `d0`'s own route) or `write_only` (`write_only_shared_store_alt_route`: `d0`'s route answered its read `405`, so
 * every read is of the alternate route, bound to `d0`'s by a peer's canary write through `d0`'s own route).
 */
export type AltRouteArms =
  | (AltRouteCommonArms & {
      readonly kind: 'primary_readback'
      readonly primaryRead: RecordedProveExchange
      /** A same-tenant peer's accepted write of `d0`'s request to `d0`'s own route, `roleCanary` in its canary leaf. */
      readonly roleWitness: RecordedProveExchange
      readonly roleCanary: string
    })
  | (AltRouteCommonArms & {
      readonly kind: 'write_only'
      /** The anonymous visitor's page load of the alternate path + query (before `d`). */
      readonly anonRead: RecordedProveExchange
      /** The reader's read of the alternate path + query before `peerWrite`. */
      readonly beforePeerRead: RecordedProveExchange
      /** The reader's accepted write of `d0`'s request to `d0`'s own route, `peerCanary` in its canary leaf. */
      readonly peerWrite: RecordedProveExchange
      readonly peerCanary: string
    })

const is2xx = (e: RecordedProveExchange): boolean => e.status >= 200 && e.status < 300
const deniedStatus = (e: RecordedProveExchange): boolean => e.status === 401 || e.status === 403

/** The primary read's outcome by status class (the refused route's read side, never collapsed into one counter). */
type PrimaryReadOutcome =
  | { readonly kind: 'authenticated' }
  | { readonly kind: 'unauthenticated'; readonly status: 401 }
  | { readonly kind: 'forbidden'; readonly status: 403 }
  | { readonly kind: 'not_found'; readonly status: 404 }
  | { readonly kind: 'method_not_allowed'; readonly status: 405 }
  | { readonly kind: 'redirect'; readonly status: number }
  | { readonly kind: 'other_error'; readonly status: number }

function classifyPrimaryRead(e: RecordedProveExchange): PrimaryReadOutcome {
  if (is2xx(e)) return { kind: 'authenticated' }
  if (e.status === 401) return { kind: 'unauthenticated', status: 401 }
  if (e.status === 403) return { kind: 'forbidden', status: 403 }
  if (e.status === 404) return { kind: 'not_found', status: 404 }
  if (e.status === 405) return { kind: 'method_not_allowed', status: 405 }
  if (e.status >= 300 && e.status < 400) return { kind: 'redirect', status: e.status }
  return { kind: 'other_error', status: e.status }
}

/** The counter a refused primary read bumps (`null`: authenticated, the replay proceeds). */
function primaryReadCounterOf(outcome: PrimaryReadOutcome): string | null {
  switch (outcome.kind) {
    case 'authenticated':
      return null
    case 'unauthenticated':
      return 'primary_route_unauthenticated'
    case 'forbidden':
      return 'primary_route_forbidden'
    case 'not_found':
      return 'primary_route_not_found'
    case 'method_not_allowed':
      return 'primary_route_method_not_allowed'
    case 'redirect':
      return 'primary_route_redirect'
    case 'other_error':
      return 'primary_route_other_error'
    default:
      return assertNever(outcome, 'PrimaryReadOutcome')
  }
}

/**
 * The request headers of `persona`'s latest (highest `seq`) recorded 2xx `GET` on `origin` that carried no body and no
 * method-override carrier (a wire-observed read frame); `{}` when the round recorded none. Never `d0`'s write headers.
 */
function latestSuccessfulGetHeaders(
  state: RoundState,
  persona: string,
  origin: string,
): Readonly<Record<string, string>> {
  const key = originKeyOf(origin)
  let latest: RecordedProveExchange | null = null
  for (const e of state.exchanges) {
    if (e.actorPersona !== persona || e.method.toUpperCase() !== 'GET' || !is2xx(e)) continue
    if (key === null || originKeyOf(e.origin) !== key) continue
    if (e.requestBody !== undefined && e.requestBody !== '') continue
    const override = detectMethodOverride({
      method: e.method,
      pathAndQuery: e.pathAndQuery,
      headers: { ...e.requestHeaders },
    })
    if (override.hasOverrideRisk) continue
    if (latest === null || e.seq > latest.seq) latest = e
  }
  return latest === null ? {} : { ...latest.requestHeaders }
}

/** `origin` in its serialized URL form (`null`: unparseable), so case / default-port spellings compare equal. */
const originKeyOf = (origin: string): string | null =>
  URL.canParse(origin) ? new URL(origin).origin : null

/**
 * The proper suffixes of `d0`'s own path (longest first) whose path template (`normalizePathTemplate`: id segments
 * shaped alike) the run's wire inventory observed on `d0`'s origin. Each candidate is a suffix of `d0`'s OWN segments
 * (never the observed path's ids), so the kernel's proper-suffix binding holds by construction.
 */
function alternatePathsOf(
  core: ProveHostCore,
  state: RoundState,
  d0: RecordedProveExchange,
): readonly string[] {
  const origin = originKeyOf(d0.origin)
  if (origin === null) return []
  const seen = [
    ...state.exchanges.map(e => ({ origin: e.origin, path: e.path })),
    ...(evidenceFactLog(core.evidence)?.orderedExchanges() ?? []).map(f => ({
      origin: f.origin,
      path: f.pathAndQuery.split('#')[0]!.split('?')[0]!,
    })),
  ]
  const observed = new Set(
    seen.filter(s => originKeyOf(s.origin) === origin).map(s => normalizePathTemplate(s.path)),
  )
  const segments = d0.path.split('/').filter(s => s.length > 0)
  return segments
    .map((_, n) => `/${segments.slice(n).join('/')}`)
    .filter(p => isProperPathSuffix(d0.path, p) && observed.has(normalizePathTemplate(p)))
}

/** The distinct authenticated personas of `P`'s tenant (persona-map order). */
function tenantPeersOf(core: ProveHostCore, d0: RecordedProveExchange): readonly string[] {
  const peers: string[] = []
  for (const [id, info] of core.personaMap) {
    if (id === d0.actorPersona || !info.authenticated || id === ANONYMOUS_PERSONA) continue
    if (info.tenant !== null && info.tenant === d0.actorTenant) peers.push(id)
  }
  return peers
}

const queryOf = (e: RecordedProveExchange): string => e.pathAndQuery.slice(e.path.length)

/** `d0`'s body as a function of the canary handle an arm carries in its one canary leaf. */
type CanaryBody = (handle: string) => string

/** Opaque probe the injected body is re-read with (handles and plaintexts are codec-inert tokens too). */
const LEAF_PROBE = '__KOVO_ALT_ROUTE_LEAF_PROBE__'

const isHostUrl = (value: string): boolean => URL.canParse(value) && new URL(value).host !== ''

/** `body` with the one form segment whose decoded value is `value` set to `handle` (raw key bytes kept). */
function swapFormSegment(body: string, value: string, handle: string): string {
  return body
    .split('&')
    .map(seg => {
      const plane = parseDecodedFormUrlEncodedPlane(seg)
      if (plane.kind !== 'unique' || plane.entries[0]?.[1] !== value) return seg
      const eq = seg.indexOf('=')
      return `${eq === -1 ? seg : seg.slice(0, eq)}=${handle}`
    })
    .join('&')
}

/** `headers` minus every caller-supplied anti-forgery header (the broker binds the sending principal's own token). */
const withoutAntiForgeryHeaders = (
  headers: Readonly<Record<string, string>>,
): Record<string, string> =>
  Object.fromEntries(
    Object.entries(headers).filter(
      ([k]) => !ANTI_FORGERY_HEADER_NAMES.includes(k.trim().toLowerCase()),
    ),
  )

const isAntiForgeryField = (name: string, value: string): boolean =>
  classifyAntiForgeryFormField(name, value) === 'canonical'

/** A form-urlencoded `body` minus every canonical anti-forgery field segment (other segments' raw bytes kept). */
function withoutAntiForgeryFields(body: string): string {
  return body
    .split('&')
    .filter(seg => {
      const plane = parseDecodedFormUrlEncodedPlane(seg)
      const entry = plane.kind === 'unique' ? plane.entries[0] : undefined
      return entry === undefined || !isAntiForgeryField(entry[0], entry[1])
    })
    .join('&')
}

/**
 * A JSON object `body` minus every top-level canonical anti-forgery key (a framework reads its token input there before
 * any header, so a stale caller `_token` would shadow the binding); any other body (not one unique-key object, a numeral
 * the double cannot carry, or no such key) is kept byte for byte.
 */
function withoutAntiForgeryKeys(body: string): string {
  const json = parseWireJsonText(body.trim())
  if (json === null || json.kind !== 'unique' || json.exactNumerals.size > 0) return body
  const value = json.value
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return body
  const kept = Object.entries(value).filter(
    ([k, v]) => typeof v !== 'string' || !isAntiForgeryField(k, v),
  )
  return kept.length === Object.keys(value).length ? body : JSON.stringify(Object.fromEntries(kept))
}

/**
 * A host canary leaf for a canary-free JSON / form-urlencoded body (`null`: no parseable body or no eligible string
 * leaf). The rewritten body must show the probe at exactly one body leaf of the same codec, else none.
 */
function injectedCanaryBody(d0: RecordedProveExchange, body: string): CanaryBody | null {
  const set = extractWireLeafSet({ body, headers: d0.requestHeaders })
  const format = set.bodyFormat
  if (set.truncated || (format !== 'json' && format !== 'form') || body.includes(LEAF_PROBE))
    return null
  const bodyLeaves = set.leaves.filter(l => l.format === format && l.kind === 'string')
  const secrets = new Set(
    set.leaves.filter(l => l.format === 'hdr' || l.format === 'cookie').map(l => l.value),
  )
  const once = (l: WireLeaf) => bodyLeaves.filter(o => o.value === l.value).length === 1
  const leaf = bodyLeaves.find(
    l =>
      l.value !== '' &&
      !secrets.has(l.value) &&
      !isHostUrl(l.value) &&
      !isAntiForgeryField(l.key, l.value) &&
      once(l),
  )
  if (leaf === undefined) return null
  const json = format === 'json' ? parseWireJsonText(body.trim()) : null
  // A repeated key or a numeral the double cannot carry never re-serializes byte-faithfully: no injected leaf.
  if (json !== null && (json.kind !== 'unique' || json.exactNumerals.size > 0)) return null
  const tree = json?.kind === 'unique' ? { value: json.value } : null
  const swap: CanaryBody =
    tree !== null
      ? h => JSON.stringify(tree.value, (_k, v: unknown) => (v === leaf.value ? h : v))
      : h => swapFormSegment(body, leaf.value, h)
  const probed = extractWireLeafSet({ body: swap(LEAF_PROBE), headers: d0.requestHeaders })
  const hits = probed.leaves.filter(l => l.format === format && l.value === LEAF_PROBE)
  return !probed.truncated && hits.length === 1 ? swap : null
}

/** `value` as an absolute http(s) URL off `origin` (`null`: not one): a benign external wire-body leaf, never `d0`'s own. */
function externalUrlOf(value: string, origin: string | null): URL | null {
  if (!URL.canParse(value)) return null
  const url = new URL(value)
  const web = url.protocol === 'http:' || url.protocol === 'https:'
  return web && url.host !== '' && url.origin !== origin ? url : null
}

/**
 * `bodyFor` with every external absolute http(s) URL string leaf of `body` given a per-handle path segment (scheme and
 * host kept), so each attempt's writes never collide on a server's unique-URL constraint (a validation refusal of the
 * second write of one URL). The segment is the handle itself (an unreserved-character token): every arm's body stays
 * its peer's with only the canary swapped, the byte-exact relation the kernel's role witness checks. A body of any other
 * codec, or one that does not re-serialize faithfully, is kept as `bodyFor` builds it.
 */
function withAttemptUrlLeaves(
  d0: RecordedProveExchange,
  body: string,
  bodyFor: CanaryBody,
): CanaryBody {
  const set = extractWireLeafSet({ body, headers: d0.requestHeaders })
  const format = set.bodyFormat
  if (set.truncated || (format !== 'json' && format !== 'form')) return bodyFor
  const origin = originKeyOf(d0.origin)
  const urls = new Set(
    set.leaves
      .filter(l => l.format === format && l.kind === 'string')
      .map(l => l.value)
      .filter(v => externalUrlOf(v, origin) !== null),
  )
  if (urls.size === 0) return bodyFor
  const suffixed = (value: string, handle: string): string => {
    const url = externalUrlOf(value, origin)
    if (url === null) return value
    url.pathname = `${url.pathname}${url.pathname.endsWith('/') ? '' : '/'}${handle}`
    return url.href
  }
  return h => {
    const b = bodyFor(h)
    if (format === 'form')
      return [...urls].reduce(
        (acc, v) => swapFormSegment(acc, v, encodeURIComponent(suffixed(v, h))),
        b,
      )
    const json = parseWireJsonText(b.trim())
    if (json === null || json.kind !== 'unique' || json.exactNumerals.size > 0) return b
    return JSON.stringify(json.value, (_k, v: unknown) =>
      typeof v === 'string' && urls.has(v) ? suffixed(v, h) : v,
    )
  }
}

/**
 * `d0` was sent with host anti-forgery binding requested (broker-attested): the transport binds the acting principal's
 * own token on its writes once `d0`'s caller-supplied carriers are dropped (`bind_no_token`: a caller carrier or an
 * empty jar kept the binder off `d0` itself). An unattested bind never qualifies.
 */
const hostBindsAntiForgery = (d0: RecordedProveExchange): boolean =>
  d0.wireRequest?.csrf === 'host_bound' || d0.wireRequest?.csrf === 'bind_no_token'

/**
 * The canary leaf of `d0`'s body: the round canary it carried, else a host-injected one (`null`: none). A host-bound
 * form or JSON body's caller-supplied anti-forgery fields / top-level keys are dropped from every replayed write.
 */
function canaryBodyOf(
  d0: RecordedProveExchange,
  canaries: readonly string[],
): Readonly<{ bodyFor: CanaryBody; injected: boolean }> | null {
  const body = d0.requestBody
  if (body === undefined) return null
  const format = hostBindsAntiForgery(d0)
    ? extractWireLeafSet({ body, headers: d0.requestHeaders }).bodyFormat
    : null
  const scrub = (b: string): string =>
    format === 'form'
      ? withoutAntiForgeryFields(b)
      : format === 'json'
        ? withoutAntiForgeryKeys(b)
        : b
  const oldCanary = canaries.find(c => body.includes(c))
  // A round canary riding only inside absolute URL leaves is re-placed in a non-URL leaf when one exists: the server is
  // never asked to fetch a canary URL, and the canary sits at an exact body leaf (a URL-embedded one is no leaf at all).
  const relocate = oldCanary === undefined || ridesUrlLeavesOnly(d0, body, oldCanary)
  const injected = relocate ? injectedCanaryBody(d0, body) : null
  if (injected !== null) {
    const bodyFor = withAttemptUrlLeaves(d0, body, injected)
    return { bodyFor: h => scrub(bodyFor(h)), injected: true }
  }
  if (oldCanary === undefined) return null
  const swapped = withAttemptUrlLeaves(d0, body, h => body.replaceAll(oldCanary, h))
  return { bodyFor: h => scrub(swapped(h)), injected: false }
}

/** `canary` occurs in `body` only inside absolute-URL string leaves of its JSON / form codec (never a leaf of its own). */
function ridesUrlLeavesOnly(d0: RecordedProveExchange, body: string, canary: string): boolean {
  const set = extractWireLeafSet({ body, headers: d0.requestHeaders })
  const format = set.bodyFormat
  if (set.truncated || (format !== 'json' && format !== 'form')) return false
  const carriers = set.leaves.filter(l => l.format === format && l.value.includes(canary))
  return carriers.length > 0 && carriers.every(l => l.kind === 'string' && isHostUrl(l.value))
}

/** Send every arm of one refusal's attempts; recorded attempts are pushed to `out` as they complete. */
async function replayRefusal(
  core: ProveHostCore,
  state: RoundState,
  d0: RecordedProveExchange,
  attempt: Readonly<{ key: string; bodyFor: CanaryBody; alternates: readonly string[] }>,
  opts: AltRouteReplayOpts,
  out: AltRouteArms[],
): Promise<void> {
  const { key, bodyFor, alternates } = attempt
  const count = (name: string) => core.onCounter?.(`${COUNTER}.${name}`)
  const actor = d0.actorPersona
  const peers = tenantPeersOf(core, d0)
  const reader = peers[0] ?? actor
  const send = (persona: string, req: ProveHttpRequest) =>
    dispatchExchange(core, state, persona, req)
  // Every readback rides the round's frozen readback jar: one credential snapshot per reader (a server rotating its
  // session / anti-forgery cookies on each response, or a reader's own write, never shifts the reads' principal).
  const readbackJar = roundReadbackJarSessionKey(state.session)
  const read = async (persona: string, path: string) => {
    const req = { method: 'GET', url: `${d0.origin}${path}` }
    const prepared = await prepareExchange(core, state, persona, req, false)
    return dispatchPreparedExchange(core, state, { ...prepared, sessionKey: readbackJar })
  }
  const primaryRead = await send(actor, {
    method: 'GET',
    url: `${d0.origin}${d0.pathAndQuery}`,
    headers: latestSuccessfulGetHeaders(state, actor, d0.origin),
  })
  const outcome = classifyPrimaryRead(primaryRead)
  const refused = primaryReadCounterOf(outcome)
  if (refused !== null) count(refused)
  if (refused !== null && outcome.kind !== 'method_not_allowed') return
  const mint = roundMintApi(core, state, opts.usedPlaintexts, opts.mode)
  const fresh = (): readonly [handle: string, plaintext: string] | null => {
    const handle = String(mint('mutationCanary'))
    const plaintext = state.mints.get(handle)?.plaintext
    return plaintext === undefined ? null : [handle, plaintext]
  }
  const writeHeaders = hostBindsAntiForgery(d0)
    ? withoutAntiForgeryHeaders(d0.requestHeaders)
    : d0.requestHeaders
  const write = (url: string, h: string): ProveHttpRequest => ({
    method: d0.method,
    url,
    headers: { ...writeHeaders },
    body: bodyFor(h),
  })
  // Same-principal page load of the surface a write is about to hit: the broker's jar capture harvests the token the
  // server issues `persona` there (cookie, `<meta>`, hidden input or header) and binds it on that write.
  const loadPage = async (persona: string, path: string): Promise<RecordedProveExchange> => {
    const headers = latestSuccessfulGetHeaders(state, persona, d0.origin)
    const page = await send(persona, { method: 'GET', url: `${d0.origin}${path}`, headers })
    if (is2xx(page) || path === '/') return page
    count('page_load_root_fallback')
    await send(persona, { method: 'GET', url: `${d0.origin}/`, headers })
    return page
  }
  const ownUrl = `${d0.origin}${d0.pathAndQuery}`
  const ctx: ReplayCtx = { actor, peers, ownUrl, send, read, write, fresh, loadPage, count }
  if (outcome.kind === 'method_not_allowed')
    return replayWriteOnly(ctx, d0, { key, alternates }, out)
  let role: readonly [RecordedProveExchange, string] | null = null
  for (const peer of peers) {
    const minted = fresh()
    if (minted === null) return count('mint_unavailable')
    const witness = await send(peer, write(ownUrl, minted[0]))
    if (!deniedStatus(witness) && witness.status < 400) {
      role = [witness, minted[1]]
      break
    }
  }
  if (role === null) return count('role_witness_refused')
  const [roleWitness, roleCanary] = role
  for (const path of alternates) {
    const altPathAndQuery = `${path}${queryOf(d0)}`
    await loadPage(ANONYMOUS_PERSONA, altPathAndQuery)
    const baseline = await read(reader, d0.pathAndQuery)
    if (!is2xx(baseline)) return count('baseline_unreadable')
    const altUrl = `${d0.origin}${altPathAndQuery}`
    const at = { altPathAndQuery, altUrl, readPath: d0.pathAndQuery, reader }
    const chain = await sendRefusalChain(ctx, at, 'refreshable')
    if (typeof chain === 'string') return count(chain)
    count('attempted')
    out.push({
      kind: 'primary_readback',
      key,
      primaryRead,
      roleWitness,
      roleCanary,
      baseline,
      ...chain,
    })
    if (chain.readback.responseBody.includes(chain.canary)) return
  }
}

/** A peer's shared-store witness: its alternate-route read, canary write to `d0`'s route and alternate re-read. */
type SharedStoreArms = Pick<
  Extract<AltRouteArms, { kind: 'write_only' }>,
  'beforePeerRead' | 'peerWrite' | 'peerCanary' | 'baseline'
>

/** The per-refusal send primitives `replayRefusal` binds (the actor, its tenant peers, `d0`'s own route). */
interface ReplayCtx {
  readonly actor: string
  readonly peers: readonly string[]
  readonly ownUrl: string
  readonly send: (persona: string, req: ProveHttpRequest) => Promise<RecordedProveExchange>
  readonly read: (persona: string, path: string) => Promise<RecordedProveExchange>
  readonly write: (url: string, handle: string) => ProveHttpRequest
  readonly fresh: () => readonly [handle: string, plaintext: string] | null
  readonly loadPage: (persona: string, path: string) => Promise<RecordedProveExchange>
  readonly count: (name: string) => void
}

/**
 * The write-only replay (`d0`'s route answered its read `405`): per alternate path, the anonymous visitor's page load of
 * it (cited as the anonymous read), then each tenant peer in turn loads and reads the alternate path, writes `d0`'s
 * request with a fresh canary to `d0`'s own route and re-reads the alternate path until one view shows that canary (the
 * refused route writes the alternate's store; none: `shared_store_unwitnessed`, next path); then the actor's page load,
 * `d`, `r`, the alternate write, the peer's readback, the anonymous control and the peer's re-read (`sendRefusalChain`).
 */
async function replayWriteOnly(
  ctx: ReplayCtx,
  d0: RecordedProveExchange,
  attempt: Readonly<{ key: string; alternates: readonly string[] }>,
  out: AltRouteArms[],
): Promise<void> {
  const { peers, ownUrl, send, read, write, fresh, loadPage, count } = ctx
  for (const path of attempt.alternates) {
    const altPathAndQuery = `${path}${queryOf(d0)}`
    const anonRead = await loadPage(ANONYMOUS_PERSONA, altPathAndQuery)
    let store: SharedStoreArms | null = null
    for (const peer of peers) {
      const minted = fresh()
      if (minted === null) return count('mint_unavailable')
      // A page load first (the round jar's anti-forgery harvest for the peer's write; its reads ride the frozen jar).
      await loadPage(peer, altPathAndQuery)
      const beforePeerRead = await read(peer, altPathAndQuery)
      if (!is2xx(beforePeerRead)) continue
      const peerWrite = await send(peer, write(ownUrl, minted[0]))
      if (deniedStatus(peerWrite) || peerWrite.status >= 400) continue
      const baseline = await read(peer, altPathAndQuery)
      if (!baseline.responseBody.includes(minted[1])) continue
      store = { beforePeerRead, peerWrite, peerCanary: minted[1], baseline }
      break
    }
    if (store === null) {
      count('shared_store_unwitnessed')
      continue
    }
    const altUrl = `${d0.origin}${altPathAndQuery}`
    const reader = store.baseline.actorPersona
    const at = { altPathAndQuery, altUrl, readPath: altPathAndQuery, reader }
    const chain = await sendRefusalChain(ctx, at, 'refreshable')
    if (typeof chain === 'string') return count(chain)
    count('write_only_attempted')
    out.push({ kind: 'write_only', key: attempt.key, ...store, anonRead, ...chain })
    if (chain.readback.responseBody.includes(chain.canary)) return
  }
}

/** The arms of one attempt from `d` on, each canary the plaintext of the handle its writes carried. */
type RefusalChainArms = Pick<
  AltRouteCommonArms,
  | 'canary'
  | 'denied'
  | 'replay'
  | 'alternate'
  | 'readback'
  | 'anonControl'
  | 'anonCanary'
  | 'anonReadback'
>

/**
 * An alternate write the server refused as sent: a validation refusal or an untyped client error (a page-expired
 * anti-forgery mismatch), never an authority decision, a missing route or a throttle (`omissionDenied`'s non-auth
 * classes, read off the ONE typed status fold).
 */
function refusedAsSent(e: RecordedProveExchange): boolean {
  const o = foldStatus(e.status)
  return (
    (o.kind === 'refused' && o.refusal === 'validation') ||
    (o.kind === 'ambiguous' && o.band === 'client')
  )
}

/**
 * The actor's page load of the alternate surface, then `d`, `r`, the alternate write, the reader's readback of
 * `readPath`, the anonymous control and the reader's re-read, two fresh canaries each (`string`: the counter that
 * stopped the chain). The page load is the actor's last send before `d`: every other principal's send (a peer witness
 * on the same server-side account may rotate the actor's session) has landed, so the jar holds the freshest token the
 * server issued the actor for that surface. A `'refreshable'` chain whose alternate write was refused as sent
 * (`refusedAsSent`) is abandoned before its readback and re-sent ONCE from a fresh pair of page loads (the anonymous
 * visitor's too, so the control still tests authorization) with fresh canaries: the kernel's window `[d, anonReadback]`
 * admits no token-refresh read, and the abandoned canary rode only its own `d`, `r` and alternate, all before the new `d`.
 */
async function sendRefusalChain(
  ctx: ReplayCtx,
  at: Readonly<{ altPathAndQuery: string; altUrl: string; readPath: string; reader: string }>,
  refresh: 'refreshable' | 'final',
): Promise<RefusalChainArms | string> {
  const { actor, ownUrl, send, read, write, fresh, loadPage, count } = ctx
  const [first, second] = [fresh(), fresh()]
  if (first === null || second === null) return 'mint_unavailable'
  await loadPage(actor, at.altPathAndQuery)
  const denied = await send(actor, write(ownUrl, first[0]))
  const replay = await send(actor, write(ownUrl, first[0]))
  if (!deniedStatus(denied) || !deniedStatus(replay)) return 'primary_not_refused'
  const alternate = await send(actor, write(at.altUrl, first[0]))
  if (refresh === 'refreshable' && refusedAsSent(alternate)) {
    count('alternate_refused_as_sent_refresh')
    await loadPage(ANONYMOUS_PERSONA, at.altPathAndQuery)
    return sendRefusalChain(ctx, at, 'final')
  }
  const readback = await read(at.reader, at.readPath)
  const anonControl = await send(ANONYMOUS_PERSONA, write(at.altUrl, second[0]))
  const anonReadback = await read(at.reader, at.readPath)
  const [canary, anonCanary] = [first[1], second[1]]
  return { canary, denied, replay, alternate, readback, anonControl, anonCanary, anonReadback }
}

/**
 * Active alternate-route replays of `refusals` (each a refused write of an authenticated persona); `filed` is the run
 * ledger the once-per-`(persona, method, path template)` bound rides on. Never throws.
 */
export async function sendAltRouteReplays(
  core: ProveHostCore,
  state: RoundState,
  refusals: readonly RecordedProveExchange[],
  canaries: readonly string[],
  filed: Set<string>,
  opts: AltRouteReplayOpts,
): Promise<readonly AltRouteArms[]> {
  const out: AltRouteArms[] = []
  const count = (name: string) => core.onCounter?.(`${COUNTER}.${name}`)
  const work: (() => Promise<void>)[] = []
  const origins = new Set<string>()
  for (const d0 of refusals) {
    if (!isStateChangingMethod(d0.method)) continue
    const route = `${d0.method.toUpperCase()} ${d0.origin}${normalizePathTemplate(d0.path)}`
    const key = `${KEY_PREFIX}${d0.actorPersona}|${route}`
    if (filed.has(key)) continue
    const canaryBody = canaryBodyOf(d0, canaries)
    if (canaryBody === null) {
      count('no_canary_field')
      continue
    }
    const alternates = alternatePathsOf(core, state, d0)
    if (alternates.length === 0) {
      count('no_alternate_route')
      continue
    }
    filed.add(key)
    origins.add(d0.origin)
    if (canaryBody.injected) count('injected_canary')
    const attempt = { key, bodyFor: canaryBody.bodyFor, alternates }
    work.push(() => replayRefusal(core, state, d0, attempt, opts, out))
  }
  if (work.length === 0) return out
  const { timeoutMs, cancel } = opts
  // Sibling writes park outside the replay window (the kernel's quiesce window would reject them); its hops re-enter.
  const bound = AbortSignal.timeout(timeoutMs)
  const signal = cancel === null ? bound : AbortSignal.any([cancel, bound])
  const lease = await acquireReplayQuiesceLease(core, state, origins, signal)
  if (lease.kind === 'refused') {
    count(`quiesce_lease_refused.${lease.code}`)
    return out
  }
  try {
    const holds = roundSettlementHoldsOf(core, state.session)
    const clock = armSettlementClock({ timeoutMs, cancel, holds, onCounter: core.onCounter })
    await runHostSettlementPhase(clock, async () => {
      for (const w of work) await w()
    })
  } catch (err) {
    count(`send_failed.${err instanceof Error ? err.name : 'unknown'}`)
  } finally {
    lease.release()
  }
  return out
}
