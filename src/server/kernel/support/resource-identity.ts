import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'
import { ANTI_FORGERY_HEADER_NAMES } from '../../core/http/credential-headers.ts'
import { credentialHeaderEntries, repeatsHeaderName } from './request-credentials.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'

/**
 * BH32-CONSERVED-BALANCE-QUERY-BINDING: exact object identity of a request target for kernel "same resource" binding.
 *
 * - Path: byte-exact (case kept, no slash folding); only the fragment is dropped.
 * - Query, canonical form: ONLY when every `&` pair has a plain raw key (`[A-Za-z0-9_-]`), no raw `;` or `+`
 *   (form vs RFC 3986 decoders disagree), only well-formed `%XX` escapes, and a lossless decoded value. Pairs are
 *   stably sorted by alias-folded key (lowercase, `_`/`-` dropped: case/camel/snake/kebab binders merge those), so
 *   distinct parameters may reorder while duplicate / alias keys keep their value order; `k` / `k=` differ.
 * - Query, otherwise: compared verbatim (no decoding, no reordering), because parsers disagree on aliases (`k[]`,
 *   leading `[`/space, `.`→`_`), `;` separators, and lossy escapes.
 *
 * Fails closed: any ambiguity keeps two targets distinct.
 */
const PLAIN_PAIR_RE = /^[A-Za-z0-9_-]+(?:=(?:[^;%+]|%[0-9A-Fa-f]{2})*)?$/

export function exactResourceKey(step: {
  readonly route?: string
  readonly pathAndQuery?: string
}): string {
  const raw = (step.pathAndQuery ?? step.route ?? '').split('#')[0]!
  const qi = raw.indexOf('?')
  const query = qi >= 0 ? raw.slice(qi + 1) : ''
  const path = (step.route ?? raw).split(/[?#]/)[0]!
  const segments = query.split('&')
  const pairs = segments.every(s => PLAIN_PAIR_RE.test(s)) ? segments.map(decodePair) : null
  if (!pairs || pairs.some(p => p.join('').includes('\uFFFD'))) return JSON.stringify([path, query])
  pairs.sort((a, b) => compare(fold(a[0]!), fold(b[0]!)))
  return JSON.stringify([path, pairs])
}

function decodePair(segment: string): string[] {
  const eq = segment.indexOf('=')
  if (eq < 0) return [segment]
  return [segment.slice(0, eq), new URLSearchParams(`v=${segment.slice(eq + 1)}`).get('v')!]
}

function fold(key: string): string {
  return key.toLowerCase().replace(/[_-]/g, '')
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}

/**
 * BH63-CONSERVED-BALANCE-READBACK-REQUEST-BINDING: exact identity of a readback request for kernel "same balance"
 * binding. On shared-path transports (GraphQL, JSON-RPC, body-dispatched endpoints) the object read lives in the
 * body, so the key is method + `exactResourceKey` + actor + the raw request body bytes recovered from the host carrier
 * by `parseBody` (the host carrier inverse). The actor is its label plus its recorded credential custody
 * (`credentialCustodyKey`). Bodies are never decoded (no JSON duplicate-key, number-precision or key-order aliases). Fails closed: a recorded body whose raw bytes cannot be recovered unambiguously keys to its own
 * `exchangeId` (unique per receipt; never the unchecked `step.id`), so it never matches another readback. With no
 * recorded headers, a `{}` second carrier line is either an empty header block or the first body line, so that carrier
 * never binds; a carrier holding unrecoverable body bytes never keys as bodyless (R3-05).
 */
export function exactReadKey(
  entry: {
    readonly exchangeId: string
    readonly carrierText?: string
    readonly wireCredentialProvenance?: Readonly<
      Pick<WireCredentialProvenance, 'headerNames' | 'vaultHeaderNames' | 'callerAuthHeaderNames'>
    >
    readonly step: {
      readonly method: string
      readonly route?: string
      readonly pathAndQuery?: string
      readonly actor: { readonly handle?: string | null }
      readonly requestJson?: unknown
      readonly requestBody?: string
      readonly requestHeaders?: Readonly<Record<string, string>> | null
      readonly body?: string
    }
  },
  parseBody: (
    carrier: string | undefined,
    headers: Readonly<Record<string, string>> | null | undefined,
    response: string | null,
  ) => string | null,
): string {
  const { step, carrierText } = entry
  const lines = carrierText?.split('\n') ?? []
  const headerless = Object.keys(step.requestHeaders ?? {}).length === 0
  const ambiguous = headerless && lines[1] === '{}' && lines.length > 2
  const raw = ambiguous ? null : parseBody(carrierText, step.requestHeaders, step.body ?? null)
  // R3-05: bodyless only when the carrier holds no body region (request line, optionally the exact header block).
  const rest = lines.slice(1).join('\n')
  const headerLines = Object.entries(step.requestHeaders ?? {}).map(([k, v]) => `${k}: ${v}`)
  const noCarrierBody =
    lines.length <= 1 ||
    (!headerless &&
      (rest === JSON.stringify(step.requestHeaders) || rest === headerLines.join('\n')))
  // C60: the recorded step body as seal custody reads transcript entries (`stepRequestBody`: raw text first, a pre-parsed
  // record only when no raw text was kept, an unserializable or past-2^53 record `null`); bodyless only when it is empty.
  const bodyless = !ambiguous && noCarrierBody && stepRequestBody({ step }) === ''
  const body = raw ?? (bodyless ? '' : null)
  if (body === null) return JSON.stringify(['unbound', entry.exchangeId])
  // QA-03AAD72E4: the actor is its (case-folded) label AND its recorded credential custody (including broker-attested
  // custom auth headers when present), so two unlabeled actors never alias as one `''` reader and a label never stands
  // in for another session's credential.
  const wp = entry.wireCredentialProvenance
  const custody = credentialCustodyKey(
    step,
    wp ? [...wp.vaultHeaderNames, ...wp.callerAuthHeaderNames, ...wp.headerNames] : [],
  )
  if (custody === null) return JSON.stringify(['unbound_actor', entry.exchangeId])
  const label = (step.actor.handle ?? '').trim().toLowerCase()
  const actor =
    label === '' && custody === '[]' ? ['anonymous_wire'] : ['principal', label, custody]
  return JSON.stringify([
    step.method.toUpperCase(),
    exactResourceKey(step),
    actor,
    body,
    requestHeaderKey(step.requestHeaders),
  ])
}

/**
 * QA-B5CBADA71 n4 / QA-A51AED10E n3: every request header the step presented, as a sorted `[name, value]` multiset
 * (names lowercased, values trimmed), except the canonical per-request anti-forgery nonces. Selector polarity is
 * inverted: binding only a listed selector vocabulary (`x-account-id`, ...) let an unlisted account selector header
 * (one persona reading two wallets on one path) alias two balances. Any header difference keeps two reads apart (fail
 * closed); credential headers ride `credentialCustodyKey` too, and a repeated name already unbinds the actor.
 */
function requestHeaderKey(
  headers: Readonly<Record<string, string>> | null | undefined,
  omit: readonly string[] = [],
): string[][] {
  return Object.entries(headers ?? {})
    .map(([k, v]) => [k.trim().toLowerCase(), String(v).trim()])
    .filter(([k]) => !ANTI_FORGERY_HEADER_NAMES.includes(k!) && !omit.includes(k!))
    .sort(([a, x], [b, y]) => compare(a!, b!) || compare(x!, y!))
}

/**
 * QA-5F6F7F95E n7: the {@link requestHeaderKey} identity of one request for callers that bind credentials through their
 * own slot: `omit` (lowercase names) drops those headers. `null` when the raw record repeats a name (no single reading).
 */
export function requestHeaderIdentity(
  step: Parameters<typeof repeatsHeaderName>[0],
  omit: readonly string[],
): string | null {
  if (repeatsHeaderName(step)) return null
  return JSON.stringify(requestHeaderKey(step.requestHeaders, omit))
}

/**
 * QA-03AAD72E4: canonical credential custody of one request, the sorted `[name, value]` multiset of the non-empty
 * principal-credential request headers it presented (`'[]'` = none recorded), names lowercased and values trimmed.
 * `null` when the raw header record repeats a name (a folded plane has no single reading): never one custody.
 */
export function credentialCustodyKey(
  step: Parameters<typeof repeatsHeaderName>[0],
  attestedAuthHeaders: readonly string[] = [],
): string | null {
  if (repeatsHeaderName(step)) return null
  const plane = { requestHeaders: step.requestHeaders ?? {}, attestedAuthHeaders }
  const held = credentialHeaderEntries(plane).map(([k, v]) => [k.trim().toLowerCase(), v.trim()])
  return JSON.stringify(held.sort(([a, x], [b, y]) => compare(a!, b!) || compare(x!, y!)))
}
/** Base path (no query / fragment), byte-exact: a trailing slash or case change is another address. */
export function basePath(pq: string): string {
  const q = pq.indexOf('?'),
    h = pq.indexOf('#'),
    cut = q >= 0 && h >= 0 ? Math.min(q, h) : q >= 0 ? q : h >= 0 ? h : pq.length
  return pq.slice(0, cut)
}
/**
 * Every decoded value of each query key, repeats kept in wire order; `null` when the query does not decode or carries
 * a multi-delimiter ambiguity (`?` or `;`: `URLSearchParams` strips a leading `?` in `??k=v`, while servers split on
 * second `?` and `;`).
 */
export function queryValues(pq: string): Map<string, string[]> | null {
  const raw = pq.split('#')[0] ?? '',
    q = raw.indexOf('?'),
    out = new Map<string, string[]>()
  if (q < 0) return out
  const qs = raw.slice(q + 1)
  if (qs.includes('?') || qs.includes(';')) return null
  for (const seg of qs.split('&')) {
    if (!seg) continue
    const eq = seg.indexOf('=')
    try {
      const k = decodeURIComponent((eq < 0 ? seg : seg.slice(0, eq)).replaceAll('+', ' '))
      const v = decodeURIComponent((eq < 0 ? '' : seg.slice(eq + 1)).replaceAll('+', ' '))
      out.set(k, [...(out.get(k) ?? []), v])
    } catch {
      return null
    }
  }
  return out
}
/**
 * Veto polarity: request targets `a` and `b` MAY name one address under some server reading of a repeated query key
 * (first-wins, last-wins or any-of) — byte-exact base path, the same key set, and each key's decoded values intersect.
 * An undecodable query matches (the veto fires, fail closed). R3-05 review of QA d4b5d17c7: the self-scoped-probe
 * veto compared lossless fact targets byte for byte, so a probe repeating a query key lifted it.
 */
export function mayShareAddress(a: string, b: string): boolean {
  if (a === b) return true
  if (basePath(a) !== basePath(b)) return false
  const x = queryValues(a),
    y = queryValues(b)
  if (!x || !y) return true
  if (x.size !== y.size) return false
  for (const [k, vs] of x) if (!vs.some(v => (y.get(k) ?? []).includes(v))) return false
  return true
}
