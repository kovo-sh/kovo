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
 * by `parseBody` (the host carrier inverse). Bodies are never decoded (no JSON duplicate-key, number-precision or
 * key-order aliases). Fails closed: a recorded body whose raw bytes cannot be recovered unambiguously keys to its own
 * `exchangeId` (unique per receipt; never the unchecked `step.id`), so it never matches another readback. With no
 * recorded headers, a `{}` second carrier line is either an empty header block or the first body line, so that carrier
 * never binds; a carrier holding unrecoverable body bytes never keys as bodyless (R3-05).
 */
export function exactReadKey(
  entry: {
    readonly exchangeId: string
    readonly carrierText?: string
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
  const empty = (v: unknown) => v === undefined || v === ''
  // R3-05: bodyless only when the carrier holds no body region (request line, optionally the exact header block).
  const rest = lines.slice(1).join('\n')
  const headerLines = Object.entries(step.requestHeaders ?? {}).map(([k, v]) => `${k}: ${v}`)
  const noCarrierBody =
    lines.length <= 1 ||
    (!headerless &&
      (rest === JSON.stringify(step.requestHeaders) || rest === headerLines.join('\n')))
  const bodyless = !ambiguous && noCarrierBody && empty(step.requestJson) && empty(step.requestBody)
  const body = raw ?? (bodyless ? '' : null)
  if (body === null) return JSON.stringify(['unbound', entry.exchangeId])
  const actor = (step.actor.handle ?? '').trim().toLowerCase()
  return JSON.stringify([step.method.toUpperCase(), exactResourceKey(step), actor, body])
}
