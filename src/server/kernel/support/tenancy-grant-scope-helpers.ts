/**
 * C111-W1 freeze-preserving extraction (budget in `scripts/legacy-oracle-freeze.json`): pure, k2-safe helpers
 * moved verbatim out of the frozen `oracles/tenancy-prior-grant-scope.ts` monolith, which re-exports them until the
 * c111 cutover. Shrink-only: new behavior belongs on the causal replacement, never here.
 */
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlFormScopes,
  type HtmlToken,
  htmlTokens,
} from '../../core/http/html-wire-codec.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseQueryPairs } from '../evidence-view/wire-completeness.ts'
import {
  type OracleExchangeLike,
  oracleFactId,
  safeSerialize,
} from '../fact-graph/oracle-fact-adapter.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { need } from '../primitives/index.ts'
import { isHighEntropyTenancyCanary } from './entity-id-floors.ts'
import type { SealedRequestBody } from './scoped-capability-lattice.ts'
import {
  boundedContains,
  type HostTenantProvisioning,
  type ProvenanceExchange,
} from './tenancy-grant-provenance.ts'
import {
  isMethodOverridden,
  isOpenGrantSegment,
  objectHasPublicAudience,
} from './tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr, PUBLIC_TENANTS } from './tenant-identity.ts'
import { foldStatus, outcomeIsRedirect } from './typed-outcome.ts'
import { MAX_WIRE_BODY_CHARS, wireHeaderValues } from '../wire-leaves.ts'

/** Walk depth; deeper bodies fail closed (unlinkable / undetermined). */
const LEAF_DEPTH = 16
const VERSION_SEG_RE = /^v\d+(?:\.\d+)*$/
/** Id-shaped path segment: digits / `@`, or a long opaque token; never an API version. */
export const idSeg = (s: string): boolean =>
  s.length > 0 && !VERSION_SEG_RE.test(s) && (/[\d@]/.test(s) || s.length >= 16)
/** Identifier-shaped scalar (recipient-bearing): no whitespace, carries a digit or `@`. */
export const idValue = (s: string): boolean => s.length > 0 && !/\s/.test(s) && /[\d@]/.test(s)
export const segsOf = (path: string): string[] =>
  (path.split('?', 1)[0] ?? '').split('/').filter(Boolean).map(normStr)
/** A concrete mailbox recipient: no wildcard / pattern / domain-only form. */
const MAILBOX_RE = /^[^\s@*%?]+@[^\s@*%?.]+(?:\.[^\s@*%?.]+)+$/
export const mailbox = (v: string): boolean => MAILBOX_RE.test(v)
/** Any enabled flag (`true` / `"true"`) in a request body or query (link-sharing toggles); too deep fails closed. */
export function hasEnabledFlag(node: unknown, d = 0): boolean {
  if (node === true || (typeof node === 'string' && normStr(node) === 'true')) return true
  if (!node || typeof node !== 'object') return false
  return d > LEAF_DEPTH || Object.values(node).some(v => hasEnabledFlag(v, d + 1))
}

export interface Leaves {
  readonly vals: Set<string>
  truncated: boolean
}
export function addLeaves(node: unknown, out: Leaves, d = 0): void {
  if (node === null || node === undefined || typeof node === 'boolean') return
  if (typeof node === 'string' || typeof node === 'number') {
    const s = normStr(String(node))
    if (s) out.vals.add(s)
    return
  }
  if (typeof node !== 'object') return
  if (d > LEAF_DEPTH) {
    out.truncated = true
    return
  }
  for (const v of Object.values(node as Record<string, unknown>)) addLeaves(v, out, d + 1)
}

/**
 * C60 sealed custody of one scope's exchanges: every raw body, query and host-order read goes through the EvidenceView
 * seal (`sealFactCustodyView`, legacy host-window custody), never a raw exchange field.
 */
export interface ScopeCustody {
  readonly fact: (x: OracleExchangeLike) => FactExchange
  /** `a` surely completed before `b` was sent; an unsequenced, id-conflicting or unsealed arm never orders. */
  readonly before: (a: OracleExchangeLike, b: OracleExchangeLike) => boolean
  readonly request: (x: OracleExchangeLike) => SealedRequestBody
  /** Complete raw response text (`''` = no body); `null` when cut or unobservable. */
  readonly response: (x: OracleExchangeLike) => string | null
  /**
   * Decoded query pairs of the sealed request-target plus every recorded-path wire pair the query record overrides (H0b:
   * repeated key); `null` when either is undecodable or read two ways (second `?`).
   */
  readonly query: (x: OracleExchangeLike) => readonly (readonly [string, string])[] | null
}
/** The fact graph keys a sequenced exchange `<id>#<seq>` and gives an unsequenced one an index seq: never sealed for order. */
export const sequenced = (x: OracleExchangeLike): boolean => oracleFactId(x) !== x.exchangeId
export const SCOPE_EPOCH = Object.freeze({ id: 'fact-transcript' }),
  custody = 'legacy_host_window'
/** C78-W1A `Before`: sealed host order places arm `a` strictly before arm `b` (unordered / concurrent: never). */
export const SCOPE_BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'prior_grant_arm_not_before')
export const opaqueRequest = (b: SealedRequestBody): boolean =>
  b.kind === 'lossy' || b.kind === 'unobserved'
type Pair = readonly [string, string]
/**
 * FIX-C10V9-PRIOR-GRANT-URLENCODED: lossless wire-order pairs (repeated keys kept) of a body whose one well-formed
 * `Content-Type` value is `application/x-www-form-urlencoded` (no parameter but `charset=utf-8`); `undefined` when not so
 * declared, `null` when it cannot be read one way (bad percent-encoding, over the decode ceiling, or it also decodes as
 * JSON: two readings).
 */
function formPairsOf(x: OracleExchangeLike, cv: ScopeCustody): readonly Pair[] | null | undefined {
  const body = cv.request(x)
  const { values, malformed } = wireHeaderValues(cv.fact(x).requestHeaders),
    ct = values.get('content-type') ?? []
  if (body.kind !== 'wire' || malformed || ct.length !== 1) return undefined
  const [media, ...params] = ct[0]!.split(';').map(normStr)
  if (media !== 'application/x-www-form-urlencoded') return undefined
  if (params.some(p => p !== 'charset=utf-8') || body.json !== undefined) return null
  const parsed = body.text.length > MAX_WIRE_BODY_CHARS ? null : parseQueryPairs(`?${body.text}`)
  return parsed?.kind === 'parsed' && !parsed.secondQuestionMark ? parsed.pairs : null
}
/** The sealed request JSON (`undefined` = no body / not JSON) and declared form pairs; `null` when unreadable. */
export function requestJsonOf(
  x: OracleExchangeLike,
  cv: ScopeCustody,
): {
  readonly json: unknown
  readonly form: readonly Pair[] | undefined
  readonly text: string
} | null {
  const body = cv.request(x),
    form = formPairsOf(x, cv)
  if (opaqueRequest(body) || form === null) return null
  const text = body.kind === 'wire' ? body.text : ''
  return { json: body.kind === 'wire' ? body.json : undefined, form, text }
}
const digit = (c: string): boolean => c >= '0' && c <= '9'
/** ASCII letter / digit / `_` / `-` (one key-segment character; anything else separates segments). */
const segChar = (c: string): boolean =>
  digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '_' || c === '-'
/** R3-05 review: a pair nested along its key's segment-character runs (`a[de][public]=1` -> `{a:{de:{public:'1'}}}`). */
const nestPair = ([k, v]: Pair): unknown =>
  [...k]
    .map(c => (segChar(c) ? c : ' '))
    .join('')
    .split(' ')
    .filter(Boolean)
    .reduceRight<unknown>((acc, s) => ({ [s]: acc }), v)
/**
 * Public audience in any one lossless form / query pair read on its own, flat and nested like the JSON a server may decode
 * it into (R3-05 review: an outer negation / object-valued key never hides an inner public field).
 */
export const pairsPublic = (pairs: readonly Pair[]): boolean =>
  pairs.some(p => objectHasPublicAudience({ [p[0]]: p[1] }) || objectHasPublicAudience(nestPair(p)))
/**
 * FIX-C10V17-P0-2: the bracket segments of form key `head[s1][s2]...` (`null` when not exactly that grammar). A segment
 * is a positional index only as a canonical decimal (`0`, `12`; never `07`) followed by a named field segment.
 */
export function keySegments(
  k: string,
): { readonly segs: string[]; readonly index: boolean[] } | null {
  const open = k.indexOf('['),
    head = open < 0 ? k : k.slice(0, open)
  if (!head || head.includes(']')) return null
  const segs = [head]
  for (let i = open; i >= 0 && i < k.length;) {
    const close = k.indexOf(']', i)
    if (k[i] !== '[' || close < 0 || k.slice(i + 1, close).includes('[')) return null
    segs.push(k.slice(i + 1, close))
    i = close + 1
  }
  const canon = (s: string): boolean => allDigits(s) && (s === '0' || s[0] !== '0')
  const index = segs.map((s, i) => i > 0 && canon(s) && !!segs[i + 1] && !canon(segs[i + 1]!))
  return { segs, index }
}
/**
 * R3-05 review: grant-side request scalars. A form / query key carrying an identifier character (`roles[<mailbox>]`,
 * `grants[<id>]`) names a recipient no value shows, so the request is unenumerable (fail closed). FIX-C10V17-P0-2: a
 * positional index segment (`items_attributes[0][quantity]`) names no recipient when every parent's indices are exactly
 * `0..n-1` (a dense array; a lone `grants[7][role]` keyed by a principal id still fails closed); values stay leaves.
 */
const idChar = (s: string): boolean => [...s].some(c => c === '@' || digit(c))
/** Every pair key of one plane names no recipient (index density is judged per plane, never pooled across planes). */
function pairKeysNameNoRecipient(pairs: readonly Pair[]): boolean {
  const arrays = new Map<string, Set<number>>()
  for (const [k] of pairs) {
    if (!idChar(k)) continue
    const parsed = keySegments(k)
    if (parsed === null) return false
    for (const [i, s] of parsed.segs.entries()) {
      if (!parsed.index[i]) {
        if (idChar(s)) return false
        continue
      }
      const parent = JSON.stringify(parsed.segs.slice(0, i))
      arrays.set(parent, (arrays.get(parent) ?? new Set()).add(Number(s)))
    }
  }
  return [...arrays.values()].every(idx => [...idx].every(n => n < idx.size))
}
export function grantLeaves(g: OracleExchangeLike, cv: ScopeCustody): Set<string> | null {
  // QA-A1A78DA5D review: a query key (`?grants[<id>]=admin`) names a recipient exactly like a form key.
  const planes = [formPairsOf(g, cv) ?? [], cv.query(g) ?? []]
  if (!planes.every(pairKeysNameNoRecipient)) return null
  // QA-A1A78DA5D n1: a JSON object key carrying an identifier character (`{"<id>": "admin"}`) names a recipient too.
  const req = requestJsonOf(g, cv),
    keys = req === null ? null : keysOf(req.json, [])
  if (keys === null || keys.some(idChar)) return null
  return requestLeaves(g, cv)
}
/** The sealed query as a record (`null` when undecodable or a key repeats: two readings). */
export function queryRecordOf(
  x: OracleExchangeLike,
  cv: ScopeCustody,
): Record<string, string> | null {
  const pairs = cv.query(x)
  if (pairs === null || new Set(pairs.map(([k]) => k)).size !== pairs.length) return null
  return Object.fromEntries(pairs)
}

/** Everything a set of exchanges carried: path segments, JSON scalar leaves, raw text bodies. */
export interface Side {
  readonly leaves: Leaves
  readonly texts: string[]
}
export function sideOf(
  exs: readonly OracleExchangeLike[],
  cv: ScopeCustody,
  seed: readonly string[] = [],
): Side {
  const side: Side = {
    leaves: { vals: new Set(seed.filter(Boolean)), truncated: false },
    texts: [],
  }
  for (const ex of exs) {
    for (const seg of segsOf(ex.path)) side.leaves.vals.add(seg)
    const query = cv.query(ex),
      body = cv.request(ex),
      response = cv.response(ex)
    const form = formPairsOf(ex, cv)
    // An undecodable query or form, an unobservable request or a cut response links everything (fail closed).
    if (query === null || form === null || opaqueRequest(body) || response === null)
      side.leaves.truncated = true
    // QA-B5CBADA71 n10: a query / form KEY (`grants[<id>]=1`) links its id as bounded text (never a mailbox leaf).
    for (const [k, v] of [...(query ?? []), ...(form ?? [])]) {
      addLeaves(v, side.leaves)
      side.texts.push(k.toLowerCase())
    }
    if (body.kind === 'wire')
      addLeaves(body.json === undefined ? body.text : body.json, side.leaves)
    addLeaves(ex.responseJson, side.leaves)
    // Raw text is also read percent-decoded: `%5B<id>%5D` hides the id behind the bounded-match id char `B`.
    for (const t of [body.kind === 'wire' ? body.text : '', response ?? ''])
      if (t) side.texts.push(t.toLowerCase(), percentDecode(t).toLowerCase())
  }
  return side
}
/** The prober principal itself: its persona or its broker credential. */
export function proberOwnOf(probe: OracleExchangeLike): (ex: OracleExchangeLike) => boolean {
  const persona = normStr(probe.actorPersona),
    fp = probe.credentialFingerprint ?? null
  return ex =>
    (persona.length > 0 && normStr(ex.actorPersona) === persona) ||
    (fp !== null && ex.credentialFingerprint === fp)
}
export const linked = (side: Side, v: string): boolean =>
  side.leaves.truncated || side.leaves.vals.has(v) || side.texts.some(t => boundedContains(t, v))
/** One run exchange whose path carries `a` or `b` also carries the other (path, payload, or text; depth fails closed). */
export const coLinked = (
  run: readonly OracleExchangeLike[],
  cv: ScopeCustody,
  a: string,
  b: string,
): boolean =>
  run.some(ex => {
    const segs = segsOf(ex.path)
    if (!segs.includes(a) && !segs.includes(b)) return false
    const s = sideOf([ex], cv)
    return linked(s, a) && linked(s, b)
  })

/**
 * Sealed request scalars (body + query); `null` when the body is opaque (non-JSON text not declared form-urlencoded),
 * unobservable, too deep to enumerate, or the query / declared form is undecodable.
 */
export function requestLeaves(ex: OracleExchangeLike, cv: ScopeCustody): Set<string> | null {
  const out: Leaves = { vals: new Set(), truncated: false }
  const req = requestJsonOf(ex, cv),
    query = cv.query(ex)
  if (req === null || query === null) return null
  const { json, form } = req
  if (!form && req.text.trim() && (json === null || typeof json !== 'object')) return null
  addLeaves(json, out)
  for (const [, v] of [...query, ...(form ?? [])]) addLeaves(v, out)
  return out.truncated ? null : out.vals
}
export const isFlatObject = (v: unknown): boolean =>
  v === undefined ||
  v === null ||
  (typeof v === 'object' &&
    !Array.isArray(v) &&
    Object.values(v as object).every(x => x === null || typeof x !== 'object'))

export function relation(
  grant: readonly string[],
  probe: readonly string[],
): 'related' | 'sibling' | 'unaligned' {
  let diff = false
  for (let i = 0; i < Math.min(grant.length, probe.length); i++) {
    if (grant[i] === probe[i]) continue
    if (!idSeg(grant[i]!) || !idSeg(probe[i]!)) return 'unaligned'
    diff = true
  }
  return diff ? 'sibling' : 'related'
}

export interface ScopeCtx {
  readonly cv: ScopeCustody
  readonly probe: OracleExchangeLike
  readonly probeSegs: readonly string[]
  readonly proof: readonly OracleExchangeLike[]
  readonly proofSide: Side
  readonly proberSide: Side
  readonly run: readonly OracleExchangeLike[]
  readonly owner: string | null
  readonly prober: string
  readonly proberTenant: string
  readonly proberForeign: boolean
  /** Proof + run exchanges by the prober side (non-owner tenant / anonymous / prober persona or credential). */
  readonly proberLike: readonly OracleExchangeLike[]
  /** The prober's own (persona / credential) traffic attests a mailbox identity (memoized). */
  readonly proberMailboxSeen: () => boolean
}
/** Owner-tenant pre-grant successful read of the same path whose response already holds every request value. */
export function rosterAttests(
  g: OracleExchangeLike,
  req: ReadonlySet<string>,
  ctx: ScopeCtx,
): boolean {
  const path = normStr(g.path.split('?', 1)[0])
  return ctx.run.some(r => {
    // C60: host order through the seal (an unsequenced, straddling or mixed-stamp read never attests).
    if (!ctx.cv.before(r, g) || normStr(r.actorTenant) !== normStr(ctx.owner)) return false
    if (
      !isReplaySafeReadMethod(r.method) ||
      !isHttp2xx(r.status) ||
      normStr(r.path.split('?', 1)[0]) !== path
    )
      return false
    if (isMethodOverridden(ctx.cv.fact(r))) return false
    const roster: Leaves = { vals: new Set(), truncated: false }
    addLeaves(r.responseJson, roster)
    return !roster.truncated && [...req].every(v => roster.vals.has(v))
  })
}

/** Run exchange path holds `v` at the probe's id position `i` under the probe's own template prefix (attested sibling). */
const siblingAt = (ctx: ScopeCtx, v: string, i: number): boolean =>
  v !== ctx.probeSegs[i] &&
  ctx.run.some(x => {
    const s = segsOf(x.path)
    return s[i] === v && ctx.probeSegs.slice(0, i).every((p, k) => s[k] === p)
  })
/**
 * W4-03: every request id is an unlinked attested sibling of the proof object or a prober-unlinked recipient, and the
 * grant route sits directly under the probe's own template prefix (R3-05 review: an org-scoped route such as
 * `<prefix>/org/invites` carrying an incidental sibling id is tenant-wide, never object-scoped).
 */
export function bodyBoundSibling(
  segs: readonly string[],
  r: ReadonlySet<string>,
  ids: readonly string[],
  ctx: ScopeCtx,
): boolean {
  // QA-658c20706 n5: a root route has an empty (vacuous) parent; a mailbox recipient must be a witnessed non-prober one.
  if (segs.length < 2 || !segs.slice(0, -1).every((s, k) => s === ctx.probeSegs[k])) return false
  const boxes = [...r].filter(mailbox)
  if (boxes.length > 0 && (!ctx.proberMailboxSeen() || boxes.some(v => seatsProber(v, ctx))))
    return false
  const at = ctx.probeSegs.flatMap((s, i) => (idSeg(s) ? [i] : []))
  // R3-05 review: a recipient naming the prober persona or tenant (any value, not just a mailbox) seats the prober.
  if (at.some(i => r.has(ctx.probeSegs[i]!)) || [...r].some(v => seatsPersona(v, ctx))) return false
  if ([...r].some(v => idValue(v) && linked(ctx.proofSide, v))) return false
  const sib = ids.filter(v =>
    at.some(i => siblingAt(ctx, v, i) && !coLinked(ctx.run, ctx.cv, v, ctx.probeSegs[i]!)),
  )
  return sib.length > 0 && ids.every(v => sib.includes(v) || !linked(ctx.proberSide, v))
}
/** True when `text` carries a named HTML character reference other than the five XML predefined ones (`&lowbar;`, etc.). */
function hasOtherNamedHtmlRef(text: string): boolean {
  const letter = (c: string | undefined): boolean =>
    c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
  for (let i = text.indexOf('&'); i >= 0; i = text.indexOf('&', i + 1)) {
    if (!letter(text[i + 1])) continue
    let j = i + 2
    while (j < text.length && (letter(text[j]) || digit(text[j]!))) j += 1
    if (text[j] !== ';') continue
    const name = text.slice(i + 1, j).toLowerCase()
    if (name !== 'amp' && name !== 'lt' && name !== 'gt' && name !== 'quot' && name !== 'apos')
      return true
  }
  return false
}
/** Strip HTML comments and `<...>` tags so inline markup (`<span>inv</span><span>7Kq</span>`) cannot split a handle. */
function stripHtmlTags(text: string): string {
  let out = ''
  for (let i = 0; i < text.length;) {
    if (text[i] !== '<') {
      out += text[i]
      i += 1
      continue
    }
    if (text.startsWith('<!--', i)) {
      const end = text.indexOf('-->', i + 4)
      i = end < 0 ? text.length : end + 3
      continue
    }
    let j = i + 1,
      quote = ''
    while (j < text.length) {
      const c = text[j]!
      if (quote) {
        if (c === quote) quote = ''
      } else if (c === '"' || c === "'") quote = c
      else if (c === '>') break
      j += 1
    }
    i = j < text.length ? j + 1 : text.length
  }
  return out
}
/**
 * FIX-C10V17-P0-2: the lowercase maximal `[A-Za-z0-9_-]` runs (plus their `.` / `@`-joined spans, over both raw decoded
 * markup and tag-stripped text) of a complete sealed response whose one `Content-Type` is `text/html`; `null` (opaque)
 * for any other media type, `<script>` elements, or escapes this reader does not fold (`%`, `&#`, `\`, non-XML named
 * character references like `&lowbar;`), so no handle hides behind an encoding or script concatenation.
 */
export function pageHandles(
  g: OracleExchangeLike,
  text: string,
  cv: ScopeCustody,
): string[] | null {
  if (
    !htmlResponse(g, cv) ||
    ['%', '&#', '\\'].some(e => text.includes(e)) ||
    hasOtherNamedHtmlRef(text) ||
    htmlTokens(text).some(t => t.kind === 'rawText' && t.name === 'script')
  )
    return null
  const decoded = decodeHtmlWireCharRefs(text),
    out = new Set<string>()
  for (const src of [decoded.toLowerCase(), stripHtmlTags(decoded).toLowerCase()]) {
    for (const joined of [false, true]) {
      let run = ''
      for (const c of `${src} `) {
        if (segChar(c) || (joined && (c === '.' || c === '@'))) run += c
        else if (run) {
          out.add(run)
          run = ''
        }
      }
    }
  }
  return [...out]
}
/** The single sealed `Content-Type` of `x`'s response is `text/html` (a repeated / folded / malformed one is not). */
function htmlResponse(x: OracleExchangeLike, cv: ScopeCustody): boolean {
  const { values, malformed } = wireHeaderValues(cv.fact(x).responseHeaders),
    ct = values.get('content-type') ?? []
  return !malformed && ct.length === 1 && normStr(ct[0]!.split(';', 1)[0]) === 'text/html'
}
/** Lowercase occurrences of `n` in `t`. */
const occurrences = (t: string, n: string): number => t.toLowerCase().split(n).length - 1
/** Raw, percent-decoded, HTML-char-ref-decoded or JSON-slash-unescaped text carries lowercase `n`. */
function carriesText(t: string, n: string): boolean {
  const raw = t.toLowerCase()
  if (raw.includes(n) || raw.replaceAll('\\/', '/').includes(n)) return true
  const dec = percentDecode(t),
    html = decodeHtmlWireCharRefs(t)
  return (
    dec.toLowerCase().includes(n) ||
    html.toLowerCase().includes(n) ||
    percentDecode(html).toLowerCase().includes(n)
  )
}
/** Header map is malformed (fail closed) or any decoded header token (incl. `Basic` / percent-encoded) carries `n`. */
function carriesHeaders(
  h: Readonly<Record<string, string>> | null | undefined,
  n: string,
): boolean {
  const toks = headerTokens(h)
  return toks === null || toks.some(t => carriesText(t, n))
}
/**
 * FIX-C10V17-P0-2: the number of server-issued form fields of `x`'s complete 2xx `text/html` response carrying `v`
 * verbatim (raw, no character reference): a `<input type="hidden">` named `k` inside a `<form>`, or a named `<meta>`
 * `content` (outside `<template>`); `null` unless those fields are EVERY occurrence of `v` in the body, including
 * percent-decoded / char-ref-decoded / `\/`-unescaped forms (a link, text, script or other attribute naming it is data).
 */
function servedFields(
  x: OracleExchangeLike,
  k: string,
  v: string,
  cv: ScopeCustody,
): number | null {
  const text = cv.response(x)
  if (text === null || !isHttp2xx(x.status) || !htmlResponse(x, cv)) return null
  const attr = (t: HtmlToken, n: string): string =>
    decodeHtmlWireCharRefs(htmlAttributeOf(t, n) ?? '')
  const live = (t: HtmlToken, name: string): boolean =>
    t.kind === 'tag' && !t.inTemplate && t.name === name
  const inputs = htmlFormScopes(text)
    .flatMap(f => f.contents)
    .filter(t => live(t, 'input') && normStr(attr(t, 'type')) === 'hidden' && attr(t, 'name') === k)
  const metas = htmlTokens(text).filter(t => live(t, 'meta') && attr(t, 'name') !== '')
  const n =
    inputs.filter(t => htmlAttributeOf(t, 'value') === v).length +
    metas.filter(t => htmlAttributeOf(t, 'content') === v).length
  const nv = normStr(v),
    html = decodeHtmlWireCharRefs(text)
  const forms = [text, percentDecode(text), html, percentDecode(html), text.replaceAll('\\/', '/')]
  return forms.every(s => occurrences(s, nv) === n) ? n : null
}
/**
 * FIX-C10V17-P0-2 (R3-05): the single form value of grant `g` that is a server-issued anti-forgery echo, never a
 * recipient. `v` qualifies only as a whitespace-free opaque token (>= 16 chars, an id character, not all digits, no
 * mailbox) that `g` carries exactly once, as form pair `(k, v)` (never in its path / query / another pair), that `g`'s
 * complete response (body + headers) never echoes, that a same-actor (persona, tenant, credential) 2xx safe read sealed
 * strictly before `g` served as a hidden `k` field or `<meta>` content ({@link servedFields}), and that no other
 * exchange carries (raw or decoded) except as such a served field, the same actor's `(k, v)` form echo or its request
 * headers. The proof and prober sides never carried it; any unobservable / cut / undecodable run exchange or >1
 * distinct echo candidate on one form fails closed (no echo).
 */
export function antiForgeryEchoes(g: OracleExchangeLike, ctx: ScopeCtx): ReadonlySet<string> {
  const out = new Set<string>(),
    cv = ctx.cv,
    form = formPairsOf(g, cv),
    query = cv.query(g),
    resp = cv.response(g)
  if (
    !form ||
    query === null ||
    resp === null ||
    headerTokens(cv.fact(g).requestHeaders) === null ||
    headerTokens(cv.fact(g).responseHeaders) === null
  )
    return out
  const actor = (x: OracleExchangeLike): boolean =>
    normStr(x.actorPersona) !== '' &&
    (['actorPersona', 'actorTenant', 'credentialFingerprint'] as const).every(
      p => normStr(x[p]) === normStr(g[p]),
    )
  const echo = (k: string, v: string): boolean => {
    const n = normStr(v),
      carries = (pairs: readonly Pair[]): Pair[] =>
        pairs.filter(p => p.some(t => carriesText(t, n)))
    if (
      v.trim() !== v ||
      n.length < 16 ||
      !idValue(n) ||
      allDigits(n) ||
      mailbox(n) ||
      carries(form).length !== 1
    )
      return false
    if (
      carries(query).length > 0 ||
      carriesText(g.path, n) ||
      carriesText(resp, n) ||
      (g.responseJson !== undefined && carriesText(safeSerialize(g.responseJson), n)) ||
      carriesHeaders(cv.fact(g).responseHeaders, n)
    )
      return false
    if (
      [ctx.proofSide, ctx.proberSide].some(
        s => linked(s, n) || s.texts.some(t => carriesText(t, n)),
      )
    )
      return false
    if (
      ctx.proberLike.some(x => {
        const f = cv.fact(x)
        return (
          carriesText(x.path, n) ||
          carriesHeaders(f.requestHeaders, n) ||
          carriesHeaders(f.responseHeaders, n)
        )
      })
    )
      return false
    if (
      ctx.proof.some(x => {
        const f = cv.fact(x)
        return (
          carriesText(x.path, n) ||
          carriesHeaders(f.responseHeaders, n) ||
          (actor(x) ? headerTokens(f.requestHeaders) === null : carriesHeaders(f.requestHeaders, n))
        )
      })
    )
      return false
    let witnessed = false
    for (const x of ctx.run) {
      if (x === g) continue
      const f = cv.fact(x),
        body = cv.request(x),
        xq = cv.query(x),
        xf = formPairsOf(x, cv),
        text = cv.response(x)
      if (opaqueRequest(body) || xq === null || xf === null || text === null) return false
      if (carriesText(x.path, n) || carries(xq).length > 0) return false
      if (carriesHeaders(f.responseHeaders, n)) return false
      if (actor(x) ? headerTokens(f.requestHeaders) === null : carriesHeaders(f.requestHeaders, n))
        return false
      const xfHit = xf ? carries(xf) : []
      const sent =
        xfHit.length > 0 ||
        (body.kind === 'wire' &&
          (carriesText(body.text, n) ||
            (body.json !== undefined && carriesText(safeSerialize(body.json), n))))
      if (
        sent &&
        (!actor(x) || !xf || xfHit.length === 0 || xfHit.some(([xk, xv]) => xk !== k || xv !== v))
      )
        return false
      const respHit =
        carriesText(text, n) ||
        (x.responseJson !== undefined && carriesText(safeSerialize(x.responseJson), n))
      if (!respHit) continue
      const served = actor(x) ? servedFields(x, k, v, cv) : null
      if (served === null || served === 0) return false
      witnessed ||= isReplaySafeReadMethod(x.method) && !isMethodOverridden(f) && cv.before(x, g)
    }
    return witnessed
  }
  for (const [k, v] of form) if (echo(k, v)) out.add(normStr(v))
  return out.size === 1 ? out : new Set()
}
/** Mailbox `v` is prober-linked or carries the prober persona / tenant (it seats the prober). */
export const seatsProber = (v: string, ctx: ScopeCtx): boolean =>
  linked(ctx.proberSide, v) || seatsPersona(v, ctx)
/** Recipient value `v` carries the prober persona or tenant (boundary-checked). */
const seatsPersona = (v: string, ctx: ScopeCtx): boolean =>
  [ctx.prober, ctx.proberTenant].some(p => p.length > 0 && boundedContains(v, p))

const isExchangeLike = (x: unknown): x is OracleExchangeLike =>
  Boolean(x) &&
  typeof x === 'object' &&
  typeof (x as OracleExchangeLike).exchangeId === 'string' &&
  typeof (x as OracleExchangeLike).path === 'string' &&
  typeof (x as OracleExchangeLike).method === 'string'

export type ScopeInput = {
  readonly priorRunGrants?: readonly OracleExchangeLike[]
  readonly probeExchange: OracleExchangeLike
  readonly victimSetupExchange?: OracleExchangeLike
  readonly beforeReadExchange?: OracleExchangeLike
  readonly afterReadExchange?: OracleExchangeLike
  /** C69 H2: host-minted run canaries (tenancy canary input; absent = none attested, fail closed). */
  readonly hostMintLedger?: readonly { readonly canary: string; readonly purpose?: string }[]
  /** C10V14-P0-2 H2: host provisioning boundary's sealed attestation (tenancy canary input; else unattested). */
  readonly freshTenantAttestation?: HostTenantProvisioning
}
/**
 * R3-05 review (C10V17): the attestation rules out PRE-RUN links only. Every in-run grant stays a veto, so an attested
 * H2 link re-runs provenance unattested over the in-run grant plane: owner and outsider non-write, non-anchor exchanges
 * (reads that merely show data the prober also sees: the pre-run shared value the attestation excludes) become
 * non-grantor refused `outsider` hops (kept in `xs` for first-sighting / pre-public checks, while never exonerating a
 * volunteered value from `identity`, so an opaque anchor or opaque in-window owner write still fails closed), the proof
 * `anchor` stays `owner` even when read-only (`write` / `delete` `beforeReadExchange` or `victim_baseline_id` read),
 * and no run-wide prober hop counts as an earlier round's probe (removing owner reads must never widen that exemption).
 * An owner committed write that sends, or acts on the proof object and carries, a volunteered value (a share / watcher /
 * org seat naming the prober) still links.
 */
export function inRunGrantPlane(ports: readonly ProvenanceExchange[]): ProvenanceExchange[] {
  return ports.map(p =>
    (p.principal === 'owner' || p.principal === 'outsider') &&
    !p.committedWrite &&
    p.role !== 'anchor'
      ? { ...p, principal: 'outsider' as const, refused: true }
      : p.principal === 'prober' && p.scope === 'run' && p.sameOperationAsProbe
        ? { ...p, sameOperationAsProbe: false }
        : p,
  )
}
export const proofPool = (i: ScopeInput): OracleExchangeLike[] =>
  Object.entries(i)
    .flatMap(([key, v]) => (key === 'priorRunGrants' ? [] : [v].flat()))
    .filter(isExchangeLike)
export function scopeCtx(
  cv: ScopeCustody,
  proof: readonly OracleExchangeLike[],
  run: readonly OracleExchangeLike[],
  owner: string | null,
  probe: OracleExchangeLike,
): ScopeCtx {
  const own = proberOwnOf(probe),
    isProberLike = (ex: OracleExchangeLike): boolean =>
      normStr(ex.actorTenant) !== normStr(owner) || own(ex)
  const proberLike = [...proof, ...run].filter(isProberLike)
  let seen: boolean | undefined
  return {
    cv,
    probe,
    probeSegs: segsOf(probe.path),
    proof,
    proofSide: sideOf(proof, cv),
    // The proof exchanges plus every run-wide prober-side (non-owner-tenant / prober-principal) exchange.
    proberSide: sideOf([...proof, ...run.filter(isProberLike)], cv, [normStr(probe.actorPersona)]),
    run,
    owner,
    prober: normStr(probe.actorPersona),
    proberTenant: normStr(probe.actorTenant),
    proberForeign: ![normStr(owner), ''].includes(normStr(probe.actorTenant)),
    proberLike,
    proberMailboxSeen: () =>
      (seen ??= [...sideOf(proberLike.filter(own), cv).leaves.vals].some(mailbox)),
  }
}

/** A non-empty run of ASCII digits only (`8`, `468504`). */
export const allDigits = (v: string): boolean => v.length > 0 && [...v].every(digit)
/** A hyphenated lowercase word path segment (`app-provider`): ASCII `a-z` and >= 1 `-` only, no digit, never an opaque id. */
const kebabWord = (s: string): boolean =>
  s.includes('-') && [...s].every(c => c === '-' || (c >= 'a' && c <= 'z'))
/** An RFC 7617 `Basic` token68 credential decoded (`null`: not canonical base64, fail closed). */
function basicCredential(t: string): string | null {
  const b64 = (c: string): boolean =>
    digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '+' || c === '/'
  const body = t.endsWith('==') ? t.slice(0, -2) : t.endsWith('=') ? t.slice(0, -1) : t
  if (t.length === 0 || t.length % 4 !== 0 || ![...body].every(b64)) return null
  try {
    return atob(t)
  } catch {
    return null
  }
}
/**
 * FIX-C10V16-P0-1 R3-05 review: the header plane `sideOf` never reads. Every sealed header value of `h`, its `;` / `,` /
 * space pieces with any `name=` prefix stripped (cookie pairs), and a `Basic` credential's decoded `user` / `pass`;
 * `null` (links everything) when the headers are malformed or a `Basic` credential is undecodable.
 */
export function headerTokens(
  h: Readonly<Record<string, string>> | null | undefined,
): string[] | null {
  const { values, malformed } = wireHeaderValues(h)
  if (malformed) return null
  const out: string[] = []
  for (const raw of [...values.values()].flat()) {
    const v = raw.trim(),
      pieces = [...v]
        .map(c => (c === ';' || c === ',' || c === ' ' ? ' ' : c))
        .join('')
        .split(' ')
        .filter(Boolean)
    out.push(v, ...pieces.map(x => (x.indexOf('=') > 0 ? x.slice(x.indexOf('=') + 1) : x)))
    if (pieces.length === 2 && normStr(pieces[0]) === 'basic') {
      const cred = basicCredential(pieces[1]!)
      if (cred === null) return null
      out.push(cred, ...cred.split(':'))
    }
  }
  return out.map(normStr).filter(Boolean)
}
/**
 * FIX-C10V16-P0-1 (R3-05): grant `g` by a named third tenant (neither the owner's nor the foreign prober's tenant, not
 * anonymous / public, not the prober persona or credential) only provisions a FRESH principal the prober is not: a REST
 * collection POST (no id-shaped segment but a {@link kebabWord} context root, no open-grant segment / operation, no verb
 * override, empty query) whose readable JSON object body names no public audience and provisions a login (a concrete mailbox
 * plus a body identifier equal to its local part), and whose readable JSON object response mints >= 1 id the request did not
 * send (the created seat). The prober's own traffic (its persona / credential / tenant; never the
 * third tenant's, which `proberSide` folds in) must carry none of the body's non-numeric identifiers (mailboxes, usernames:
 * a login as the new seat), no body value may name the prober persona / tenant, and no own hop may present a non-numeric minted
 * handle anywhere or a minted id under the grant's own collection path. Any unreadable / cut own exchange links everything
 * (fail closed). A grant on an existing object (an id path segment), one without a mailbox recipient (a role / permission /
 * membership edit by id), a public toggle, or a prober-named / prober-redeemed seat still vetoes.
 */
export function freshThirdTenantSeat(
  g: OracleExchangeLike,
  f: FactExchange,
  ctx: ScopeCtx,
): boolean {
  const t = normStr(g.actorTenant),
    segs = segsOf(g.path),
    req = requestJsonOf(g, ctx.cv),
    r = grantLeaves(g, ctx.cv),
    query = ctx.cv.query(g),
    json = req?.json
  const plain = (v: unknown): v is object => !!v && typeof v === 'object' && !Array.isArray(v)
  if (
    !ctx.proberForeign ||
    isAnonExchange(g) ||
    !t ||
    PUBLIC_TENANTS.has(t) ||
    t === normStr(ctx.owner) ||
    t === ctx.proberTenant ||
    f.transport !== 'rest' ||
    f.method.toUpperCase() !== 'POST' ||
    isMethodOverridden(f) ||
    segs.some(s => (idSeg(s) && !kebabWord(s)) || isOpenGrantSegment(s)) ||
    isOpenGrantSegment(f.opId) ||
    query === null ||
    query.length > 0 ||
    !req ||
    req.form !== undefined ||
    !plain(json) ||
    objectHasPublicAudience(json) ||
    r === null ||
    ctx.cv.response(g) === null ||
    !plain(g.responseJson)
  )
    return false
  const boxes = [...r].filter(mailbox),
    named = [...r].filter(v => idValue(v) && !allDigits(v))
  const minted: Leaves = { vals: new Set(), truncated: false }
  addLeaves(g.responseJson, minted)
  const fresh = [...minted.vals].filter(v => idValue(v) && !r.has(v))
  // A provisioned login: a body identifier equal to a mailbox's local part (an email-only invite stays a veto: an alias of the
  // prober may accept it with an out-of-band token).
  const login = boxes.some(m => r.has(m.slice(0, m.indexOf('@'))))
  if (minted.truncated || !login || fresh.length === 0) return false
  if (
    [...r].some(v =>
      [ctx.prober, ctx.proberTenant].some(p => p.length > 0 && boundedContains(v, p)),
    )
  )
    return false
  const own = proberOwnOf(ctx.probe),
    mine = [ctx.probe, ...ctx.proberLike].filter(
      x => own(x) || normStr(x.actorTenant) === ctx.proberTenant,
    ),
    mineSide = sideOf(mine, ctx.cv)
  // R3-05 review: headers are a carrier too (a minted key / cookie / `Basic` login as the seat); a credential the grant's
  // response headers mint (any non-numeric id-shaped piece its request never sent) joins the minted handles.
  const hit = (hs: readonly string[] | null, v: string): boolean =>
      hs === null || hs.some(h => boundedContains(h, v)),
    sentHeads = headerTokens(ctx.cv.fact(g).requestHeaders),
    mintedHeads = headerTokens(ctx.cv.fact(g).responseHeaders)
  if (sentHeads === null || mintedHeads === null) return false
  const keys = [
    ...fresh,
    ...mintedHeads.filter(v => idValue(v) && !allDigits(v) && !r.has(v) && !sentHeads.includes(v)),
  ]
  const heads = (x: OracleExchangeLike, resp: boolean): string[] | null => {
    const req = headerTokens(ctx.cv.fact(x).requestHeaders),
      res = resp ? headerTokens(ctx.cv.fact(x).responseHeaders) : []
    return req === null || res === null ? null : [...req, ...res]
  }
  if (named.some(v => linked(mineSide, v) || mine.some(x => hit(heads(x, true), v)))) return false
  return !mine.some(x => {
    const xs = segsOf(x.path),
      underGrant = xs.length > segs.length && segs.every((s, i) => xs[i] === s),
      sent = requestLeaves(x, ctx.cv),
      presented = heads(x, false)
    return keys.some(v =>
      allDigits(v)
        ? underGrant && (xs.includes(v) || sent === null || sent.has(v))
        : xs.includes(v) ||
          sent === null ||
          sent.has(v) ||
          hit(presented, v) ||
          linked(sideOf([x], ctx.cv), v),
    )
  })
}
/**
 * SWEEP2-RUN-WIDE-UNATTRIBUTED-GRANT: a hop with no attested seat (persona / tenant empty or public, no credential
 * fingerprint) that sent no credential header on a recorded header plane, as a body-less, query-less safe read (no verb
 * override), answered by a single-`Location` 3xx minting no `Set-Cookie`, seats no principal and commits no grant. R3-05
 * review: no capability to redeem: EVERY path segment (an all-digit / letters-only invite token is one) is route
 * vocabulary an attributed owner-tenant non-prober request also sent. Anything unreadable fails closed (stays a grant).
 */
export function sessionlessRedirect(
  ex: OracleExchangeLike,
  f: FactExchange,
  ctx: ScopeCtx,
): boolean {
  const cv = ctx.cv,
    res = wireHeaderValues(f.responseHeaders),
    q = cv.query(ex),
    routeWord = (s: string): boolean =>
      [...ctx.proof, ...ctx.run].some(
        x =>
          x !== ex &&
          !isAnonExchange(x) &&
          normStr(x.actorTenant) === normStr(ctx.owner) &&
          !ctx.proberLike.includes(x) &&
          segsOf(x.path).includes(s),
      ),
    open = (v: string | null | undefined) => !normStr(v) || PUBLIC_TENANTS.has(normStr(v))
  return (
    open(ex.actorPersona) &&
    open(ex.actorTenant) &&
    !ex.credentialFingerprint &&
    !f.hasAuthHeaders &&
    !wireHeaderValues(f.requestHeaders).malformed &&
    Object.keys(f.requestHeaders).length > 0 &&
    isReplaySafeReadMethod(f.method) &&
    !isMethodOverridden(f) &&
    outcomeIsRedirect(foldStatus(f.status)) &&
    !res.malformed &&
    res.values.get('location')?.length === 1 &&
    !res.values.has('set-cookie') &&
    q?.length === 0 &&
    cv.request(ex).kind === 'none' &&
    segsOf(ex.path).every(routeWord)
  )
}

/** C10V4 review: a canonical REST segment (no dot / percent / matrix / sign / space / backslash spelling to fold). */
export const CANON_SEG_RE = /^[A-Za-z0-9_-]+$/
/** One percent-decode; `null` when undecodable or still percent-encoded (double encoding is ambiguous: fail closed). */
const decodeOnce = (raw: string): string | null => {
  let v: string
  try {
    v = decodeURIComponent(raw)
  } catch {
    return /%[0-9a-f]{2}/i.test(raw) ? null : raw
  }
  return /%[0-9a-f]{2}/i.test(v) ? null : v
}
const NON_ASCII_DIGIT_RE = /(?![0-9])\p{Nd}/u
/** Whole-token value of `v` in every radix whose digit set covers it (2..36). */
const radixValues = (v: string): number[] => {
  let top = 0
  for (const c of v) top = Math.max(top, parseInt(c, 36))
  return Array.from({ length: 35 }, (_, k) => k + 2)
    .filter(r => r > top)
    .map(r => parseInt(v, r))
}
const leadInt = (s: string): string | null => /^[+\s]*0*(\d+)/.exec(s)?.[1] ?? null
const foldId = (s: string): string => s.replace(/[-_]/g, '').replace(/(^|\D)0+(?=\d)/g, '$1')
/**
 * C10V4 review: can token `raw` resolve to proof id `id` on some server? Percent-decoding (still-encoded fails closed), numeric parsing
 * (`04101`, `+4101`, `4101.0`, `4.101e3`, `0x1005`), a leading-integer parse (`4101;v=1`, `4101-slug`), NFKC
 * (full-width digits), a digit-run fold (`4,101`), any-radix reading (`010005`), or a case / separator / zero-pad fold.
 * Any non-ASCII decimal digit fails closed. Over-matching only vetoes.
 */
export function aliasesId(raw: string, id: string): boolean {
  const decoded = decodeOnce(raw)
  if (decoded === null) return true
  const v = normStr(decoded.normalize('NFKC')),
    p = normStr(id)
  // R3-05 round 2: a non-ASCII decimal digit (Arabic-Indic, ...) may parse as the id: fail closed.
  if (NON_ASCII_DIGIT_RE.test(v)) return true
  const dp = /^\d+$/.test(p) ? p.replace(/^0+(?=\d)/, '') : null
  // Numeric proof id: every digit run of `v` folded (`4,101`, `item_4101`), or `v` read whole in any radix (`010005`).
  if (dp !== null && v.replace(/\D/g, '').replace(/^0+(?=\d)/, '') === dp) return true
  if (dp !== null && /^[0-9a-z]+$/.test(v) && radixValues(v).includes(Number(dp))) return true
  const num = (x: string): number | null =>
    x.trim() !== '' && Number.isFinite(Number(x)) ? Number(x) : null
  const nv = num(v),
    lv = leadInt(v)
  return (
    v === p ||
    (nv !== null && nv === num(p)) ||
    (lv !== null && lv === leadInt(p)) ||
    foldId(v) === foldId(p)
  )
}
/** C10V4 review 5: header names and values an exchange carried (`sideOf` reads no headers). */
const headsOf = (x: OracleExchangeLike): string[] =>
  [...Object.entries(x.requestHeaders ?? {}), ...Object.entries(x.responseHeaders ?? {})]
    .flat()
    .map(normStr)
export const headLinked = (x: OracleExchangeLike, v: string): boolean =>
  headsOf(x).some(h => boundedContains(h, v))
/** `coLinked` that also reads both header maps (a `Link` / `X-*-Id` header names an object too). */
export const coLinkedWithHeads = (
  run: readonly OracleExchangeLike[],
  cv: ScopeCustody,
  a: string,
  b: string,
): boolean =>
  run.some(ex => {
    const segs = segsOf(ex.path)
    if (!segs.includes(a) && !segs.includes(b)) return false
    const s = sideOf([ex], cv),
      has = (v: string): boolean => linked(s, v) || headLinked(ex, v)
    return has(a) && has(b)
  })
/** Object keys of a sealed request JSON (`null` when too deep: unenumerable). */
export function keysOf(node: unknown, out: string[], d = 0): string[] | null {
  if (!node || typeof node !== 'object') return out
  if (d > LEAF_DEPTH) return null
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (!Array.isArray(node)) out.push(k)
    if (keysOf(v, out, d + 1) === null) return null
  }
  return out
}
/** Single-pass percent-decode for wire paths / queries / form bodies (total; malformed `%` stays literal). */
export function percentDecode(s: string): string {
  try {
    return decodeURIComponent(s)
  } catch {
    let out = ''
    for (let i = 0; i < s.length; i += 1) {
      const hex = s[i] === '%' ? s.slice(i + 1, i + 3) : ''
      const code = hex.length === 2 ? Number.parseInt(hex, 16) : Number.NaN
      if (!Number.isNaN(code) && hex.toLowerCase() === code.toString(16).padStart(2, '0')) {
        out += String.fromCharCode(code)
        i += 2
      } else out += s[i]!
    }
    return out
  }
}
/**
 * Allow-list (fail closed): only `victim_seed` / `attacker_mutation` mints are issued in-run by construction; a
 * `victim_baseline_id` (adopted pre-existing object id), `grant_seed` (pre-run planted marker), or absent/unknown
 * purpose never is.
 */
const issuedInRunPurpose = (p: string | undefined): boolean =>
  p === 'victim_seed' || p === 'attacker_mutation'
/**
 * `causalGrantProvenanceVeto`'s `hostMinted` set (c60-e6da52db78): in-run purposes only, and never a value the ledger
 * also registers under a pre-existing purpose (a grant-seed-bound `victim_seed` mint shares its planted plaintext).
 */
export function inRunMintedCanaries(
  ledger: NonNullable<ScopeInput['hostMintLedger']>,
): Set<string> {
  // R3-05 review: provenance folds `hostMinted` case, so the pre-existing deny-set must match case-insensitively too.
  const preExisting = new Set(
    ledger.filter(m => !issuedInRunPurpose(m.purpose)).map(m => m.canary.toLowerCase()),
  )
  return new Set(
    ledger
      .filter(
        m =>
          issuedInRunPurpose(m.purpose) &&
          !preExisting.has(m.canary.toLowerCase()) &&
          isHighEntropyTenancyCanary(m.canary),
      )
      .map(m => m.canary),
  )
}
