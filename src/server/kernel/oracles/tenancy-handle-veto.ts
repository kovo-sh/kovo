/** tenancy_canary stage: owner-issued handle detection and provenance (pure, moved verbatim). */
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { selectorValues } from '../fact-graph/builder.ts'
import {
  buildOracleFactGraph,
  isAnonExchange,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  normStr,
  oracleFactId,
  PUBLIC_TENANTS,
  safeSerialize,
} from './tenancy-visibility.ts'
import type { HostCanaryMintRecord, TenancyCanaryExchange } from './tenancy-canary.ts'
import { hasEmptyReqBody, isHighEntropyTenancyCanary } from './tenancy-secondary-fk.ts'
import {
  foldStatus,
  outcomeIsOk,
  outcomeIsRedirect,
  type TypedOutcome,
} from '../support/typed-outcome.ts'
// C-BIND-2G: this stage selects nothing on its own; the tenancy-canary.ts sites that cite its picks bind them
// through `bindEvidence`. New kernel oracle files import the binding module (evidence-binding coverage guard).
import type { RecordedRequest } from '../support/evidence-binding.ts'
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'

/** FP-08: case-folded tokens of raw + percent-decoded text (whole + `.`/`+`/`-` pieces); probe handles need >= 6 chars and a digit
 * or an internal capital (camel / random case, not a Capitalized word). */
const toks = (s: string, floor = false): string[] =>
  `${s} ${s.replace(/%([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)))}`
    .split(/[^\w~.+-]+/)
    .flatMap(c => [c, ...c.split(/[.+-]/)])
    .filter(t => (floor ? t.length >= 6 && (/\d/.test(t) || /[a-z][A-Z]/.test(t)) : t.length > 0))
    .map(t => t.toLowerCase())
const argText = (f: FactExchange): readonly string[] => selectorValues(f) ?? [f.requestBody ?? '']
const reqText = (f: FactExchange): string[] => [
  f.pathAndQuery.split(/[?#]/, 1)[0]!,
  ...argText(f),
  ...Object.values(f.requestHeaders),
]
const wholeArgs = (f: FactExchange): string[] =>
  (selectorValues(f) ?? []).map(t => t.trim().toLowerCase())
/** Issuer side only: JS / JSON escapes (`\\u002F`, `\\x2F`, `\\n`) glued to a handle become separators or their characters. */
const unesc = (s: string): string =>
  `${s} ${s.replace(/\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|\\[nrtbfv]/gi, (_, u?: string, x?: string) =>
    (u ?? x) === undefined ? ' ' : String.fromCharCode(parseInt((u ?? x)!, 16)),
  )}`
function leafVals(n: unknown, out: string[], d = 0): boolean {
  if (typeof n === 'string' || typeof n === 'number') return out.push(String(n)) > 0
  if (!n || typeof n !== 'object') return true
  return d < 8 && Object.values(n as Record<string, unknown>).every(v => leafVals(v, out, d + 1))
}
/** COHORT-B-N1-CLIPPED-JSON-KEYS: a response body that is a STRICT RFC 8259 prefix of a `{` / `[` document cut before its root
 * closes (a recorder-clipped list), read as the {@link leafVals} tree `JSON.parse` would have given: each object becomes the list
 * of its member values (keys dropped, duplicate members all kept). String / number values, incl. one cut at the end, stay leaves; a
 * string in key position (after `{` / `,` in an object), cut or not, is a key. Any grammar deviation, a complete document or
 * trailing text returns `undefined`: the raw text is then tokenized whole (keys included), as before. */
function clippedJsonTree(s: string): unknown[] | undefined {
  const WS = /[ \t\n\r]*/y,
    STR =
      /"((?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*)("|(?:\\(?:u[0-9a-fA-F]{0,3})?)?$)/y,
    ATOM = /[-+.\deE]+|[a-z]+/y,
    NUM = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/
  const at = (re: RegExp, i: number): RegExpExecArray | null => ((re.lastIndex = i), re.exec(s))
  let i = at(WS, 0)![0].length
  if (s[i] !== '{' && s[i] !== '[') return undefined
  const root: unknown[] = [],
    stack: { readonly v: unknown[]; readonly obj: boolean }[] = [{ v: root, obj: s[i] === '{' }]
  let want: 'value' | 'key' | 'colon' | 'next' = s[i++] === '{' ? 'key' : 'value',
    fresh = true
  for (;;) {
    i += at(WS, i)![0].length
    const top = stack.at(-1)
    if (!top) return undefined // root closed: a complete document or trailing text
    if (i >= s.length) return root
    const c = s[i]!
    if ((c === '}' || c === ']') && (c === '}') === top.obj && (want === 'next' || fresh)) {
      stack.pop()
      i++
      want = 'next'
      fresh = false
      continue
    }
    fresh = false
    if (want === 'colon' || want === 'next') {
      if (c !== (want === 'colon' ? ':' : ',')) return undefined
      i++
      want = want === 'next' && top.obj ? 'key' : 'value'
      continue
    }
    if (c === '"') {
      // A closing quote, or the cut end of the text (a dangling escape there is dropped).
      const m = at(STR, i)
      if (!m) return undefined
      if (want === 'value') top.v.push(JSON.parse(`"${m[1]!}"`) as string)
      i += m[0].length
      want = want === 'key' ? 'colon' : 'next'
      continue
    }
    if (want === 'key') return undefined
    if (c === '{' || c === '[') {
      const v: unknown[] = []
      top.v.push(v)
      stack.push({ v, obj: c === '{' })
      i++
      want = c === '{' ? 'key' : 'value'
      fresh = true
      continue
    }
    const atom = at(ATOM, i)?.[0] ?? '',
      cut = i + atom.length >= s.length
    if (/^[a-z]/.test(atom)) {
      if (!['true', 'false', 'null'].some(l => (cut ? l.startsWith(atom) : l === atom)))
        return undefined
    } else if (NUM.test(atom) || (cut && atom !== '' && NUM.test(`${atom}0`))) top.v.push(atom)
    else return undefined
    i += atom.length
    want = 'next'
  }
}
/** C53: cookie values only (`Cookie` pairs; `Set-Cookie` value + attribute values) — names and flags are schema. */
const cookieVals = (v: string, set: boolean): string[] =>
  v.split(set ? /\n|,(?=\s*[^;,=\s]+=)/ : /\n/).flatMap(c =>
    c.split(';').flatMap((p, i) => {
      const eq = p.indexOf('=')
      return eq >= 0 ? [p.slice(eq + 1)] : set && i > 0 ? [] : [p]
    }),
  )
const hdrVals = (h: Readonly<Record<string, string>>): string[] =>
  Object.entries(h).flatMap(([k, v]) => {
    const n = k.toLowerCase()
    return n === 'cookie' || n === 'set-cookie' ? cookieVals(v, n === 'set-cookie') : [v]
  })
/** COHORT-B-HANDLE-VETO-STRUCTURAL-PLANES: HTML form-control declarations (`<input|select|textarea|button ... name="x">`, the
 * WHATWG entry-list names) with the `name` value blanked. The server declares a submission KEY there; it hands over no value. */
const noCtlNames = (s: string): string =>
  s.replace(/<(?:input|select|textarea|button)\b[^>]*>/gi, tag =>
    // Attribute-by-attribute (quoted values atomic): `name=` text inside another attribute's value is never blanked (R3-05 review).
    tag.replace(/([^\s"'>/=]+)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'>]+))?/g, (a, n: string) =>
      n.toLowerCase() === 'name' ? ' ' : a,
    ),
  )
/** Response value + header-value tokens (JSON keys incl. those of a clipped JSON prefix, header names, cookie flags skipped;
 * overflowing bodies count whole). `ctl` also skips HTML form-control names (the issuer plane a key-only redeemer token is
 * matched against). */
function respToks(f: FactExchange, out: Set<string>, ctl = false, issuer = false): Set<string> {
  const raw = f.responseBody ?? '',
    json = f.responseJson !== undefined,
    body = json ? f.responseJson : (clippedJsonTree(raw) ?? raw),
    vals: string[] = []
  if (!(issuer && isFileMediaResponse(f)))
    for (const v of leafVals(body, vals) ? vals : [json ? safeSerialize(body) : raw])
      for (const t of toks(ctl ? noCtlNames(unesc(v)) : unesc(v))) out.add(t)
  for (const v of hdrVals(f.responseHeaders)) for (const t of toks(v)) out.add(t)
  return out
}
/** Whole raw request (path + query, raw / parsed body incl. keys, header names + values). Map keys, query / form keys, header names
 * and cookie names can all carry a handle (R3-05 C53 review): the echo plane of `publicBeforeIssue` and the base of
 * {@link redeemPlanes}, which only re-routes key-only tokens and drops transport / calendar tokens. */
const rawReq = (ex: TenancyCanaryExchange, f: FactExchange): string[] => [
  ...reqText(f),
  f.pathAndQuery,
  ex.path,
  f.requestBody ?? '',
  safeSerialize(f.requestJson),
  safeSerialize(ex.requestBody),
  ...Object.keys(f.requestHeaders),
]
/** Pure ISO-8601 calendar date token (`2026-12-12`): public wall-clock time with a few thousand values per decade, never an
 * issued handle. A date glued to an opaque suffix (`2026-12-12-x9k2m`) stays one whole token and is still matched; an RFC 9110
 * IMF-fixdate header (`Sat, 12 Dec 2026 10:00:00 GMT`) has no token past the floor. */
const ISO_DATE = /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$/
/** Transport addressing, never an issued handle: an IPv4 address literal (`127.0.0.1` loopback, a lab bridge address; at most 32
 * bits, routed, not presented as a credential) or the exchange's own recorded origin hostname. Only the WHOLE host token goes: the
 * labels of a named host (`ws7hq3k9` in `ws7hq3k9.example.test`) and anything after the authority stay scanned. */
const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
const originHost = (origin: string): string =>
  URL.canParse(origin) ? new URL(origin).hostname.toLowerCase() : ''
const reqCt = (f: FactExchange): [string, string] | undefined =>
  Object.entries(f.requestHeaders).find(([k]) => k.trim().toLowerCase() === 'content-type')
const mediaOf = (ct: string): string => ct.split(';', 1)[0]!.trim().toLowerCase()
/** COHORT-B-N1-HANDLE-VETO-MULTIPART-SCHEMA: RFC 7578 §4.2 file content (each `filename=` part of a header-declared
 * `multipart/form-data` envelope) is opaque client-supplied bytes (a shared fixture upload, PDF xref offsets), and the boundary
 * delimiter is client framing: neither is a server-issued handle. ISSUER plane only, and only where {@link argText} falls back
 * to the raw body (undecoded args, e.g. every REST multipart) of an envelope with a file part: the decoded envelope re-joined
 * without delimiters or file bytes (preamble, part headers incl. names / filenames, non-file part bodies, epilogue stay).
 * Decoded args, an undecodable envelope or a body-inferred boundary strip nothing. Redeemer planes are unchanged. */
function issuerArgText(f: FactExchange): readonly string[] {
  const ct = reqCt(f)?.[1] ?? ''
  const env =
    mediaOf(ct) === 'multipart/form-data' && !selectorValues(f)
      ? decodeMultipartEnvelope(ct, f.requestBody ?? '')
      : null
  return env?.boundarySource === 'header' && env.parts.some(p => p.filename !== undefined)
    ? [
        env.preamble,
        ...env.parts.map(p => `${p.rawHeaders}\n${p.filename === undefined ? p.rawBody : ''}`),
        env.epilogue,
      ]
    : argText(f)
}
/** COHORT-B-N1-HANDLE-VETO-MULTIPART-SCHEMA: a response body of ONE declared binary file media type (`application/pdf` or a
 * non-`+xml` image / audio / video / font type) is stored file bytes (a download of an upload), not an issued handle. Issuer plane
 * only: its header values (incl. `Content-Disposition` filenames) stay issued, and a body that parsed as JSON stays issued under any
 * label. The untyped `application/octet-stream` fallback declares no format (a plain-text invite file downloads under it), so its
 * body stays issued (R3-05 review, `r305-handle-veto-octet-stream-text-invite-fp`). */
function isFileMediaResponse(f: FactExchange): boolean {
  const ct = respHdr(f, 'content-type')
  if (f.responseJson !== undefined || ct.length !== 1 || ct[0]!.includes(',')) return false
  const media = mediaOf(ct[0]!),
    [top, sub] = media.split('/')
  return (
    media === 'application/pdf' || (FILE_MEDIA_TOP.has(top ?? '') && !!sub && !sub.endsWith('+xml'))
  )
}
const FILE_MEDIA_TOP: ReadonlySet<string> = new Set(['image', 'audio', 'video', 'font'])
/** [values, keys] of a query string / request body: urlencoded pairs (media-typed), multipart `Content-Disposition` part names
 * (blanked from the raw text, which stays a value), JSON object keys of a structured body (bounded walk). Anything else, or an
 * overflowing walk, is all value, so its keys stay matched as values. */
function bodyPlanes(f: FactExchange): [string[], string[]] {
  const ct = reqCt(f)
  const mt = mediaOf(ct?.[1] ?? ''),
    raw = f.requestBody ?? ''
  if (mt === 'application/x-www-form-urlencoded') return formPlanes(raw)
  if (mt === 'multipart/form-data') {
    // Part names come only from each part's header block (between its declared boundary and the first blank line); a
    // header-shaped line inside a part body is a value (R3-05 review). No boundary parameter => all value.
    const b = /;\s*boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(ct?.[1] ?? ''),
      keys: string[] = []
    if (!b) return [[raw], []]
    const rest = raw.split(`--${b[1] ?? b[2]}`).map((p, i) => {
      const h = p.search(/\r?\n\r?\n/)
      return i === 0 || h < 0
        ? p
        : p
            .slice(0, h)
            .replace(
              /^(content-disposition:[^\r\n]*?[;\s])name\s*=\s*("[^"\r\n]*"|[^;\s]*)/gim,
              (_, pre: string, n: string) => (keys.push(n.replace(/^"|"$/g, '')), pre),
            ) + p.slice(h)
    })
    return [[rest.join(' ')], keys]
  }
  const j = f.requestJson
  if (j === null || typeof j !== 'object') return [[raw], []]
  const vals: string[] = [],
    keys: string[] = []
  return leafVals(j, vals) && jsonKeys(j, keys) ? [vals, keys] : [[safeSerialize(j)], []]
}
const formPlanes = (q: string): [string[], string[]] => {
  const p = [...new URLSearchParams(q)]
  return [p.map(([, v]) => v), p.map(([k]) => k)]
}
function jsonKeys(n: unknown, out: string[], d = 0): boolean {
  if (!n || typeof n !== 'object') return true
  if (!Array.isArray(n)) out.push(...Object.keys(n))
  return d < 8 && Object.values(n as Record<string, unknown>).every(v => jsonKeys(v, out, d + 1))
}
/** COHORT-B-HANDLE-VETO-STRUCTURAL-PLANES redeemer planes. `t`: every {@link rawReq} token except key-only ones; `k`: tokens the
 * request carries ONLY as a query / urlencoded-form / multipart / JSON key (matched against issued values minus HTML form-control
 * names: a key copied from a form declaration is the form schema, a key equal to any issued value still redeems it). Both drop
 * IPv4 literals, the exchange's own origin hostname and pure ISO calendar dates. Every other carrier (path, values, header names
 * and values, cookie names, undecodable bodies) is unchanged. */
function redeemPlanes(ex: TenancyCanaryExchange, f: FactExchange): { t: string[]; k: string[] } {
  const ft = (ss: readonly string[]) => ss.flatMap(s => toks(s, true))
  const [bv, bk] = bodyPlanes(f)
  const qs = [f.pathAndQuery, ex.path].map(p => formPlanes(p.split('#', 1)[0]!.split('?')[1] ?? ''))
  const vals = new Set(
    ft([
      ...[f.pathAndQuery, ex.path].map(p => p.split(/[?#]/, 1)[0]!),
      ...(selectorValues(f) ?? []),
      ...Object.values(f.requestHeaders),
      ...Object.keys(f.requestHeaders),
      ...qs.flatMap(([v]) => v),
      ...bv,
    ]),
  )
  const host = originHost(ex.origin),
    keep = (t: string) => t !== host && !IPV4.test(t) && !ISO_DATE.test(t)
  const keyOnly = new Set(ft([...qs.flatMap(([, k]) => k), ...bk]).filter(t => !vals.has(t)))
  return {
    t: [...new Set(ft(rawReq(ex, f)))].filter(t => keep(t) && !keyOnly.has(t)),
    k: [...keyOnly].filter(keep),
  }
}
const flOf = (ex: TenancyCanaryExchange): number | undefined =>
  typeof ex.factLogSeq === 'number' && Number.isFinite(ex.factLogSeq) ? ex.factLogSeq : undefined
interface At {
  readonly run: boolean
  readonly seq: number | undefined
  readonly fl: number | undefined
}
/** Hop `c` may have redeemed issuer `i`'s handle: host fact-log order when both carry it (ties count), else the timeline rule. */
const mayFollow = (c: At, i: At): boolean =>
  c.fl !== undefined && i.fl !== undefined ? !(c.fl < i.fl) : c.run !== i.run || !(c.seq! < i.seq!)
/** GRAFANA-TENANCY-ANON-HASH: high-entropy host-minted canaries (the verified mutationCanary is a ledger record) are never
 * server-issued handles; weak / formatted ledger values stay candidates. */
export const hostMinted = (ledger: readonly HostCanaryMintRecord[]): string[] =>
  ledger.map(m => m.canary).filter(isHighEntropyTenancyCanary)
const STATIC_MEDIA: ReadonlySet<string> = new Set([
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
  'text/css',
  'application/wasm',
  'application/font-woff',
  'application/font-woff2',
  'application/vnd.ms-fontobject',
])
const STATIC_MEDIA_TOP: ReadonlySet<string> = new Set(['font', 'image', 'audio', 'video'])
/** RFC 9110 §12.5 proactive-negotiation request headers (+ CORS `Origin`): the only `Vary` members a shared static asset may name. */
const NEGOTIATION_VARY: ReadonlySet<string> = new Set([
  'accept',
  'accept-charset',
  'accept-encoding',
  'accept-language',
  'origin',
])
/** RFC 9111 §5.2.2 directives that bar (or force per-request revalidation of) a shared-cache copy. */
const NON_SHARED_CC: ReadonlySet<string> = new Set([
  'private',
  'no-store',
  'no-cache',
  'must-revalidate',
])
const respHdr = (f: FactExchange, n: string): string[] =>
  Object.entries(f.responseHeaders).flatMap(([k, v]) => (k.trim().toLowerCase() === n ? [v] : []))
const hdrMembers = (f: FactExchange, n: string): string[] =>
  respHdr(f, n)
    .join(',')
    .split(',')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean)
/** GRAFANA-TENANCY-ANON-HASH: RFC 9110 / 9111 public static subresource. A plain (no override, empty body) GET / HEAD read that
 * succeeded, sets no cookie, does not redirect, serves ONE script / style / wasm / font / media type, is explicitly shared-cacheable
 * (`public` / `immutable`, no `private` / `no-store` / `no-cache` / `must-revalidate` / zero `max-age` / `s-maxage`) and varies on
 * content negotiation only. The server declares the response identical for every requester, so it can neither issue nor redeem a
 * per-tenant grant. */
function isPublicStaticSubresource(ex: TenancyCanaryExchange, f: FactExchange): boolean {
  const ct = respHdr(f, 'content-type')
  const media = ct.length === 1 && !ct[0]!.includes(',') ? ct[0]!.split(';', 1)[0]!.trim() : ''
  const [top, sub] = media.toLowerCase().split('/')
  const cc = hdrMembers(f, 'cache-control').map(d => {
    const eq = d.indexOf('=')
    return eq < 0
      ? [d, '']
      : [
          d.slice(0, eq).trim(),
          d
            .slice(eq + 1)
            .trim()
            .replace(/^"|"$/g, ''),
        ]
  })
  const names = new Set(cc.map(([n]) => n!))
  return (
    (f.method.toUpperCase() === 'GET' || f.method.toUpperCase() === 'HEAD') &&
    f.isReadOperation === true &&
    !isMethodOverridden(f) &&
    outcomeIsOk(foldStatus(f.status)) &&
    hasEmptyReqBody(ex, f) &&
    !respHdr(f, 'set-cookie').length &&
    !respHdr(f, 'location').length &&
    (STATIC_MEDIA.has(media.toLowerCase()) || (STATIC_MEDIA_TOP.has(top ?? '') && !!sub)) &&
    (names.has('public') || names.has('immutable')) &&
    ![...names].some(n => NON_SHARED_CC.has(n)) &&
    cc.every(([n, v]) => (n !== 'max-age' && n !== 's-maxage') || /^[1-9]\d*$/.test(v!)) &&
    hdrMembers(f, 'vary').every(v => NEGOTIATION_VARY.has(v))
  )
}
type SeenEx = readonly (readonly [TenancyCanaryExchange, FactExchange | undefined])[]
/** GRAFANA-TENANCY-ANON-HASH: `t` was public before any issuer acted. An unauthenticated response (public persona label, no credential
 * fingerprint) carried it at a host fact-log position strictly below EVERY possible issuer hop (any hop but the prober's and a foreign
 * attacker tenant's; one unstamped issuer voids the rule), and no request at or before that response sent it (redirect / session echo;
 * unstamped requests count as earlier). Unstamped anon responses never qualify; an anon prober's sightings are its own. */
function publicBeforeIssue(
  all: SeenEx,
  probe: TenancyCanaryExchange,
  victimT: string,
  attackerP: string,
): (t: string) => boolean {
  const attackerT = normStr(probe.actorTenant),
    unauthed = (ex: TenancyCanaryExchange) =>
      PUBLIC_TENANTS.has(normStr(ex.actorPersona)) && !normStr(ex.credentialFingerprint)
  if (isAnonExchange(probe) || !all.every(([, f]) => f)) return () => false
  let minB = Infinity
  for (const [ex] of all)
    if (
      !unauthed(ex) &&
      normStr(ex.actorPersona) !== attackerP &&
      (normStr(ex.actorTenant) !== attackerT || attackerT === victimT)
    )
      minB = Math.min(minB, flOf(ex) ?? -Infinity)
  if (minB === Infinity) return () => false
  const pre = all.flatMap(([ex, f]) => {
    const fl = flOf(ex)
    return unauthed(ex) && fl !== undefined && fl < minB
      ? [{ fl, got: respToks(f!, new Set()) }]
      : []
  })
  if (!pre.length) return () => false
  const sent = all.map(([ex, f]) => ({
    fl: flOf(ex),
    t: new Set(rawReq(ex, f!).flatMap(s => toks(s, true))),
  }))
  return t =>
    pre.some(
      a => a.got.has(t) && !sent.some(r => r.t.has(t) && !(r.fl !== undefined && r.fl > a.fl)),
    )
}
/** A probe-request handle carried by a victim-tenant (non-attacker persona) response (value / header) or request arg free text, in the
 * round before the probe or run-wide (`priorRunGrants`), is a share / invite / capability handoff unless the anchor request, a victim
 * write (path / whole arg value) or a host-minted canary addressed it. A non-probe public static subresource hop
 * (`isPublicStaticSubresource`) is exempt ONLY for tokens a victim-side public static subresource issued or that were `publicBeforeIssue`:
 * the same token sent by the probe or any other hop is still a handoff. No principal_a-own-visible exemption: principal_a's own inbox can list a handle the victim granted it. */
export function victimIssuedHandle(
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  prior: readonly TenancyCanaryExchange[],
  probe: TenancyCanaryExchange,
  pf: FactExchange,
  anchorF: FactExchange,
  victimT: string,
  attackerP: string,
  bound: readonly string[],
): string | null {
  const side = (ex: TenancyCanaryExchange) =>
    !isAnonExchange(ex) &&
    normStr(ex.actorTenant) === victimT &&
    normStr(ex.actorPersona) !== attackerP
  const priorG = buildOracleFactGraph(prior).exchangesById,
    fact = (g: typeof priorG) => (ex: TenancyCanaryExchange) => g.get(oracleFactId(ex))
  // A public static subresource that does not point at the victim object. A victim-side one stays an issuer: only a static redeemer
  // hop may take its tokens (R3-05 review: the probe or a non-static hop carrying them is a handoff, `c53-tenancy-static-issuer-probe-fp`).
  const vid = toks(bound[0]!)[0] ?? '',
    isStatic = (g: typeof priorG) => (ex: TenancyCanaryExchange) => {
      const f = fact(g)(ex)
      return !!f && isPublicStaticSubresource(ex, f) && !respToks(f, new Set()).has(vid)
    }
  const vsEx = [
    ...pending
      .filter(ex => ex.seq! < probe.seq! && side(ex))
      .map(ex => [fact(graph.exchangesById)(ex), isStatic(graph.exchangesById)(ex)] as const),
    ...prior.filter(side).map(ex => [fact(priorG)(ex), isStatic(priorG)(ex)] as const),
  ]
  const vs = vsEx.flatMap(([f]) => (f ? [f] : []))
  const staticIssuer = new Set(vsEx.flatMap(([f, st]) => (f && st ? [f] : [])))
  const tl = (g: typeof priorG, run: boolean) => (ex: TenancyCanaryExchange) =>
    [fact(g)(ex), { run, seq: ex.seq, fl: flOf(ex) }] as const
  const at = new Map<FactExchange | undefined, At>([
    ...pending.map(tl(graph.exchangesById, false)),
    ...prior.map(tl(priorG, true)),
  ])
  const skip = new Set([
    ...reqText(anchorF).flatMap(s => toks(s)),
    ...bound.flatMap(s => toks(s)),
    ...vs
      .filter(f => f.isReadOperation === false)
      .flatMap(f => [...toks(f.pathAndQuery.split(/[?#]/, 1)[0]!), ...wholeArgs(f)]),
  ])
  // COHORT-B-N1-HANDLE-VETO-MULTIPART-SCHEMA: a body key principal_b itself sent in a write declared the operation schema (an
  // export column header echoing it is schema, not a grant). Key plane only: values and keys principal_b never sent still redeem.
  const schemaKeys = new Set(
    vs
      .filter(f => f.isReadOperation === false)
      .flatMap(f => bodyPlanes(f)[1].flatMap(s => toks(s))),
  )
  const issued = vs.map(f => {
      const whole = new Set(wholeArgs(f))
      const free = () =>
        new Set(
          issuerArgText(f)
            .flatMap(s => toks(s))
            .filter(t => !whole.has(t)),
        )
      const got = respToks(f, free(), false, true),
        data = respToks(f, free(), true, true)
      return { f, at: at.get(f)!, got, data }
    }),
    isIssued = (t: string) => issued.some(i => i.got.has(t))
  // redeemer side: the whole raw request of the probe AND of every non-victim-side hop (round + run-wide) that may have redeemed a
  // handle: its response points at the victim object or sets a cookie (any jar, any status: a denied hop's cookie can be copied into
  // the probe by hand), or a non-DELETE hop succeeded (2xx / 3xx) without returning victim-issued data (opaque grant, not an
  // exploratory leak). Tightening-only.
  const okOrRedirect = (o: TypedOutcome) => outcomeIsOk(o) || outcomeIsRedirect(o)
  const ok = (f: FactExchange) =>
    f.method.toUpperCase() !== 'DELETE' &&
    (f.status == null || okOrRedirect(foldStatus(Math.trunc(f.status)))) &&
    !f.hasTypedDenialError &&
    !isDeniedOrNotFoundFact(f)
  const redeems = (f: FactExchange): boolean =>
    respToks(f, new Set()).has(vid) ||
    Object.keys(f.responseHeaders).some(k => k.toLowerCase() === 'set-cookie') ||
    (ok(f) &&
      ![safeSerialize(f.responseJson ?? f.responseBody), ...Object.values(f.responseHeaders)]
        .flatMap(s => toks(s, true))
        .some(isIssued))
  // A hop redeems only handles issued before it: an issuer later in the SAME timeline (round / run log, raw seq) — or later in the
  // host fact log when both carry `factLogSeq` — echoed the hop's own value. Cross-timeline unordered / equal pairs still count.
  const hop = (g: typeof priorG, run: boolean) => (ex: TenancyCanaryExchange) => {
    const f = fact(g)(ex)
    return f && redeems(f)
      ? [{ run, seq: ex.seq, fl: flOf(ex), ...redeemPlanes(ex, f), staticHop: isStatic(g)(ex) }]
      : []
  }
  const hops = [
    ...pending
      .filter(ex => ex.seq! < probe.seq! && !side(ex))
      .flatMap(hop(graph.exchangesById, false)),
    ...prior.filter(ex => !side(ex)).flatMap(hop(priorG, true)),
  ]
  // The probe always counts (no `fl`): the whole run log is passed because a sibling grant recorded after the probe may have raced
  // ahead of it on the target (R3-05 C53 review: fact-log order only exempts earlier hops, never the probe itself).
  const want = [
    { run: false, seq: Infinity, fl: undefined, ...redeemPlanes(probe, pf), staticHop: false },
    ...hops,
  ].map(c => ({
    ...c,
    t: c.t.filter(t => !skip.has(t)),
    k: c.k.filter(t => !skip.has(t) && !schemaKeys.has(t)),
  }))
  let pub: ((t: string) => boolean) | undefined
  const isPub = (t: string) =>
    (pub ??= publicBeforeIssue(
      [
        ...pending.map(ex => [ex, fact(graph.exchangesById)(ex)] as const),
        ...prior.map(ex => [ex, fact(priorG)(ex)] as const),
      ],
      probe,
      victimT,
      attackerP,
    ))(t)
  const hit = issued.find(i =>
    want.some(c => {
      const free = (t: string) => !(c.staticHop && (staticIssuer.has(i.f) || isPub(t)))
      return (
        mayFollow(c, i.at) &&
        (c.t.some(t => i.got.has(t) && free(t)) || c.k.some(t => i.data.has(t) && free(t)))
      )
    }),
  )
  return hit ? hit.f.exchangeId : null
}
