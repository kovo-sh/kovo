/** tenancy_canary stage: owner-issued handle detection and provenance (pure, moved verbatim). */
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { selectorValues } from '../fact-graph/builder.ts'
import { buildOracleFactGraph } from './tenancy-visibility.ts'
import { isAnonExchange, normStr, PUBLIC_TENANTS } from '../support/tenant-identity.ts'
import {
  isDeniedOrNotFoundFact,
  isMethodOverridden,
} from '../support/tenancy-visibility-helpers.ts'
import { oracleFactId, safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import type { HostCanaryMintRecord, TenancyCanaryExchange } from '../support/tenancy-types.ts'
import {
  hasEmptyReqBody,
  hasPeriodicBody,
  isHighEntropyTenancyCanary,
  isValidBaselineObjectId,
} from './tenancy-secondary-fk.ts'
import {
  foldStatus,
  outcomeIsClientRejection,
  outcomeIsDeniedOrNotFound,
  outcomeIsOk,
  outcomeIsRedirect,
  type TypedOutcome,
} from '../support/typed-outcome.ts'
// C-BIND-2G: `siblingSlotToken` binds the sibling hop to the probe's decoded operation via `bindEvidence`;
// `tenancy-canary.ts` binds its own citations via `bindEvidence`.
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import {
  extractMailboxes,
  isDottedCodeIdentifier,
  isReleaseVersion,
  unrelatedThirdPersonas,
} from '../support/tenancy-grant-provenance.ts'
import { type FactCustodyView, sealFactCustodyView } from '../support/scoped-capability-lattice.ts'
import { credentialHeaderEntries } from '../support/request-credentials.ts'
import { parseQueryPairs } from '../evidence-view/wire-completeness.ts'
import { hostSpanOf, strictlyBeforeByHostOrder } from '../support/host-order.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import {
  FILE_MEDIA_TOP,
  hdrMembers,
  isHeuristicSharedStatic,
  respHdr,
  servesStaticMedia,
  variesOnNegotiationOnly,
} from '../support/tenancy-static-media.ts'
import { type SlotCustody, siblingWriteSlotToken } from '../support/tenancy-sibling-write-slot.ts'
import { priorRoundIdSlot } from '../support/tenancy-prior-round-id-slot.ts'
import {
  isCleanWireRefusal,
  type ResponseEnvelope,
  wireRefusalStanding,
} from '../support/clean-wire-refusal.ts'
import {
  classifyOwnCredOnly,
  type CustodyHop,
  type CustodyReads,
  relAuthVals,
  sealProberCustody,
} from '../support/handle-veto-own-cred.ts'

/** C60-1FILE-HANDLE-VETO: request / response bodies and timeline order come only from a sealed EvidenceView (`legacy_host_window`
 * custody over each timeline's fact graph). A plane the view cannot read (a body kept only pre-parsed, a cut response envelope, an
 * undecoded request the seal does not admit) is BLIND (`null`): a blind issuer or redeemer vetoes; it never feeds an exemption. */
/** A readable request body: its wire text (`''` = none) and the fact graph's own decode of it. */
interface ReqBody {
  readonly text: string
  readonly json: unknown
}
interface Custody {
  readonly req: (f: FactExchange) => ReqBody | null
  /** Complete response wire text (`''` = none, or one kept only pre-parsed); `respLossy`: kept only pre-parsed (never `''`). */
  readonly resp: (f: FactExchange) => string | null
  readonly respLossy: (f: FactExchange) => boolean
  /** `a` surely completed before `b` was sent, both sealed in the same timeline view. */
  readonly before: (a: FactExchange, b: FactExchange) => boolean
}
function sealCustody(timelines: readonly (readonly FactExchange[])[]): Custody {
  // `views`: each fact's timeline view (orders); `reads`: that view, else (refused seal, foreign fact) its own seal.
  const views = new Map<FactExchange, FactCustodyView | null>(),
    reads = new Map<FactExchange, FactCustodyView | null>()
  for (const fs of timelines) {
    const v = fs.length ? sealFactCustodyView(fs) : null
    for (const f of fs) views.set(f, v)
  }
  // The seal admits no statusless exchange (`envelope_absent`), yet one (a timeout / dropped dial may have committed) may carry
  // request and response bytes (R3-05 review: folding its response to '' dropped an issued handle; decoded args dropped a repeated
  // JSON key's shadowed value). Its bodies are read through a seal of the record alone (status unobserved `0`); it never orders.
  const viewOf = (f: FactExchange): FactCustodyView | null => {
    if (!reads.has(f))
      reads.set(
        f,
        f.status === null
          ? sealFactCustodyView([{ ...f, status: 0 }])
          : (views.get(f) ?? sealFactCustodyView([f])),
      )
    return reads.get(f)!
  }
  return {
    req: f => {
      const b = viewOf(f)?.requestPayload(f)
      // An undecoded statusless body (opaque text, a repeated form key, a content-encoded body) stays blind.
      if (f.status === null && !f.decodeSucceeded) return null
      if (b?.kind === 'wire') return { text: b.text, json: b.json }
      return b?.kind === 'none' ? { text: '', json: undefined } : null
    },
    resp: f => {
      // Absent => ''; pre-parsed-only => '' beside `respLossy` (sites read `responseJson`); cut / unsealable => blind.
      const b = viewOf(f)?.responsePayload(f)
      return b?.kind === 'wire' ? b.text : b?.kind === 'none' || b?.kind === 'lossy' ? '' : null
    },
    respLossy: f => viewOf(f)?.responsePayload(f).kind === 'lossy',
    before: (a, b) => {
      const v = views.get(a)
      return !!v && views.get(b) === v && v.before(a, b)
    },
  }
}

/** The sealed response envelope `cx` reads for `f` (`''` = no body; a pre-parsed-only record is lossy, never complete). */
const envelopeOf = (cx: Custody, f: FactExchange): ResponseEnvelope =>
  cx.resp(f) === null
    ? 'unobserved'
    : cx.respLossy(f)
      ? 'pre_parsed_lossy'
      : cx.resp(f)
        ? 'complete'
        : 'absent'
/** FP-08: case-folded tokens of raw + percent-decoded text (whole + `.`/`+`/`-` pieces); probe handles need >= 6 chars and a digit
 * or an internal capital (camel / random case, not a Capitalized word). `dot: false` keeps dotted code identifiers
 * (`isDottedCodeIdentifier`) whole only while still splitting non-code dotted / hyphenated handles (R3-05 review).
 * FIX-C10V16-P0-4: a `%XX` escape is a separator in the raw half, never a token prefix (`filters%5Bdate_range%5D` no longer
 * yields `5bdate_range`); bounded iterative percent-decoding (`pctSteps`) still reads single- and redirect-wrapped
 * double-encoded handles (`ab%2D9f3c2d1e`, `ab%252D9f3c2d1e`, `%253Dpt_9Wq4z7Xk`) whole across encoding depths (R3-05 review). */
const PCT_ESC = /%([0-9a-f]{2})/gi
const pctDecode = (s: string): string =>
  s.replace(PCT_ESC, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
const pctSteps = (s: string): string => {
  if (!s.includes('%')) return s
  let cur = s,
    out = s.replace(PCT_ESC, ' ')
  for (let i = 0; i < 4 && cur.includes('%'); i += 1) {
    const next = pctDecode(cur)
    if (next === cur) break
    out += ` ${next}`
    cur = next
  }
  return out
}
const splitToks = (s: string, dot = true): string[] =>
  pctSteps(s)
    .split(/[^\w~.+-]+/)
    .flatMap(c => [c, ...(dot || !isDottedCodeIdentifier(c) ? c.split(/[.+-]/) : [])])
const toks = (s: string, floor = false, dot = true): string[] =>
  splitToks(s, dot)
    .filter(t => (floor ? t.length >= 6 && (/\d/.test(t) || /[a-z][A-Z]/.test(t)) : t.length > 0))
    .map(t => t.toLowerCase())
/** Random mixed-case handle (`>= 3` `a->A` steps, or `>= 3` capitals across `>= 2` case transitions; zero regexes),
 * distinct from short camelCase (`officeId`, `sortByDate`) and single-acronym (`userURL`, `XMLParser`) param names. */
const isMixedCaseHandle = (s: string): boolean => {
  let up = 0,
    upper = 0,
    trans = 0
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i),
      isUp = c >= 65 && c <= 90,
      isLo = c >= 97 && c <= 122
    if (isUp) upper += 1
    if (i > 0) {
      const p = s.charCodeAt(i - 1),
        pUp = p >= 65 && p <= 90,
        pLo = p >= 97 && p <= 122
      if (pLo && isUp) up += 1
      if ((pLo && isUp) || (pUp && isLo)) trans += 1
    }
  }
  return up >= 3 || (upper >= 3 && trans >= 2)
}
const argText = (cx: Custody, f: FactExchange): readonly string[] | null => {
  const sel = selectorValues(f)
  if (sel) return sel
  const req = cx.req(f)
  return req ? [req.text] : null
}
const reqText = (cx: Custody, f: FactExchange): string[] | null => {
  const args = argText(cx, f)
  return args && [f.pathAndQuery.split(/[?#]/, 1)[0]!, ...args, ...Object.values(f.requestHeaders)]
}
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
 * overflowing bodies count whole). `ctl` also skips HTML form-control names and `.`-split pieces (the issuer plane a key-only
 * redeemer token is matched against). */
function respToks(
  cx: Custody,
  f: FactExchange,
  out: Set<string> | null,
  ctl = false,
  issuer = false,
  dot = !ctl,
): Set<string> | null {
  if (!out) return null
  const json = f.responseJson !== undefined,
    vals: string[] = []
  if (!(issuer && isFileMediaResponse(f))) {
    // The body is read only when it is tokenized: a stored-file download stays readable even when its envelope is cut. A
    // cut JSON envelope whose captured prefix still parses is blind too (R3-05 review: its tail may issue any handle).
    const raw = cx.resp(f)
    if (raw === null) return null
    const body = json ? f.responseJson : (clippedJsonTree(raw) ?? raw)
    for (const v of leafVals(body, vals) ? vals : [json ? safeSerialize(body) : raw])
      for (const t of toks(ctl ? noCtlNames(unesc(v)) : unesc(v), false, dot)) out.add(t)
  }
  for (const v of hdrVals(f.responseHeaders)) for (const t of toks(v, false, dot)) out.add(t)
  return out
}
/** Whole raw request (path + query, raw / parsed body incl. keys, header names + values). Map keys, query / form keys, header names
 * and cookie names can all carry a handle (R3-05 C53 review): the echo plane of `publicBeforeIssue` and the base of
 * {@link redeemPlanes}, which only re-routes key-only tokens and drops transport / calendar tokens. */
function rawReq(cx: Custody, ex: TenancyCanaryExchange, f: FactExchange): string[] | null {
  const text = reqText(cx, f),
    req = cx.req(f)
  return text && req
    ? [
        ...text,
        f.pathAndQuery,
        ex.path,
        req.text,
        safeSerialize(req.json),
        ...Object.keys(f.requestHeaders),
      ]
    : null
}
/** Residual Heuristic (Debt): a pure ISO-8601 calendar date token (`2026-12-12`), public wall-clock time with a few thousand values
 * per decade, read as never an issued handle by shape, not provenance. A date glued to an opaque suffix (`2026-12-12-x9k2m`) stays one whole token and is still matched; an RFC 9110
 * IMF-fixdate header (`Sat, 12 Dec 2026 10:00:00 GMT`) has no token past the floor. */
const ISO_DATE = /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$/
/** Transport addressing, never an issued handle: an IPv4 address literal (`127.0.0.1` loopback, a lab bridge address; at most 32
 * bits, routed, not presented as a credential) or the exchange's own recorded origin hostname. Only the WHOLE host token goes: the
 * labels of a named host (`ws7hq3k9` in `ws7hq3k9.example.test`) and anything after the authority stay scanned. EP-W1 (M2b): value
 * provenance only, never a header by name (a subdomain tenant handle in `Host`, `t9k2q7.app.local`, stays a redeem token). */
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
const isFormFieldKey = (k: string): boolean => {
  if (!k.length) return false
  for (let i = 0; i < k.length; i += 1) {
    const c = k.charCodeAt(i)
    if (
      c <= 32 ||
      c >= 127 ||
      c === 34 || // "
      c === 39 || // '
      c === 59 || // ;
      c === 60 || // <
      c === 62 || // >
      c === 63 || // ?
      c === 92 || // \
      c === 123 || // {
      c === 125 // }
    )
      return false
  }
  return true
}
const parseStrictFormVals = (s: string): string[] | null => {
  const segs = s.split('&').filter(Boolean)
  if (
    !segs.length ||
    !segs.every(p => {
      const eq = p.indexOf('=')
      return eq > 0 && isFormFieldKey(p.slice(0, eq))
    })
  )
    return null
  const parsed = parseQueryPairs(`?${s}`)
  return parsed.kind === 'parsed' && !parsed.secondQuestionMark
    ? parsed.pairs.map(([, v]) => v)
    : null
}
function issuerArgText(cx: Custody, f: FactExchange): readonly string[] | null {
  const ctHdrs = Object.entries(f.requestHeaders).filter(
    ([k]) => k.trim().toLowerCase() === 'content-type',
  )
  const ct = ctHdrs[0]?.[1] ?? ''
  const ctParams = ct
    .split(';')
    .slice(1)
    .map(p => p.trim().toLowerCase())
    .filter(Boolean)
  // FIX-C10V14-P0-1 (R3-05): an undecoded REST urlencoded body issues form VALUES (plus query values) only under ONE unencoded UTF-8
  // Content-Type (no params) whose every `&`-segment is a valid percent-decodable `key=value` pair (no bad `%` or XML/JSON/space key).
  if (
    f.transport === 'rest' &&
    ctHdrs.length === 1 &&
    !ct.includes(',') &&
    !ct.includes('\r') &&
    !ct.includes('\n') &&
    mediaOf(ct) === 'application/x-www-form-urlencoded' &&
    ctParams.every(p => p === 'charset=utf-8') &&
    !selectorValues(f) &&
    !Object.keys(f.requestHeaders).some(k => k.trim().toLowerCase() === 'content-encoding')
  ) {
    const req = cx.req(f)
    if (!req) return null
    const bodyVals = req.text === '' ? [] : parseStrictFormVals(req.text)
    if (req.json === undefined && bodyVals !== null) {
      const q = f.pathAndQuery.split('#', 1)[0]!.split('?').slice(1).join('?')
      const qVals = !q ? [] : (parseStrictFormVals(q) ?? [q])
      return [...bodyVals, ...qVals]
    }
    return argText(cx, f)
  }
  // Stage-5 S3 (R3-05): a raw (non-multipart) upload body of ONE declared binary file media type is opaque client bytes, never
  // a server-issued handle (`isFileMediaType`); a body the graph decoded as JSON, or one under `application/octet-stream`, stays issued.
  if (ctHdrs.length === 1 && isFileMediaType(ct) && !selectorValues(f)) {
    const req = cx.req(f)
    return !req ? null : req.json === undefined ? [] : argText(cx, f)
  }
  if (mediaOf(ct) !== 'multipart/form-data' || selectorValues(f)) return argText(cx, f)
  const req = cx.req(f)
  if (!req) return null
  const env = decodeMultipartEnvelope(ct, req.text)
  return env?.boundarySource === 'header' && env.parts.some(p => p.filename !== undefined)
    ? [
        env.preamble,
        ...env.parts.map(p => `${p.rawHeaders}\n${p.filename === undefined ? p.rawBody : ''}`),
        env.epilogue,
      ]
    : argText(cx, f)
}
/** COHORT-B-N1-HANDLE-VETO-MULTIPART-SCHEMA: a response body of ONE declared binary file media type (`application/pdf` or a
 * non-`+xml` image / audio / video / font type) is stored file bytes (a download of an upload), not an issued handle. Issuer plane
 * only: its header values (incl. `Content-Disposition` filenames) stay issued, and a body that parsed as JSON stays issued under any
 * label. The untyped `application/octet-stream` fallback declares no format (a plain-text invite file downloads under it), so its
 * body stays issued (R3-05 review, `r305-handle-veto-octet-stream-text-invite-fp`). */
function isFileMediaResponse(f: FactExchange): boolean {
  const ct = respHdr(f, 'content-type')
  return f.responseJson === undefined && ct.length === 1 && isFileMediaType(ct[0]!)
}
const isFileMediaType = (ct: string): boolean => {
  if (ct.includes(',')) return false
  const media = mediaOf(ct),
    [top, sub] = media.split('/')
  return (
    media === 'application/pdf' || (FILE_MEDIA_TOP.has(top ?? '') && !!sub && !sub.endsWith('+xml'))
  )
}
/** [values, keys] of a query string / request body: urlencoded pairs (media-typed), multipart `Content-Disposition` part names
 * (blanked from the raw text, which stays a value), JSON object keys of a structured body (bounded walk). Anything else, or an
 * overflowing walk, is all value, so its keys stay matched as values. */
function bodyPlanes(cx: Custody, f: FactExchange): [string[], string[]] | null {
  const ct = reqCt(f),
    req = cx.req(f)
  if (!req) return null
  const mt = mediaOf(ct?.[1] ?? ''),
    raw = req.text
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
  const j = req.json
  if (j === null || typeof j !== 'object') return [[raw], []]
  const vals: string[] = [],
    keys: string[] = []
  return leafVals(j, vals) && jsonKeys(j, keys) ? [vals, keys] : [[safeSerialize(j)], []]
}
const formPlanes = (q: string): [string[], string[]] => {
  const vals: string[] = [],
    keys: string[] = []
  for (const kv of q.split('&')) {
    if (!kv) continue
    // R3-05 review: a bare segment lacking `=` (`/s?sHrKpWmNqX`) is a positional capability value, never a schema key.
    const hasEq = kv.includes('=')
    for (const [k, v] of new URLSearchParams(kv)) {
      if (hasEq) (keys.push(k), vals.push(v))
      else vals.push(k)
    }
  }
  return [vals, keys]
}
/** FIX-C10V16-P0-4: the undecoded `&` / `=` pairs of a query string (a raw `+` or invalid escape stays as sent), so a raw
 * query key is key-only and a raw query value (incl. a bare valueless segment lacking `=`) is a value, like {@link formPlanes}. */
const rawFormPlanes = (q: string): [string[], string[]] => {
  const p = q.split('&').map((kv): [string, string] => {
    const i = kv.indexOf('=')
    return i < 0 ? ['', kv] : [kv.slice(0, i), kv.slice(i + 1)]
  })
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
 * IPv4 literals, the exchange's own origin hostname, pure ISO calendar dates and whole release versions (FIX-C10V16-P0-1:
 * `isReleaseVersion`; their `.` / `-` / `+` pieces stay scanned). Every other carrier (path, values, header names
 * and values, cookie names, undecodable bodies) is unchanged. */
function redeemPlanes(
  cx: Custody,
  ex: TenancyCanaryExchange,
  f: FactExchange,
): { t: string[]; k: string[]; hiK: ReadonlySet<string> } | null {
  const ft = (ss: readonly string[]) => ss.flatMap(s => toks(s, true))
  const planes = bodyPlanes(cx, f),
    raw = rawReq(cx, ex, f)
  if (!planes || !raw) return null
  const [bv, bk] = planes
  const qs = [f.pathAndQuery, ex.path].flatMap(p => {
    const q = p.split('#', 1)[0]!.split('?').slice(1).join('?')
    return [formPlanes(q), rawFormPlanes(q)]
  })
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
    keep = (t: string) => t !== host && !IPV4.test(t) && !ISO_DATE.test(t) && !isReleaseVersion(t)
  const rawKeys = [...qs.flatMap(([, k]) => k), ...bk]
  const keyOnly = new Set(ft(rawKeys).filter(t => !vals.has(t)))
  const hiK = new Set(
    rawKeys
      .flatMap(s => splitToks(s))
      .filter(t => t.length >= 6 && isMixedCaseHandle(t))
      .map(t => t.toLowerCase())
      .filter(t => keyOnly.has(t) && keep(t)),
  )
  return {
    t: [...new Set(ft(raw))].filter(t => keep(t) && !keyOnly.has(t)),
    k: [...keyOnly].filter(keep),
    hiK,
  }
}
const flOf = (ex: TenancyCanaryExchange): number | undefined =>
  typeof ex.factLogSeq === 'number' && Number.isFinite(ex.factLogSeq) ? ex.factLogSeq : undefined
/** A timeline position: the run-wide log (`run`) or the round, its fact (sealed order) and host fact-log stamp. */
interface At {
  readonly run: boolean
  readonly f: FactExchange
  readonly fl: number | undefined
}
/** The legacy custody order under host spans: host fact-log order when both carry it (`fact_log_unsealed`: and the sealed
 * view never ordering `b` first), else the sealed same-timeline view. */
type FactLogCustody = 'fact_log' | 'fact_log_unsealed'
/** QA-55351BC6B n11: `a` provably completed before `b` was sent (`host-order.ts`). The sealed `hostOrder` spans must agree
 * (a straddling, overlapping, malformed or mixed stamped / unstamped pair never orders) over the `custody` order. */
const hostPrecedes = (
  cx: Custody,
  a: Pick<At, 'f' | 'fl'>,
  b: Pick<At, 'f' | 'fl'>,
  custody: FactLogCustody,
): boolean => {
  const arm = (x: Pick<At, 'f' | 'fl'>) => ({
    x,
    span: hostSpanOf(x.f.hostOrder?.sent, x.f.hostOrder?.done),
  })
  return strictlyBeforeByHostOrder(arm(a), arm(b), ({ x }, { x: y }) =>
    x.fl !== undefined && y.fl !== undefined
      ? x.fl < y.fl && (custody === 'fact_log' || !cx.before(y.f, x.f))
      : cx.before(x.f, y.f),
  )
}
/** Hop `c` may have redeemed issuer `i`'s handle unless `c` provably completed before `i` was sent (`hostPrecedes`). The
 * probe (`null`) always may. */
const mayFollow = (cx: Custody, c: At | null, i: At): boolean =>
  !c || !hostPrecedes(cx, c, i, 'fact_log')
/** TENANCY-ANON-HASH: high-entropy host-minted canaries (the verified mutationCanary is a ledger record) are never
 * server-issued handles; weak / formatted ledger values stay candidates. */
/** Stage-5 S3 (R3-05): a host-attested `grant_seed` persona marker (planted by the host, never issued by the server) is skipped
 * too once it clears the baseline-id floor; `victim_baseline_id` records and weak markers stay candidates. */
export const hostMinted = (ledger: readonly HostCanaryMintRecord[]): string[] =>
  ledger
    .filter(
      m =>
        isHighEntropyTenancyCanary(m.canary) ||
        (m.purpose === 'grant_seed' && isValidBaselineObjectId(m.canary)),
    )
    .map(m => m.canary)
/** RFC 9111 §5.2.2 directives that bar (or force per-request revalidation of) a shared-cache copy. */
const NON_SHARED_CC: ReadonlySet<string> = new Set([
  'private',
  'no-store',
  'no-cache',
  'must-understand',
])
/** RFC 9110 IMF-fixdate `Expires` (the only comma a single Set-Cookie may legally carry). */
const IMF_EXPIRES = // @syntactic-regex: RFC 9110 Set-Cookie grammar (IMF-fixdate)
  /;[ \t]*expires=[a-z]{3}, \d{2}[ -][a-z]{3}[ -]\d{2,4} \d{2}:\d{2}:\d{2} gmt[ \t]*(?=;|,|\r|\n|$)/gi
/** Cookie names of `Cookie` (`set: false`, non-empty value only) or `Set-Cookie` field values; a fragment that is not a `name=` pair is `null`. */
function cookieNames(f: FactExchange, set: boolean): (string | null)[] {
  const vs = set
    ? respHdr(f, 'set-cookie').map(v => v.replace(IMF_EXPIRES, ''))
    : Object.entries(f.requestHeaders).flatMap(([k, v]) =>
        k.trim().toLowerCase() === 'cookie' ? [v] : [],
      )
  // @syntactic-regex: RFC 9110 Set-Cookie grammar (field-line / list separators); RFC 6265 `Cookie` pairs
  return vs.flatMap(v =>
    v.split(set ? /\r\n|[\r\n,]/ : /[\r\n;]/).map(c => {
      const first = c.split(';', 1)[0]!,
        eq = first.indexOf('=')
      return eq > 0 && (set || first.slice(eq + 1).trim().length > 0)
        ? first.slice(0, eq).trim().toLowerCase()
        : null
    }),
  )
}
/** Pure ASCII positive integer (`>= 1`, zero regexes). */
const isPositiveAsciiInt = (s: string): boolean => {
  if (!s.length) return false
  let nonZero = false
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i)
    if (c < 48 || c > 57) return false
    if (c > 48) nonZero = true
  }
  return nonZero
}
/** True when an `Expires` value contains a 4-digit year `< 2000` (e.g. `1970` cookie-clearing epoch; zero regexes). */
const isClearedExpires = (s: string): boolean => {
  for (let i = 0; i + 4 <= s.length; i += 1) {
    const prev = i > 0 ? s.charCodeAt(i - 1) : 32
    const next = i + 4 < s.length ? s.charCodeAt(i + 4) : 32
    if (prev >= 48 && prev <= 57) continue
    if (next >= 48 && next <= 57) continue
    let allDigits = true
    for (let k = 0; k < 4; k += 1) {
      const c = s.charCodeAt(i + k)
      if (c < 48 || c > 57) {
        allDigits = false
        break
      }
    }
    if (allDigits && Number(s.slice(i, i + 4)) < 2000) return true
  }
  return false
}
/** Non-empty, non-clearing `Set-Cookie` names an earlier response placed into the jar (rejects empty values, `Max-Age<=0`, or pre-2000 `Expires`). */
function heldSetCookieNames(f: FactExchange): string[] {
  const out: string[] = []
  for (const raw of respHdr(f, 'set-cookie')) {
    const safe = raw.replace(IMF_EXPIRES, m => m.replace(',', ' '))
    for (const entry of safe
      .split('\r\n')
      .flatMap(l => l.split('\n'))
      .flatMap(l => l.split('\r'))
      .flatMap(l => l.split(','))) {
      const parts = entry.split(';')
      const first = parts[0] ?? '',
        eq = first.indexOf('=')
      if (eq <= 0) continue
      const name = first.slice(0, eq).trim().toLowerCase(),
        val = first.slice(eq + 1).trim()
      if (!name || !val) continue
      let cleared = false
      for (const attr of parts.slice(1)) {
        const ae = attr.indexOf('=')
        if (ae <= 0) continue
        const ak = attr.slice(0, ae).trim().toLowerCase(),
          av = attr.slice(ae + 1).trim()
        if (ak === 'max-age' && !isPositiveAsciiInt(av)) cleared = true
        if (ak === 'expires' && isClearedExpires(av)) cleared = true
      }
      if (!cleared) out.push(name)
    }
  }
  return out
}
/** FIX-C10V14-P0-1 (R3-05): an authenticated non-public persona hop (`!isAnonExchange` + `hasAuthHeaders`) whose EVERY `Set-Cookie`
 * re-sets a name its persona jar already held (`held`: its own non-empty request `Cookie` pairs, or a name an earlier same-persona,
 * same-origin response set; the broker injects the jar) is a session roll adding no jar entry: on a typed refusal it fulfilled
 * nothing. An anonymous hop, an empty cookie placeholder, any new name or a non-`name=` fragment keeps the redemption (fail closed). */
const sameCookieRefresh = (
  ex: TenancyCanaryExchange,
  f: FactExchange,
  held: ReadonlySet<string>,
): boolean =>
  !isAnonExchange(ex) &&
  f.hasAuthHeaders &&
  cookieNames(f, true).length > 0 &&
  cookieNames(f, true).every(n => n !== null && n !== '' && held.has(n))
/** RFC 9111 §5.2 `#cache-directive` (`token [ "=" ( token / quoted-string ) ]`) across field lines; fails closed (`null`)
 * on any grammar error (unclosed quote, non-token directive name, malformed separator) so quoted commas, newline-joined
 * headers and semicolon-glued directives never smuggle `public` / `max-age` or hide `private` / `no-store` / `must-revalidate`. */
function parseCacheControl(
  values: readonly string[],
): readonly (readonly [string, string | null])[] | null {
  const token = /[!#$%&'*+\-.^_`|~0-9a-zA-Z]+/y
  const out: [string, string | null][] = []
  for (const raw of values) {
    for (const line of raw.split(/\r\n|[\r\n]/)) {
      let i = 0
      const ws = () => {
        while (i < line.length && (line[i] === ' ' || line[i] === '\t')) i++
      }
      ws()
      while (i < line.length) {
        if (line[i] === ',') {
          i++
          ws()
          continue
        }
        token.lastIndex = i
        const nm = token.exec(line)
        if (!nm) return null
        const name = nm[0].toLowerCase()
        i += nm[0].length
        let val: string | null = null
        if (line[i] === '=') {
          i++
          if (line[i] === '"') {
            i++
            let s = ''
            while (i < line.length && line[i] !== '"') {
              if (line[i] === '\\') {
                i++
                if (i >= line.length) return null
              }
              s += line[i++]
            }
            if (line[i] !== '"') return null
            i++
            val = s
          } else {
            token.lastIndex = i
            const vm = token.exec(line)
            if (!vm) return null
            val = vm[0]
            i += vm[0].length
          }
        }
        out.push([name, val])
        ws()
        if (i < line.length) {
          if (line[i] !== ',') return null
          i++
          ws()
        }
      }
    }
  }
  return out
}
const minBigInt = (vs: readonly bigint[]): bigint => vs.reduce((a, b) => (b < a ? b : a))
/** RFC 9111 §4.2.1 / §4.2.3: when `must-` / `proxy-revalidate` is present, a response whose `Age` header already meets or
 * exceeds its shared-cache freshness lifetime (`min(s-maxage)` if present, else `min(max-age)`) — or carries a malformed
 * `Age` — is already stale and must revalidate on every use (R3-05 review). */
function freshUnderAge(
  f: FactExchange,
  cc: readonly (readonly [string, string | null])[],
): boolean {
  const rawAges = respHdr(f, 'age')
  if (!rawAges.length) return true
  const sMax = cc.flatMap(([n, v]) => (n === 's-maxage' && v ? [BigInt(v)] : []))
  const max = cc.flatMap(([n, v]) => (n === 'max-age' && v ? [BigInt(v)] : []))
  const ttl = sMax.length ? minBigInt(sMax) : minBigInt(max)
  return rawAges
    .flatMap(v => v.split(/\r\n|[\r\n,]/).map(s => s.trim()))
    .every(a => /^(?:0|[1-9]\d*)$/.test(a) && BigInt(a) < ttl)
}
/** TENANCY-ANON-HASH: RFC 9110 / 9111 public static subresource. A plain (no override, empty body) GET / HEAD read that succeeded,
 * sets no cookie, does not redirect, serves ONE script / style / wasm / font / media type, is explicitly shared-cacheable (`public` /
 * `immutable`, no `private` / `no-store` / `no-cache` / `must-understand` / zero `s-maxage`; a zero `max-age` only beside `public` and no
 * `must-` / `proxy-revalidate`: Express `serve-static`'s default `public, max-age=0`, FIX-C10V8-PRIOR-GRANTS-PUBLIC-MAXAGE0; `must-` /
 * `proxy-revalidate` only beside `public`, a present every-positive `max-age` and an `Age` strictly below shared-cache freshness: RFC 9111
 * §4.2 / §5.2.2.2 / §5.2.2.8 bind a STALE copy only, FIX-C10V10-HANDLE-VETO-PUBLIC-MUST-REVALIDATE) and varies on content negotiation
 * only. The server declares the response identical for every requester, so it can neither issue nor redeem a per-tenant grant. */
function isPublicStaticSubresource(ex: TenancyCanaryExchange, f: FactExchange): boolean {
  const cc = parseCacheControl(respHdr(f, 'cache-control'))
  if (!cc) return false
  const names = new Set(cc.map(([n]) => n)),
    reval = names.has('must-revalidate') || names.has('proxy-revalidate'),
    hasPublic = names.has('public'),
    hasImmutable = names.has('immutable')
  return (
    (f.method.toUpperCase() === 'GET' || f.method.toUpperCase() === 'HEAD') &&
    f.isReadOperation === true &&
    !isMethodOverridden(f) &&
    outcomeIsOk(foldStatus(f.status)) &&
    hasEmptyReqBody(f) &&
    !respHdr(f, 'set-cookie').length &&
    !respHdr(f, 'location').length &&
    servesStaticMedia(f) &&
    (hasPublic || hasImmutable) &&
    ![...names].some(n => NON_SHARED_CC.has(n)) &&
    cc.every(([n, v]) => (n !== 'public' && n !== 'immutable') || v === null) &&
    (!reval || (hasPublic && names.has('max-age'))) &&
    cc.every(
      ([n, v]) =>
        (n !== 'max-age' && n !== 's-maxage') ||
        (v !== null &&
          (/^[1-9]\d*$/.test(v) || (n === 'max-age' && v === '0' && hasPublic && !reval))),
    ) &&
    (!reval || freshUnderAge(f, cc)) &&
    variesOnNegotiationOnly(f)
  )
}
/** A replay-safe read: GET / HEAD, an Operation-IR read, no verb override and an empty request body. */
const isSafeRead = (f: FactExchange): boolean =>
  (f.method.toUpperCase() === 'GET' || f.method.toUpperCase() === 'HEAD') &&
  f.isReadOperation === true &&
  !isMethodOverridden(f) &&
  hasEmptyReqBody(f)
/** TENANCY-STATIC-HEURISTIC-FRESHNESS: a {@link isSafeRead} of a heuristically fresh shared-storable asset is static too. */
const isHeuristicStaticRead = (f: FactExchange): boolean =>
  isSafeRead(f) && isHeuristicSharedStatic(f)
/** {@link siblingWriteSlotToken}'s custody reads over `victimIssuedHandle`'s sealed view and fact→exchange index. */
const slotCustody = (
  cx: Custody,
  exOf: ReadonlyMap<FactExchange, TenancyCanaryExchange>,
): SlotCustody => ({
  reqText: f => cx.req(f)?.text ?? null,
  // As `respToks` reads it: a cut / unsealable response is blind; a JSON body is its parsed tree, else the complete wire text.
  respText: f =>
    cx.resp(f) === null
      ? null
      : f.responseJson !== undefined
        ? safeSerialize(f.responseJson)
        : cx.respLossy(f)
          ? null
          : cx.resp(f),
  overridden: isMethodOverridden,
  isShare: f => exOf.get(f)?.isShareOrGrantMutation ?? !exOf.has(f),
})
/** FIX-C10V9-HANDLE-VETO-READONLY-EMPTY: a plain read. An {@link isSafeRead} with no query at all on any recorded spelling
 * (`paths`): a `?` fails closed, so a query-carried capability URL keeps its role. */
const isPlainRead = (f: FactExchange, ...paths: readonly string[]): boolean =>
  isSafeRead(f) && [f.pathAndQuery, ...paths].every(p => !p.includes('?'))
/** FIX-C10V15-P0-2B-HANDLE-VETO-REPLAY-SAFE-GET (R3-05): a credential-less refused REST read. An {@link isSafeRead} (a query is
 * allowed: an exploratory search carries its term there) on REST (never an RPC / framed transport whose 4xx body may carry a
 * partial result) by an anonymous hop (public persona label, no credential fingerprint, no credential / `Cookie` / `Authorization`
 * header and a readable request holding no raw or percent-decoded credential value (`creds`) a credentialed hop sent or received),
 * answered by an integer wire 4xx client rejection with a readable wire body (never one kept only pre-parsed), no cookie and no
 * redirect (`Location` / `Refresh`) (RFC 9110 §9.2.1 / §15.5). It bound no identity, handed no session over and was not fulfilled:
 * it redeemed no token a victim plain READ only listed. A 2xx / 3xx (a fulfilled magic link), a cookie, a redirect, any credential
 * plane, non-REST transport or a blind plane fails closed. */
function isAnonRefusedRead(
  cx: Custody,
  ex: TenancyCanaryExchange,
  f: FactExchange,
  creds: readonly string[],
): boolean {
  return (
    isCredlessRead(cx, ex, f, creds) &&
    Number.isInteger(f.status) &&
    outcomeIsClientRejection(foldStatus(f.status))
  )
}
/** The status-free half of {@link isAnonRefusedRead}: an anonymous credless REST {@link isSafeRead} that set no cookie, did not
 * redirect and has a readable wire body and request holding no credential value (`creds`). */
function isCredlessRead(
  cx: Custody,
  ex: TenancyCanaryExchange,
  f: FactExchange,
  creds: readonly string[],
): boolean {
  const raw = rawReq(cx, ex, f)?.flatMap(s => {
      const once = pctDecode(s),
        plus = pctDecode(s.replaceAll('+', ' '))
      return [
        s.toLowerCase(),
        once.toLowerCase(),
        pctDecode(once).toLowerCase(),
        plus.toLowerCase(),
        pctDecode(plus).toLowerCase(),
      ]
    }),
    body = cx.resp(f)
  return (
    isAnonExchange(ex) &&
    PUBLIC_TENANTS.has(normStr(ex.actorPersona)) &&
    PUBLIC_TENANTS.has(normStr(ex.actorTenant)) &&
    PUBLIC_TENANTS.has(normStr(ex.actorRole)) &&
    ex.isShareOrGrantMutation !== true &&
    !normStr(ex.credentialFingerprint) &&
    !f.hasAuthHeaders &&
    !Object.keys(f.requestHeaders).some(k => {
      const n = k.trim().toLowerCase()
      return n === 'cookie' || n === 'authorization'
    }) &&
    f.transport === 'rest' &&
    isSafeRead(f) &&
    !respHdr(f, 'set-cookie').length &&
    !respHdr(f, 'location').length &&
    !respHdr(f, 'refresh').length &&
    body !== null &&
    (body !== '' || f.responseJson === undefined) &&
    !!raw &&
    !creds.some(v => raw.some(s => s.includes(v)))
  )
}
/** R305-C10-CLIFF2 (R3-05): a fulfilled credless read. An {@link isCredlessRead} answered by an integer wire 2xx (no typed denial
 * / not-found, no response `Authorization`) whose readable request names no mailbox. It carries no identity a grant could bind
 * to: a token that was public before any issuer acted (`publicBeforeIssue`) redeemed through it hands the prober nothing, unless
 * its response relays a fresh value another non-victim hop carries (the caller's relay check) or carries a host canary / non-short
 * victim id (`notMarked`; a short-id bare token, an SVG coordinate or a count, is no witness it served the canary record). */
function isAnonFulfilledRead(
  cx: Custody,
  ex: TenancyCanaryExchange,
  f: FactExchange,
  creds: readonly string[],
): boolean {
  return (
    isCredlessRead(cx, ex, f, creds) &&
    Number.isInteger(f.status) &&
    outcomeIsOk(foldStatus(f.status)) &&
    !f.hasTypedDenialError &&
    !isDeniedOrNotFoundFact(f) &&
    !respHdr(f, 'authorization').length &&
    !(rawReq(cx, ex, f) ?? []).some(s => extractMailboxes(unesc(s)).length > 0)
  )
}
/** R305-C10-CLIFF2 (R3-05): `creds` minus each non-credential request-header value (never `Cookie`, `Authorization` or an
 * attested credential header) that attributed hops of >= 2 distinct named tenants sent (a shared client `User-Agent` /
 * `Accept`): it binds no single principal. Every other value (each Set-Cookie / response `Authorization` value and
 * scheme-stripped form too) still marks a fulfilled credless read as acting for someone. */
function principalBoundCreds(all: SeenEx, creds: readonly string[]): string[] {
  const senders = new Map<string, Set<string>>()
  for (const [e, g] of all) {
    const tn = normStr(e.actorTenant)
    if (!g || isAnonExchange(e) || !tn || PUBLIC_TENANTS.has(tn)) continue
    const credHdr = new Set(credentialHeaderEntries(g).map(([k]) => k.trim().toLowerCase()))
    for (const [k, v] of Object.entries(g.requestHeaders)) {
      const n = k.trim().toLowerCase()
      if (n === 'cookie' || n === 'authorization' || credHdr.has(n)) continue
      const low = v.trim().toLowerCase()
      senders.set(low, (senders.get(low) ?? new Set()).add(tn))
    }
  }
  return creds.filter(v => (senders.get(v)?.size ?? 0) < 2)
}
/** FIX-C10V9-HANDLE-VETO-READONLY-EMPTY: a replay-safe empty-collection read. A {@link isPlainRead} that answered an integer wire
 * 2xx (no typed denial), sets no cookie, does not redirect, and whose complete sealed JSON wire text holds >= 1 array and no scalar at
 * any depth (`{"sessions":[]}`, `[]`; every array empty). The server handed the hop nothing, not even an acknowledgement value. An
 * unread / cut / non-JSON body, `{}`, any leaf (`true`, `null`, an id) or an over-deep tree fails closed. */
function isEmptyCollectionRead(cx: Custody, ex: TenancyCanaryExchange, f: FactExchange): boolean {
  let arrays = 0
  const bare = (v: unknown, d: number): boolean =>
    !!v &&
    typeof v === 'object' &&
    d < 8 &&
    (Array.isArray(v)
      ? (arrays++, v.length === 0)
      : Object.values(v as Record<string, unknown>).every(x => bare(x, d + 1)))
  return (
    isPlainRead(f, ex.path) &&
    Number.isInteger(f.status) &&
    outcomeIsOk(foldStatus(f.status)) &&
    !f.hasTypedDenialError &&
    !isDeniedOrNotFoundFact(f) &&
    !respHdr(f, 'set-cookie').length &&
    !respHdr(f, 'location').length &&
    bare(wireJson(cx.resp(f)), 0) &&
    arrays > 0
  )
}
/** R3-05 review: the JSON of a hop's own sealed response wire text, never its pre-parsed record (a body kept only pre-parsed is
 * blind, and a host decode of a framed non-JSON body may drop what the wire answered). Blind / empty / non-JSON => `undefined`. */
function wireJson(raw: string | null): unknown {
  try {
    return raw ? (JSON.parse(raw) as unknown) : undefined
  } catch {
    return undefined
  }
}
/** FIX-C10V16-P0-1 (R3-05): the schema terms of a victim {@link isSafeRead} issuer (an exploratory projection / sort read such
 * as `?fields=id,displayName`): tokens of the member NAMES of its own complete sealed wire JSON response (bounded walk) that
 * the response never returns as a value or header value. The read stored nothing and the server answered such a term only as
 * structure (response keys are never issued, see {@link respToks}), so its own query naming it hands no one a handle. Any
 * other issuer, a blind / non-JSON / over-deep body, or a term the response also returns as a value keeps every arg term. */
function schemaArgTerms(cx: Custody, f: FactExchange): ReadonlySet<string> {
  const keys: string[] = [],
    json = isSafeRead(f) ? wireJson(cx.resp(f)) : undefined,
    vals = json !== undefined && jsonKeys(json, keys) ? respToks(cx, f, new Set()) : null
  return new Set(vals ? keys.flatMap(k => toks(k)).filter(t => !vals.has(t)) : [])
}
type SeenEx = readonly (readonly [TenancyCanaryExchange, FactExchange | undefined])[]
/** TENANCY-ANON-HASH: `t` was public before any issuer acted. An unauthenticated response (public persona label, no credential
 * fingerprint, no credential request header) carried it at a host fact-log position strictly below EVERY possible issuer hop (any hop but the prober's and a foreign
 * attacker tenant's; one unstamped issuer voids the rule), and no request at or before that response sent it (redirect / session echo;
 * unstamped requests count as earlier). Unstamped anon responses never qualify; an anon prober's sightings are its own.
 * R3-05 review (R305-C10-CLIFF2): `url` is the same rule for a hop's whole request URL ({@link linksUrl}, exact case, both
 * recorded spellings): a fulfilled credless read is identity-free only when it fetched exactly what a public page linked. */
interface PreIssuePublic {
  readonly tok: (t: string) => boolean
  readonly url: (f: FactExchange) => boolean
}
const NO_PUBLIC: PreIssuePublic = { tok: () => false, url: () => false }
function publicBeforeIssue(
  cx: Custody,
  all: SeenEx,
  probe: TenancyCanaryExchange,
  victimT: string,
  attackerP: string,
): PreIssuePublic {
  // R3-05 review: a persona-less hop is unauthenticated only when its fact carries no credential header either (an ad-hoc
  // `Authorization` / jar `Cookie` / attested header no persona vouches for may be the victim's own session).
  const attackerT = normStr(probe.actorTenant),
    unauthed = (ex: TenancyCanaryExchange, f: FactExchange) =>
      PUBLIC_TENANTS.has(normStr(ex.actorPersona)) &&
      !normStr(ex.credentialFingerprint) &&
      !f.hasAuthHeaders
  if (isAnonExchange(probe) || !all.every(([, f]) => f)) return NO_PUBLIC
  // QA-55351BC6B n11: a public response predates every issuer only when it completed before each issuer was sent
  // (`hostPrecedes`). Fact-log stamps are required: an unstamped issuer voids the rule, an unstamped response never qualifies,
  // and an unstamped request always counts as earlier.
  const issuers = all.flatMap(([ex, f]) =>
    !unauthed(ex, f!) &&
    normStr(ex.actorPersona) !== attackerP &&
    (normStr(ex.actorTenant) !== attackerT || attackerT === victimT)
      ? [{ f: f!, fl: flOf(ex) }]
      : [],
  )
  if (!issuers.length || issuers.some(b => b.fl === undefined)) return NO_PUBLIC
  const pre = all.flatMap(([ex, f]) => {
    const at = { f: f!, fl: flOf(ex) }
    if (
      !unauthed(ex, f!) ||
      at.fl === undefined ||
      !issuers.every(b => hostPrecedes(cx, at, b, 'fact_log'))
    )
      return []
    const got = respToks(cx, f!, new Set()),
      text = cx.resp(f!)
    return got && text !== null ? [{ at, got, text, origin: ex.origin }] : []
  })
  if (!pre.length) return NO_PUBLIC
  // A blind request (`t` / `raw` null) may have sent any token or URL.
  const sent = all.map(([ex, f]) => {
    const raw = rawReq(cx, ex, f!)
    return { at: { f: f!, fl: flOf(ex) }, raw, t: raw && new Set(raw.flatMap(s => toks(s, true))) }
  })
  // A request counts as earlier unless it was provably sent after the public response completed.
  const earlier = (a: (typeof pre)[number]['at'], hit: (r: (typeof sent)[number]) => boolean) =>
      sent.some(r => hit(r) && (r.at.fl === undefined || !hostPrecedes(cx, a, r.at, 'fact_log'))),
    exOf = new Map(all.map(([ex, f]) => [f!, ex] as const))
  return {
    tok: t => pre.some(a => a.got.has(t) && !earlier(a.at, r => !r.t || r.t.has(t))),
    // A fulfilled credless read's URL can still name the prober (`?u=<prober id>`, a short id too): its exemption needs the
    // exact URL a public page linked before any issuer acted, not just a public token (R305-C10-CLIFF2 review).
    url: f =>
      exOf.has(f) &&
      [f.pathAndQuery, exOf.get(f)!.path].every(u => {
        const at = u.split('#', 1)[0]!
        return pre.some(
          a =>
            linksUrl(a.text, at, a.origin) &&
            !earlier(a.at, r => !r.raw || r.raw.some(s => s.includes(at))),
        )
      }),
  }
}
/** URL delimiters around a link in markup / CSS / JSON / prose (quote, space, bracket, separator) or the text's edge. */
const LINK_EDGE = ` \t\r\n"'\`<>()[]{},;#`
const linkEdge = (c: string | undefined): boolean => c === undefined || LINK_EDGE.includes(c)
/** R3-05 review (R305-C10-CLIFF2): `text` (raw, `&amp;` and JS / JSON escapes decoded) links exactly the origin-relative `url` (exact case,
 * never a lowercase fold), bare or behind `origin`, bounded by {@link LINK_EDGE} on both sides (an unquoted attribute's `=` before it
 * too): `/l/x?u=42` never matches inside `/l/x?u=420` or `/a/l/x?u=42`. An empty or non-`/` url never matches. */
function linksUrl(text: string, url: string, origin: string): boolean {
  if (!url.startsWith('/')) return false
  const base = origin.endsWith('/') ? origin.slice(0, -1) : origin
  for (const body of [text, unesc(text).replaceAll('&amp;', '&')])
    for (const u of [url, `${base}${url}`])
      for (let i = body.indexOf(u); i >= 0; i = body.indexOf(u, i + 1))
        if ((linkEdge(body[i - 1]) || body[i - 1] === '=') && linkEdge(body[i + u.length]))
          return true
  return false
}
/** A probe-request handle carried by a victim-tenant (non-attacker persona) response (value / header) or request arg free text, in the
 * round before the probe or run-wide (`priorRunGrants`), is a share / invite / capability handoff unless the anchor request, a victim
 * write (path / whole arg value) or a host-minted canary addressed it. A non-probe public static subresource hop
 * (`isPublicStaticSubresource`) is exempt ONLY for tokens a victim-side public static subresource issued or that were `publicBeforeIssue`:
 * the same token sent by the probe or any other hop is still a handoff. No principal_a-own-visible exemption: principal_a's own inbox can list a handle the victim granted it. */
const stripQuotes = (s: string): string =>
  s.length >= 2 && s.startsWith('"') && s.endsWith('"') ? s.slice(1, -1) : s
/** R3-05 review: cookie values (`>= 6` chars, lowercased, raw + RFC 6265 unquoted) from `Cookie` or primary `Set-Cookie` pairs (zero regexes). */
function relCookieVals(
  headers: Readonly<Record<string, string>>,
  headerName: 'cookie' | 'set-cookie',
): string[] {
  const out: string[] = []
  for (const [k, raw] of Object.entries(headers)) {
    if (k.trim().toLowerCase() !== headerName) continue
    const parts =
      headerName === 'set-cookie'
        ? raw
            .replace(IMF_EXPIRES, '')
            .split('\n')
            .flatMap(l => l.split('\r'))
            .flatMap(l => l.split(','))
        : raw
            .split('\n')
            .flatMap(l => l.split('\r'))
            .flatMap(l => l.split(';'))
    for (const part of parts) {
      const pair = headerName === 'set-cookie' ? part.split(';', 1)[0]! : part
      const eq = pair.indexOf('=')
      if (eq <= 0) continue
      const rawVal = pair
          .slice(eq + 1)
          .trim()
          .toLowerCase(),
        val = stripQuotes(rawVal)
      if (rawVal.length >= 6) out.push(rawVal)
      if (val !== rawVal && val.length >= 6) out.push(val)
    }
  }
  return out
}
/** Stage-5 S3 (R3-05): a short decimal victim id (1-3 digits) collides with clocks, sizes and agent / server product versions on
 * transport headers (`Date: 15 Dec`, `Content-Length: 15`, `Chrome/120`). It names the object on every other plane as a bare
 * token: a JSON leaf under any key (`"document": 18`, `"count": 18`), a list element, a dashed key (`DOC-18`), prose, a
 * non-transport header. No structure tells a count from an object reference, so the ambiguity fails closed (R3-05 review). */
const isShortDecimal = (s: string): boolean =>
  s.length >= 1 && s.length <= 3 && [...s].every(c => c >= '0' && c <= '9')
/** RFC 9110 / 9111 transport framing, clock, cache-freshness and agent / server product headers: never an object-id plane. */
const TRANSPORT_HDRS: readonly string[] = [
  'date',
  'content-length',
  'age',
  'keep-alive',
  'server',
  'user-agent',
  'x-runtime',
  'cache-control',
]
const isTransportHdr = (k: string): boolean => {
  const n = k.trim().toLowerCase()
  return TRANSPORT_HDRS.includes(n) || n.startsWith('sec-ch-ua')
}
/** A short `n` as a bare token of any non-transport header value. */
const hdrNamesShort = (h: Readonly<Record<string, string>>, n: string): boolean =>
  Object.entries(h).some(([k, v]) => !isTransportHdr(k) && toks(v).includes(n))
/** A short `n` as a bare token of a body (a JSON body read over its serialization: keys and every leaf). */
const bodyNamesShort = (json: unknown, raw: string, n: string): boolean =>
  toks(unesc(raw)).includes(n) ||
  (json !== undefined && toks(unesc(safeSerialize(json))).includes(n))
/** FIX-HANDLE-VETO-RUN-READ-OWN-CRED: an attested custody slot's whole credential values (cookie values, scheme-stripped
 * `Authorization`, other values; raw + percent-decoded, `>= 6` chars) for {@link classifyOwnCredOnly}. */
const custodyWhole = (k: string, v: string): string[] =>
  (k.toLowerCase() === 'cookie'
    ? relCookieVals({ cookie: v }, 'cookie')
    : relAuthVals({ authorization: v }).concat(v.trim().toLowerCase())
  )
    .flatMap(c => [c, pctDecode(c)])
    .filter(c => c.length >= 6)
/** R3-05 review (FIX-HANDLE-VETO-RUN-READ-OWN-CRED): a response body or header DISPLAYING a whole custody credential value
 * (`classifyOwnCredOnly().whole`) may have issued it (a partner key, an invite cookie the vault later carried): never own. A blind (cut /
 * unreadable, pmr-cf1cea4b9d9c) or pre-parsed-only (lossy, c60-8e9a4966f5) body may display one unseen: shown (fail closed). */
const custodyShown = (cx: Custody, f: FactExchange, whole: readonly string[]): boolean =>
  cx.resp(f) === null ||
  cx.respLossy(f) ||
  [cx.resp(f)!, ...hdrVals(f.responseHeaders)].some(s => {
    const low = pctSteps(unesc(s)).toLowerCase()
    return whole.some(c => low.includes(c))
  })
const isDecimal = (s: string): boolean => s.length > 0 && [...s].every(c => c >= '0' && c <= '9')
const isCanonicalDecimal = (s: string): boolean => isDecimal(s) && (s.length === 1 || s[0] !== '0')
const plainSegs = (p: string): string[] => p.split('/').map(s => pctDecode(s).toLowerCase())
const sameSegs = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])
const escapeJsonPtr = (k: string): string => k.replaceAll('~', '~0').replaceAll('/', '~1')
const scalarMatchesDecimal = (v: unknown, t: string, exact?: string): boolean => {
  if (exact !== undefined && exact.trim().toLowerCase() === t) return true
  if (typeof v !== 'string' && typeof v !== 'number') return false
  const s = String(v).trim().toLowerCase()
  return s === t || (isDecimal(s) && isDecimal(t) && BigInt(s) === BigInt(t))
}
/** A sealed wire JSON body served object `x`: complete, unambiguous (zero duplicate keys anywhere via `parseWireJsonText`)
 * single JSON object holding `x`, never `vid` (incl. zero-padded or exact 64-bit spellings), as a direct scalar member.
 * Non-JSON (HTML / text / XSSI-prefixed / clipped), duplicate keys, lists, or records naming `vid` fail closed (`null`). */
function servedRoot(raw: string, x: string, vid: string): readonly [string, unknown][] | null {
  const wj = parseWireJsonText(raw)
  if (wj.kind !== 'unique') return null
  const root = wj.value
  if (!root || typeof root !== 'object' || Array.isArray(root)) return null
  const own = Object.entries(root as Record<string, unknown>)
  const exactOf = (k: string) => wj.exactNumerals.get(`/${escapeJsonPtr(k)}`)
  return own.some(([k, v]) => scalarMatchesDecimal(v, x, exactOf(k))) &&
    !own.some(([k, v]) => scalarMatchesDecimal(v, vid, exactOf(k)))
    ? own
    : null
}
/** Object `x` owns every canary mark (`canaryMarked`): never a non-short `vid` (`vidMarked`) anywhere (including direct
 * string members), never a JSON key, never a stringified JSON container, never a header, never nested, and each direct
 * canary string spelled once verbatim on the wire. */
function marksOwnedBy(
  f: FactExchange,
  raw: string,
  own: readonly [string, unknown][],
  canaryMarked: (s: string) => boolean,
  vidMarked: (s: string) => boolean,
): boolean {
  const anyMarked = (s: string) => canaryMarked(s) || vidMarked(s)
  if (vidMarked(raw) || (f.responseJson !== undefined && vidMarked(safeSerialize(f.responseJson))))
    return false
  if (Object.values(f.responseHeaders).some(anyMarked)) return false
  if (own.some(([k]) => anyMarked(k))) return false
  const isJsonContainer = (s: string) => {
    const p = wireJson(s)
    return !!p && typeof p === 'object'
  }
  const mine = (v: unknown) =>
    typeof v === 'string' && canaryMarked(v) && !vidMarked(v) && !isJsonContainer(v)
  const lits = own.flatMap(([, v]) => (mine(v) ? [JSON.stringify(v)] : []))
  return (
    !anyMarked(safeSerialize(Object.fromEntries(own.filter(([, v]) => !mine(v))))) &&
    !anyMarked(lits.reduce((r, l) => r.replace(l, '""'), raw))
  )
}
/** FIX-TENANCY-SIBLING-SLOT-READ (R3-05): a short decimal victim id names the victim object on any bare body token, so a prober's
 * earlier read of a sibling the victim created (round 1: `POST /p/7/c` issuing `9093001`, then `GET /p/7/c/9093001`) read as a
 * redeemer. Sibling id `x` is exempt for that one hop iff it is the probe's own REST op on a sibling: same prober persona + tenant +
 * credential fingerprint + origin + method, no share/grant flag, a plain read on both (no query / fragment / matrix `;`, empty body,
 * no override, consistent `path` / `pathAndQuery`), segments equal except the probe's unique victim-id slot, canonical decimal `x`
 * distinct from `vid` and absent from request headers, an integer 2xx naming no denial, no cookie / authorization / redirect /
 * refresh header, a complete unambiguous sealed wire JSON object serving `x` ({@link servedRoot}), and zero non-short `vid` refs or
 * marks outside `x`'s own direct non-JSON canary string members ({@link marksOwnedBy}). A non-decimal `vid` admits only a run-wide
 * hop whose `x` `role` proves a strictly earlier object id of `vid`'s role (`priorRoundIdSlot`). Else redeems as before. */
function siblingSlotToken(
  cx: Custody,
  ex: TenancyCanaryExchange,
  f: FactExchange,
  probe: TenancyCanaryExchange,
  pf: FactExchange,
  vid: string,
  ownBound: boolean,
  marks: readonly string[],
  short: boolean,
  role: ((x: string) => boolean) | null,
): string | null {
  const sameProber =
    ownBound &&
    !isAnonExchange(ex) &&
    normStr(ex.actorPersona) === normStr(probe.actorPersona) &&
    normStr(ex.actorTenant) === normStr(probe.actorTenant) &&
    normStr(ex.credentialFingerprint) === normStr(probe.credentialFingerprint)
  const canaryMarked = (s: string) => {
    const g = new Set(toks(unesc(s)))
    return marks.some(t => g.has(t))
  }
  const vidMarked = (s: string) => !short && vid !== '' && toks(unesc(s)).includes(vid)
  const raw = cx.resp(f),
    dec = isDecimal(vid)
  if (!sameProber || raw === null || cx.respLossy(f) || (!dec && !role)) return null
  if (
    ex.isShareOrGrantMutation === true ||
    f.transport !== 'rest' ||
    pf.transport !== 'rest' ||
    normStr(ex.origin) !== normStr(probe.origin)
  )
    return null
  if (!isPlainRead(f, ex.path) || !isPlainRead(pf, probe.path) || !Number.isInteger(f.status))
    return null
  if (
    [f.pathAndQuery, ex.path, pf.pathAndQuery, probe.path].some(
      p => p.includes('#') || p.includes(';'),
    )
  )
    return null
  if (!outcomeIsOk(foldStatus(f.status)) || f.hasTypedDenialError || isDeniedOrNotFoundFact(f))
    return null
  if (['set-cookie', 'authorization', 'location', 'refresh'].some(n => respHdr(f, n).length))
    return null
  const a = plainSegs(pf.pathAndQuery),
    b = plainSegs(f.pathAndQuery),
    diff = a.flatMap((s, i) => (s === b[i] ? [] : [i]))
  const x =
    bindEvidence([operationRequirement(pf, f)]).bound &&
    sameSegs(a, plainSegs(probe.path)) &&
    sameSegs(b, plainSegs(ex.path)) &&
    diff.length === 1 &&
    a.length === b.length &&
    a[diff[0]!] === vid &&
    a.filter(s => s === vid).length === 1
      ? b[diff[0]!]!
      : ''
  if (dec ? !isCanonicalDecimal(x) || BigInt(x) === BigInt(vid) : !role?.(x)) return null
  if (dec && !bodyNamesShort(f.responseJson, raw, x)) return null
  if (Object.entries(f.requestHeaders).some(([k, v]) => toks(k).includes(x) || toks(v).includes(x)))
    return null
  const own = servedRoot(raw, x, vid)
  return own !== null && marksOwnedBy(f, raw, own, canaryMarked, vidMarked) ? x : null
}
// FIX-C10V15-P0-2B (R3-05): every Set-Cookie / response Authorization value (`>= 6` chars) from ANY hop (incl. anonymous login) plus
// each request-header value a credentialed hop sent (scheme-stripped, unquoted, pct-decoded too): an anon hop carrying one acts as it.
function relayableCreds(seen: SeenEx): string[] {
  return [
    ...new Set(
      seen.flatMap(([e, g]) => {
        if (!g) return []
        const authed =
          !isAnonExchange(e) ||
          !PUBLIC_TENANTS.has(normStr(e.actorPersona)) ||
          !PUBLIC_TENANTS.has(normStr(e.actorTenant)) ||
          !PUBLIC_TENANTS.has(normStr(e.actorRole)) ||
          g.hasAuthHeaders ||
          !!normStr(e.credentialFingerprint)
        return [
          ...relCookieVals(g.responseHeaders, 'set-cookie'),
          ...relAuthVals(g.responseHeaders),
          ...(authed ? [...hdrVals(g.requestHeaders), ...relAuthVals(g.requestHeaders)] : []),
        ]
          .flatMap(v => {
            const low = v.trim().toLowerCase(),
              unq = stripQuotes(low)
            return [low, pctDecode(low), unq, pctDecode(unq)]
          })
          .filter(v => v.length >= 6)
      }),
    ),
  ]
}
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
  const probeFp = normStr(probe.credentialFingerprint)
  const side = (ex: TenancyCanaryExchange) =>
    !isAnonExchange(ex) &&
    normStr(ex.actorTenant) === victimT &&
    normStr(ex.actorPersona) !== attackerP
  const third = (ex: TenancyCanaryExchange) =>
    !isAnonExchange(ex) &&
    normStr(ex.actorPersona) !== attackerP &&
    (!probeFp || normStr(ex.credentialFingerprint) !== probeFp) &&
    normStr(ex.actorTenant) !== victimT &&
    normStr(ex.actorTenant) !== normStr(probe.actorTenant)
  const priorGraph = buildOracleFactGraph(prior),
    priorG = priorGraph.exchangesById,
    cx = sealCustody([graph.exchanges, priorGraph.exchanges]),
    fact = (g: typeof priorG) => (ex: TenancyCanaryExchange) => g.get(oracleFactId(ex))
  // A round hop before the probe: every one the sealed round view does not prove the probe completed before (fail closed).
  const pfAt = graph.exchangesById.get(pf.exchangeId) ?? pf
  const preProbe = (ex: TenancyCanaryExchange): FactExchange | undefined => {
    const f = fact(graph.exchangesById)(ex)
    return f && f.exchangeId !== pf.exchangeId && !cx.before(pfAt, f) ? f : undefined
  }
  // A public static subresource that does not point at the victim object. A victim-side one stays an issuer: only a static redeemer
  // hop may take its tokens (R3-05 review: the probe or a non-static hop carrying them is a handoff, `c53-tenancy-static-issuer-probe-fp`).
  const vid = toks(bound[0]!)[0] ?? '',
    short = isShortDecimal(vid)
  // A short `vid` on the response's non-transport planes (`null` = blind). Every body, binary media too, is read: a file download
  // can carry the victim object (R3-05 review: a PDF / PNG export holding the canary title ties; a cut one stays blind).
  const respNamesShort = (f: FactExchange): boolean | null => {
    if (hdrNamesShort(f.responseHeaders, vid)) return true
    const raw = cx.resp(f)
    return raw === null ? null : bodyNamesShort(f.responseJson, raw, vid)
  }
  const namesVid = (f: FactExchange): boolean | null =>
    short ? respNamesShort(f) : (respToks(cx, f, new Set())?.has(vid) ?? null)
  const isStatic = (ex: TenancyCanaryExchange, f: FactExchange | undefined) =>
    !!f && isPublicStaticSubresource(ex, f) && namesVid(f) === false
  // QA 8e3ea2a05 + R3-05 review: a hop points at the victim object through `vid` (any entropy, media-type agnostic) or a host-minted
  // canary (`marks`); without `vid`, `tied()` dropped small-int run-wide share claims with camelCase query keys (`?grantCode=1`) that
  // `redeems()` admitted via `got.has(vid)`. Stage-5 S3: a short `vid` is matched off transport headers only (`resp/reqNamesShort`).
  const marks = bound.filter(isHighEntropyTenancyCanary).flatMap(b => toks(b)),
    pointsAt = (got: ReadonlySet<string>) =>
      (vid !== '' && !short && got.has(vid)) || marks.some(t => got.has(t))
  // By a host canary or a non-short `vid` only (R305-C10-CLIFF2 `notMarked`: a short-id bare token is no witness).
  const respPointsAtMark = (f: FactExchange, got: ReadonlySet<string>): boolean => {
    if (pointsAt(got)) return true
    const raw = f.responseJson !== undefined ? safeSerialize(f.responseJson) : cx.resp(f)
    return raw !== null && pointsAt(new Set(toks(unesc(raw))))
  }
  const respPointsAt = (f: FactExchange, got: ReadonlySet<string>): boolean =>
    (short && respNamesShort(f) !== false) || respPointsAtMark(f, got)
  // A short `vid` on the request's `rawReq` planes minus transport header values; a blind body names it.
  const reqNamesShort = (ex: TenancyCanaryExchange, f: FactExchange): boolean => {
    const r = cx.req(f)
    return (
      !r ||
      [...(argText(cx, f) ?? []), f.pathAndQuery, ex.path, ...Object.keys(f.requestHeaders)].some(
        p => toks(p).includes(vid),
      ) ||
      hdrNamesShort(f.requestHeaders, vid) ||
      bodyNamesShort(r.json, r.text, vid)
    )
  }
  const vsEx = [
    ...pending.filter(side).map(ex => [preProbe(ex), ex] as const),
    ...prior.filter(side).map(ex => [fact(priorG)(ex), ex] as const),
  ].map(([f, ex]) => [f, isStatic(ex, f)] as const)
  const vs = vsEx.flatMap(([f]) => (f ? [f] : []))
  const staticIssuer = new Set(vsEx.flatMap(([f, st]) => (f && st ? [f] : [])))
  const tl = (g: typeof priorG, run: boolean) => (ex: TenancyCanaryExchange) => {
    const f = fact(g)(ex)
    return f ? [[f, { run, f, fl: flOf(ex) }] as const] : []
  }
  const at = new Map<FactExchange, At>([
    ...pending.flatMap(tl(graph.exchangesById, false)),
    ...prior.flatMap(tl(priorG, true)),
  ])
  // A blind anchor body skips nothing (path and header values still do).
  const anchorText = reqText(cx, anchorF) ?? [
    anchorF.pathAndQuery.split(/[?#]/, 1)[0]!,
    ...Object.values(anchorF.requestHeaders),
  ]
  const skip = new Set([
    ...anchorText.flatMap(s => toks(s)),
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
      .flatMap(f => (bodyPlanes(cx, f)?.[1] ?? []).flatMap(s => toks(s))),
  )
  // A blind issuer (`got` / `data` null) may have issued any handle. EP-W0 (R3-05): a complete clean wire refusal issued its
  // response only (every header incl. each Set-Cookie value, whole body), never its refused request arguments; a cut one is blind.
  const issued = vs.map(f => {
      const whole = new Set(wholeArgs(f)),
        schema = schemaArgTerms(cx, f),
        standing = wireRefusalStanding(f, 'denied_or_not_found', envelopeOf(cx, f)).kind
      const free = (dot: boolean) => {
        const args = standing === 'refused_complete' ? [] : issuerArgText(cx, f)
        return (
          args &&
          new Set(
            args.flatMap(s => toks(s, false, dot)).filter(t => !whole.has(t) && !schema.has(t)),
          )
        )
      }
      // FIX-C10V14-P0-2: the value plane keeps dotted code identifiers whole, like the key plane (`data`).
      const got = standing === 'blind' ? null : respToks(cx, f, free(false), false, true, false),
        data = standing === 'blind' ? null : respToks(cx, f, free(false), true, true)
      return { f, at: at.get(f)!, got, data }
    }),
    // Only what an issuer was SEEN to issue makes a hop's response "victim-issued data" (a blind issuer never exempts a hop).
    isIssued = (t: string) => issued.some(i => i.got?.has(t))
  // Redeemer side: the whole raw request of the probe AND of each non-victim-side hop (round + run-wide) that may have redeemed a handle:
  // its response points at the victim object or sets a cookie (any name / jar / status: a denied hop's cookie can be hand-copied into
  // the probe; only a same-persona session roll on a clean refusal is exempt), or a non-DELETE hop succeeded (2xx / 3xx) without
  // victim-issued data (opaque grant, not an exploratory leak). A blind response redeems. `isEmptyCollectionRead` / `isAnonRefusedRead`
  // hops redeem victim write-issued handles only (`replaySafe`: `empty` takes no token a query read issued, `credless` does).
  const okOrRedirect = (o: TypedOutcome) => outcomeIsOk(o) || outcomeIsRedirect(o)
  const ok = (f: FactExchange) =>
    f.method.toUpperCase() !== 'DELETE' &&
    (f.status == null || okOrRedirect(foldStatus(Math.trunc(f.status)))) &&
    !f.hasTypedDenialError &&
    !isDeniedOrNotFoundFact(f)
  // FIX-C10V13-P0-2 / EP-W0 (R3-05): a clean wire refusal (`isCleanWireRefusal`: complete REST 401 / 403 / 404, no Location, never
  // RPC/framed) setting no cookie was not fulfilled (RFC 9110 §15.5); other statuses (400/409/5xx/none) stand.
  const seen: SeenEx = [
    ...pending.map(ex => [ex, fact(graph.exchangesById)(ex)] as const),
    ...prior.map(ex => [ex, fact(priorG)(ex)] as const),
  ]
  const exOf = new Map(seen.flatMap(([ex, f]) => (f ? [[f, ex] as const] : [])))
  // FIX-C10V14-P0-1 (R3-05): cookie names `ex`'s persona jar held when `f` was sent: its non-empty request `Cookie` pairs plus every
  // non-clearing cookie an earlier same-persona/tenant/origin/fingerprint response set (`hostPrecedes`).
  const held = (ex: TenancyCanaryExchange, f: FactExchange): Set<string> => {
    if (isAnonExchange(ex)) return new Set()
    const p = normStr(ex.actorPersona),
      exTenant = normStr(ex.actorTenant),
      exOrigin = normStr(ex.origin),
      exFp = normStr(ex.credentialFingerprint),
      h = at.get(f),
      own = ([e, g]: SeenEx[number]) => {
        const a =
          g &&
          g !== f &&
          !isAnonExchange(e) &&
          normStr(e.actorPersona) === p &&
          normStr(e.actorTenant) === exTenant &&
          normStr(e.origin) === exOrigin &&
          normStr(e.credentialFingerprint) === exFp
            ? at.get(g)
            : undefined
        return !!a && !!h && hostPrecedes(cx, a, h, 'fact_log_unsealed')
      }
    const set =
      p && !PUBLIC_TENANTS.has(p) ? seen.filter(own).flatMap(([, g]) => heldSetCookieNames(g!)) : []
    return new Set([...cookieNames(f, false), ...set].filter((n): n is string => !!n))
  }
  // FIX-C10V14-P0-1 (R3-05): on a typed refusal a same-persona session roll (`sameCookieRefresh`) fulfilled nothing either. Any
  // other status keeps its Set-Cookie a redemption (`r305-c10v3-rc1-html-invite-redeem-setcookie-fp`: a 200 roll may carry the grant).
  // QA 8e3ea2a05 (split-brain) + R3-05 review: a response naming `vid` (body value, JSON map key, header) redeems whatever its media
  // type or method: a media-type sniff cannot tell an HTML small-int share claim page from an unrelated asset (fail closed, veto).
  const redeems = (ex: TenancyCanaryExchange, f: FactExchange): boolean => {
    const text = cx.resp(f),
      got = respToks(cx, f, new Set()),
      ownReq = rawReq(cx, ex, f),
      host = originHost(ex.origin),
      nonNoise = (t: string) =>
        t !== host && !IPV4.test(t) && !ISO_DATE.test(t) && !isReleaseVersion(t),
      isRedir =
        outcomeIsRedirect(foldStatus(f.status)) ||
        respHdr(f, 'location').length > 0 ||
        respHdr(f, 'refresh').length > 0
    return (
      !(
        isCleanWireRefusal(f, 'denied_or_not_found', envelopeOf(cx, f)) &&
        (!respHdr(f, 'set-cookie').length || sameCookieRefresh(ex, f, held(ex, f)))
      ) &&
      (text === null ||
        !got ||
        !ownReq ||
        respPointsAt(f, got) ||
        isRedir ||
        respHdr(f, 'authorization').length > 0 ||
        respHdr(f, 'set-cookie').length > 0 ||
        (ok(f) &&
          ![safeSerialize(f.responseJson ?? text), ...Object.values(f.responseHeaders)]
            .flatMap(s => toks(s, true))
            .some(t => nonNoise(t) && isIssued(t))))
    )
  }
  const creds = relayableCreds([...seen, [probe, pf] as const])
  const boundCreds = principalBoundCreds([...seen, [probe, pf] as const], creds)
  const respRawVals = (f: FactExchange): string[] => {
    const respRaw = cx.resp(f)
    if (respRaw === null) return []
    const leaves: string[] = []
    if (f.responseJson === undefined || !leafVals(f.responseJson, leaves)) leaves.push(respRaw)
    return [...leaves, ...hdrVals(f.responseHeaders)]
      .map(s => s.trim().toLowerCase())
      .filter(s => s.length >= 6)
  }
  // FIX-C10V17-P0-4A (R3-05): a run-wide hop is tied to the settling round when it may have mutated state (any Set-Cookie
  // / response Authorization, redirect, share/grant flag, any op but a safe read), touched the bound object (probe path or subpath, a
  // request / response carrying the victim id or a canary), or handed the probe a handle or relayed credential; any blind plane ties.
  // An untied safe read never redeems a bare identifier-shaped KEY (`officeId=`) a benign victim read displayed (`hit`); a handle-grade
  // key still does. FIX-HANDLE-VETO-RUN-READ-OWN-CRED: `modOwn` ties modulo `own` (classifyOwnCredOnly); a blind body still ties.
  // EP-W1 (M2b): `modOwn` never ties on a short `vid` bare token (decoupled: it says nothing about where the credential came from).
  const normPath0 = (f: FactExchange): string => {
    let p = f.pathAndQuery.split(/[?#]/, 1)[0]!.toLowerCase()
    while (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1)
    return p
  }
  const probePlanes = redeemPlanes(cx, probe, pf),
    probePath0 = normPath0(pf),
    probeCreds = [
      ...relAuthVals(pf.requestHeaders),
      ...relCookieVals(pf.requestHeaders, 'cookie'),
      ...credentialHeaderEntries(pf)
        .filter(([k]) => k !== 'authorization' && k !== 'cookie')
        .map(([, v]) => v.toLowerCase())
        .filter(v => v.length >= 6),
    ],
    probeToks =
      probePlanes &&
      new Set([...probePlanes.t, ...probePlanes.k, ...probeCreds].filter(t => !skip.has(t)))
  const ownBound = !isAnonExchange(probe) && normStr(probe.actorPersona) === attackerP && !!probeFp
  const oc = classifyOwnCredOnly(pf, ownBound ? rawReq(cx, probe, pf) : null, toks, custodyWhole),
    own = oc.kind === 'auth_header_only' ? oc.own : new Set<string>(),
    whole = oc.kind === 'auth_header_only' ? oc.whole : []
  const tied = (ex: TenancyCanaryExchange, f: FactExchange, modOwn = false): boolean => {
    const got = respToks(cx, f, new Set()),
      req = rawReq(cx, ex, f),
      fp = normPath0(f),
      pt = (t: string) => probeToks!.has(t) && !(modOwn && own.has(t))
    return (
      !got ||
      !req ||
      !probeToks ||
      (modOwn && custodyShown(cx, f, whole)) ||
      ex.isShareOrGrantMutation === true ||
      !isSafeRead(f) ||
      !Number.isInteger(f.status) ||
      outcomeIsRedirect(foldStatus(f.status)) ||
      (!modOwn && respHdr(f, 'set-cookie').length > 0) ||
      respHdr(f, 'authorization').length > 0 ||
      respHdr(f, 'location').length > 0 ||
      respHdr(f, 'refresh').length > 0 ||
      fp === probePath0 ||
      (probePath0 !== '/' && fp.startsWith(`${probePath0}/`)) ||
      (modOwn ? respPointsAtMark(f, got) : respPointsAt(f, got)) ||
      pointsAt(new Set(req.flatMap(r => toks(r)))) ||
      (short && !modOwn && reqNamesShort(ex, f)) ||
      [...got].some(pt) ||
      respRawVals(f).some(pt)
    )
  }
  const notMarked = (f: FactExchange): boolean => {
    const got = respToks(cx, f, new Set())
    return !!got && !respPointsAtMark(f, got)
  }
  // A hop redeems only handles issued before it: an issuer later in the SAME timeline (round / run log, sealed host order) — or
  // later in the host fact log when both carry `factLogSeq` — echoed the hop's own value. Cross-timeline pairs still count.
  const idView = {
    ...slotCustody(cx, exOf),
    resp: (g: FactExchange) => (cx.respLossy(g) ? null : cx.resp(g)),
    precedes: (a: FactExchange, b: FactExchange) =>
      !!at.get(a) && !!at.get(b) && hostPrecedes(cx, at.get(a)!, at.get(b)!, 'fact_log'),
  }
  const role = (run: boolean, f: FactExchange) =>
    run ? (x: string) => priorRoundIdSlot(idView, anchorF, issued, f, vid, x) : null
  const hop = (run: boolean) => (ex: TenancyCanaryExchange, f: FactExchange | undefined) =>
    f && redeems(ex, f)
      ? [
          {
            at: { run, f, fl: flOf(ex) },
            planes: redeemPlanes(cx, ex, f),
            // A heuristic shared asset (a minified bundle) is tied by a host mark / non-short `vid`, never a chance short decimal.
            staticHop: isStatic(ex, f) || (isHeuristicStaticRead(f) && notMarked(f)),
            replaySafe:
              isEmptyCollectionRead(cx, ex, f) && namesVid(f) === false
                ? ('empty' as const)
                : isAnonRefusedRead(cx, ex, f, creds)
                  ? ('credless' as const)
                  : null,
            who: third(ex) ? normStr(ex.actorTenant) : null,
            untied: run && !tied(ex, f),
            // R305-C10-CLIFF2 (R3-05): `free` exempts only `publicBeforeIssue` tokens (see isAnonFulfilledRead).
            credlessPub: run && isAnonFulfilledRead(cx, ex, f, boundCreds) && notMarked(f),
            slot:
              siblingSlotToken(cx, ex, f, probe, pf, vid, ownBound, marks, short, role(run, f)) ??
              siblingWriteSlotToken(slotCustody(cx, exOf), ex, f, probe, pf, vid, ownBound, issued),
          },
        ]
      : []
  const hops = [
    ...pending.filter(ex => !side(ex)).flatMap(ex => hop(false)(ex, preProbe(ex))),
    ...prior
      .filter(ex => !side(ex))
      .flatMap(ex => {
        const f = fact(priorG)(ex)
        return f ? hop(true)(ex, f) : []
      }),
  ]
  // The probe always counts (`at: null`): a sibling grant recorded after it may have raced ahead on the target (R3-05 C53 review:
  // fact-log order only exempts earlier hops, never the probe). A blind redeemer (`planes` null) may carry any handle.
  const probeHop = {
    at: null,
    planes: probePlanes,
    staticHop: false,
    replaySafe: null,
    who: null,
    untied: false,
    credlessPub: false,
    slot: null,
  }
  const cand0 = [probeHop, ...hops].map(c => ({
    ...c,
    t: c.planes?.t.filter(t => !skip.has(t) && !toks(c.slot ?? '').includes(t)) ?? null,
    k: c.planes?.k.filter(t => !skip.has(t) && !schemaKeys.has(t)) ?? null,
  }))
  // FIX-C10V15-P0-2B (R3-05): an `anon` hop stays replay-safe only while NO other non-victim hop (probe, pre-probe round / run-wide
  // hop, incl. a DELETE `redeems` skips, and any blind peer) carries a fresh token, mailbox or credential its refusal returned unsent.
  const respMailboxes = (f: FactExchange): string[] => {
    const respRaw = cx.resp(f)
    if (respRaw === null) return []
    return [
      unesc(respRaw),
      ...(f.responseJson !== undefined ? [unesc(safeSerialize(f.responseJson))] : []),
      ...Object.values(f.responseHeaders),
    ].flatMap(s => extractMailboxes(s))
  }
  const relayPeer = (
    ex: TenancyCanaryExchange,
    f: FactExchange,
    peerAt: At | null,
    basePlanes = redeemPlanes(cx, ex, f),
  ) => {
    const raw = rawReq(cx, ex, f)
    const credHdrs = credentialHeaderEntries(f)
      .filter(([k]) => k !== 'authorization' && k !== 'cookie')
      .map(([, v]) => v.toLowerCase())
      .filter(v => v.length >= 6)
    const extra = raw
      ? [
          ...raw.flatMap(s => extractMailboxes(unesc(s))),
          ...relAuthVals(f.requestHeaders),
          ...relCookieVals(f.requestHeaders, 'cookie'),
          ...credHdrs,
        ]
      : null
    return {
      f,
      at: peerAt,
      toks:
        basePlanes && extra
          ? [
              ...basePlanes.t.filter(t => !skip.has(t)),
              ...basePlanes.k.filter(t => !skip.has(t) && !schemaKeys.has(t)),
              ...extra.filter(t => !skip.has(t)),
            ]
          : null,
    }
  }
  const relayPeers = [
    relayPeer(probe, pf, null, probeHop.planes),
    ...pending
      .filter(ex => !side(ex))
      .flatMap(ex => {
        const f = preProbe(ex)
        return f ? [relayPeer(ex, f, { run: false, f, fl: flOf(ex) })] : []
      }),
    ...prior
      .filter(ex => !side(ex))
      .flatMap(ex => {
        const f = fact(priorG)(ex)
        return f ? [relayPeer(ex, f, { run: true, f, fl: flOf(ex) })] : []
      }),
  ]
  const cand = cand0.map(c => {
    if ((c.replaySafe !== 'credless' && !c.credlessPub && c.slot === null) || !c.at) return c
    const cEx = exOf.get(c.at.f)
    const ownRaw = cEx ? rawReq(cx, cEx, c.at.f) : null
    const own = new Set([
      ...(c.planes?.t ?? []),
      ...(c.planes?.k ?? []),
      ...(ownRaw?.flatMap(s => extractMailboxes(unesc(s))) ?? []),
    ])
    const fresh = new Set(
      [
        ...(respToks(cx, c.at.f, new Set()) ?? []),
        ...respMailboxes(c.at.f),
        ...respRawVals(c.at.f),
      ].filter(t => !skip.has(t) && !own.has(t)),
    )
    const relays =
      (c.replaySafe === 'credless' || c.credlessPub) &&
      relayPeers.some(d => d.f !== c.at!.f && (!d.toks || d.toks.some(t => fresh.has(t))))
    const slotRelays =
      c.slot !== null &&
      relayPeers.some(
        d =>
          d.f !== c.at!.f &&
          mayFollow(cx, d.at, c.at!) &&
          (!d.toks || d.toks.some(t => fresh.has(t))),
      )
    if (!relays && !slotRelays) return c
    return {
      ...c,
      ...(relays ? { replaySafe: null, credlessPub: false } : {}),
      ...(slotRelays ? { slot: null, t: c.planes?.t.filter(t => !skip.has(t)) ?? null } : {}),
    }
  })
  // FIX-C10V13-P0-2 (R3-05): an unrelated third tenant redeems for itself, never the prober (unrelatedThirdPersonas); keyed by tenant
  // (co-workers share state), incl. post-probe round hops, with mailboxes + credential values so onward grants / relayed sessions tie.
  const relHopOf = (
    ex: TenancyCanaryExchange,
    f: FactExchange,
    basePlanes = redeemPlanes(cx, ex, f),
  ) => {
    const raw = rawReq(cx, ex, f),
      got = respToks(cx, f, new Set()),
      respRaw = cx.resp(f)
    if (got && respRaw !== null) {
      const respParts = [
        unesc(respRaw),
        ...(f.responseJson !== undefined ? [unesc(safeSerialize(f.responseJson))] : []),
        ...Object.values(f.responseHeaders),
      ]
      for (const s of respParts) for (const m of extractMailboxes(s)) got.add(m)
      for (const v of relCookieVals(f.responseHeaders, 'set-cookie')) got.add(v)
    }
    const extra = raw
      ? [
          ...raw.flatMap(s => extractMailboxes(unesc(s))),
          ...relAuthVals(f.requestHeaders),
          ...relCookieVals(f.requestHeaders, 'cookie'),
        ]
      : []
    const planes = basePlanes
      ? { t: [...new Set([...basePlanes.t, ...extra])], k: basePlanes.k }
      : null
    return { who: third(ex) ? normStr(ex.actorTenant) : null, planes, got }
  }
  const others = [
    ...pending
      .filter(ex => !side(ex) && oracleFactId(ex) !== pf.exchangeId)
      .map(ex => [ex, fact(graph.exchangesById)(ex)] as const),
    ...prior.filter(ex => !side(ex)).map(ex => [ex, fact(priorG)(ex)] as const),
  ].flatMap(([ex, f]) => (f ? [relHopOf(ex, f)] : []))
  const probeSide = { ...relHopOf(probe, pf, probeHop.planes), who: null }
  const unrelated = unrelatedThirdPersonas([probeSide, ...others], skip)
  const want = cand.filter(c => c.who === null || !unrelated.has(c.who))
  let pub: PreIssuePublic | undefined
  const pubOf = () => (pub ??= publicBeforeIssue(cx, seen, probe, victimT, attackerP))
  // FIX-C10V14-P0-2 / EP-W1 (M2b, R3-05): a blind inert victim issuer (any method, `sealProberCustody`) handed over no token the
  // prober held before it was sent (sent, or first seen in its own jar's complete response) nor, on a plain read, one public at
  // first sighting (complete anonymous response before every victim-side hop and every non-public hop carrying it).
  const proberIsAnon = isAnonExchange(probe)
  const reads: CustodyReads = {
    toks,
    rawReq: (ex, f) => rawReq(cx, ex, f),
    respToks: f => respToks(cx, f, new Set()),
    envelope: f => envelopeOf(cx, f),
    safeRead: isSafeRead,
    precedes: (a, b) => hostPrecedes(cx, a, b, 'fact_log_unsealed'),
  }
  const custody = sealProberCustody(
    reads,
    [...seen, [probe, pf] as const].map(([ex, f]) => (f ? { ex, f, fl: flOf(ex) } : null)),
    { ex: probe, f: pf, fl: flOf(probe) },
    ({ ex, f }) =>
      proberIsAnon
        ? isAnonExchange(ex) && !f.hasAuthHeaders && !normStr(ex.credentialFingerprint)
        : !isAnonExchange(ex) && normStr(ex.actorPersona) === attackerP,
    h => side(h.ex),
    h => isPlainRead(h.f, h.ex.path),
  )
  const blindHeld = (f: FactExchange, at: At, t: string): boolean => {
    const ex = exOf.get(f),
      h: CustodyHop | null = ex ? { ex, f, fl: at.fl } : null
    return !!h && custody.credit(h, t) !== null
  }
  // FIX-C10V9-HANDLE-VETO-READONLY-EMPTY (08b119959 R3-05): a victim plain READ only LISTED a token (an id roster) when it is a plain
  // read on every recorded spelling answering an integer 2xx (no typed denial / not-found), no cookie / redirect, the token body-only.
  // FIX-C10V15-P0-2B: `query` admits a queried safe read for a carrier that redeemed nothing at all (`isAnonRefusedRead`).
  const listedOnly = (f: FactExchange, query: boolean): ((t: string) => boolean) | null => {
    const ex = exOf.get(f)
    if (
      !ex ||
      ex.isShareOrGrantMutation === true ||
      f.method.toUpperCase() !== 'GET' ||
      !(query ? isSafeRead(f) : isPlainRead(f, ex.path)) ||
      !Number.isInteger(f.status) ||
      !outcomeIsOk(foldStatus(f.status)) ||
      f.hasTypedDenialError ||
      isDeniedOrNotFoundFact(f) ||
      respHdr(f, 'set-cookie').length > 0 ||
      respHdr(f, 'location').length > 0 ||
      respHdr(f, 'refresh').length > 0
    )
      return null
    const hdr = new Set(
      hdrVals(f.responseHeaders).flatMap(v => [...toks(v, false, false), ...toks(v, false, true)]),
    )
    return t => !hdr.has(t)
  }
  // FIX-READONLY-GET-GRANT-VETO: `roll` admits a readable issuer's own session `Set-Cookie` for the own-custody exemption only
  // (`runOk`): every value it set is a readable header, so `custodyShown` still ties a whole custody value it handed over.
  const benignReadIssuer = (f: FactExchange, roll = false): boolean => {
    const ex = exOf.get(f)
    return (
      isSafeRead(f) &&
      Number.isInteger(f.status) &&
      !outcomeIsRedirect(foldStatus(f.status)) &&
      cx.resp(f) !== null &&
      ex?.isShareOrGrantMutation !== true &&
      (roll || !respHdr(f, 'set-cookie').length) &&
      !respHdr(f, 'authorization').length &&
      !respHdr(f, 'location').length &&
      !respHdr(f, 'refresh').length
    )
  }
  const hit = issued.find(i => {
    const benign = benignReadIssuer(i.f),
      ex = exOf.get(i.f),
      roll = benignReadIssuer(i.f, true),
      runOk = oc.kind === 'auth_header_only' && i.at.run && roll && !!ex && !tied(ex, i.f, true)
    let hdrToks: Set<string> | undefined
    const issuedInHdr = (t: string) =>
      (hdrToks ??= new Set(
        hdrVals(i.f.responseHeaders).flatMap(v => [
          ...toks(v, false, false),
          ...toks(v, false, true),
        ]),
      )).has(t)
    return want.some(c => {
      const ownCred = (t: string) => c.at === null && runOk && own.has(t)
      if (!mayFollow(cx, c.at, i.at)) return false
      // FIX-C10V11-HANDLE-VETO-BLIND-CARRIER: a blind issuer hides WHICH tokens it issued; it pairs only with a candidate carrier.
      if (!c.t || !c.k) return true
      // FIX-C10V17-P0-4A (R3-05): an untied run-wide hop's key-only term (request schema) redeems from a benign victim safe READ
      // only when handle-grade (digit, baseline object id, long non-periodic token, random mixed-case key, or response-header
      // minted); any value-plane token (incl. bare valueless query tokens), and any victim write/redirect/cookie issue, stay full.
      const keyGraded = (t: string) =>
        !c.untied ||
        !benign ||
        /\d/.test(t) ||
        (t.length >= 12 && new Set(t).size >= 6 && !hasPeriodicBody(t)) ||
        (c.planes?.hiK.has(t) ?? false) ||
        issuedInHdr(t) ||
        isValidBaselineObjectId(t)
      if (!i.got || !i.data)
        return [...c.t, ...c.k.filter(keyGraded)].some(t => !blindHeld(i.f, i.at, t))
      // FIX-C10V9-HANDLE-VETO-READONLY-EMPTY / FIX-C10V15-P0-2B: a replay-safe hop redeems nothing a victim plain READ only listed
      // (`listedOnly`, per token); a handle a victim write / non-plain hop / response header issued, and every blind pair, still veto.
      const listed = c.replaySafe ? listedOnly(i.f, c.replaySafe === 'credless') : null
      const free = (t: string) =>
        !ownCred(t) &&
        !listed?.(t) &&
        !(c.staticHop && (staticIssuer.has(i.f) || pubOf().tok(t))) &&
        !(c.credlessPub && c.at !== null && pubOf().tok(t) && pubOf().url(c.at.f))
      return (
        c.t.some(t => i.got!.has(t) && free(t)) ||
        c.k.some(t => i.data!.has(t) && keyGraded(t) && free(t))
      )
    })
  })
  return hit ? hit.f.exchangeId : null
}
