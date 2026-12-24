/**
 * Pure evidence-binding helpers for the v8 oracle families (kernel support).
 *
 * - `singleHeader` / `allHeaderStrings`: fail-closed case-insensitive header reads over a recorded header map.
 * - `responseCacheHit` (BH46): a host-observed shared-cache hit on a recorded response. Only standard / de-facto cache
 *   wire grammar counts: RFC 9111 `Age` > 0, an RFC 9211 `Cache-Status` member carrying the `hit` parameter, or an
 *   `X-Cache` value that starts with `hit`. Duplicate or malformed values never count.
 * - `canonicalDiffHeaders` (BH46): the request-header differential of a header-normalization probe. Only
 *   request-shaping headers form it: volatile transport headers, principal credentials (the kernel credential
 *   predicate over the forwarding vocabulary plus broker-attested custody names) and anti-forgery replay headers are
 *   never the variant input.
 * - `tenantSelectorsAgree` / `differentialBodiesBound` (BH46): both parser-differential arms address the same object.
 *   A header carrying a host-known tenant identity on both arms selects the target (values must match; no
 *   header-name list), and the request bodies must carry the same object for the differential kind.
 * - `settledOrderOperands` (BH46): the operands of an underpaid-fulfillment judgement, read from the one settled order
 *   record of a readback: the root, or the sole value of single-key wrappers, that carries a charge key itself (a
 *   list, a multi-key envelope or a payment / installment / tender sub-record never stands in). Charge, settled total
 *   and state come from that record's own fields; conflicting fields resolve toward rejection (highest charge against
 *   lowest settled total), and a settled total that is not a decimal is unknown (no operand, fail closed).
 * - `requestBodiesAgree` (BH56): two requests carry the same body (bytes or structured decoded fields); shared by the
 *   parser differential and the balance-minting denied-control binding. `credHeaderPairs` and `recordedJsonPayload` are
 *   the families' / hydration's principal and wire-body reads.
 *
 * - `evaluateOriginParity` / `originsAgree`: control vs. variant exchange-origin parity.
 * - `stepRequestBody` / `requestHeadersBound` (BH62): the recorded request body and headers that the denied-control
 *   binding compares.
 * - `balanceSnapshotSums` / `isClippedSnapshot` / `uniqueBalance` / `transferAccountsRead` / `mixedUnitRows` /
 *   `ledgerRowsRetained` (BH87):
 *   balance_minting sums two reads of one complete, single-unit account set that names every transfer leg; a read
 *   past the registered JSON walk ceiling, or an account on only one side, is missing evidence (fails closed).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import {
  CREDENTIAL_HEADERS,
  isNonCredentialShapingHeader,
  isSessionCaptureHeader,
} from '../../core/http/credential-headers.ts'
import { RESERVED_PROTO_KEYS } from '../../core/js/proto-keys.ts'
import { KERNEL_JSON_WALK_MAX_DEPTH, KERNEL_JSON_WALK_MAX_NODES } from './bounded-json-walk.ts'
import { asJson, canonicalJson, readBodyJson, type StepJsonSource } from './json-leaves.ts'
import { parserReadings } from './observed-operation.ts'
import { exchangeAuthHeaderPredicate, isVolatileTransportHeader } from './request-credentials.ts'

type HeaderMap = Readonly<Record<string, unknown>> | null | undefined

const isObj = (v: unknown): v is Record<string, unknown> =>
  Boolean(v && typeof v === 'object' && !Array.isArray(v))

/** The single string value of `name` (lowercase); `ok: false` on duplicates, non-strings or prototype keys. */
export function singleHeader(
  hdrs: HeaderMap,
  name: string,
): { ok: true; value: string | null } | { ok: false } {
  if (hdrs == null) return { ok: true, value: null }
  if (!isObj(hdrs)) return { ok: false }
  let hit: string | null = null
  for (const [k, v] of Object.entries(hdrs)) {
    if (isProtoKey(k)) return { ok: false }
    if (k.trim().toLowerCase() !== name) continue
    if (typeof v !== 'string' || hit !== null) return { ok: false }
    hit = v.trim()
  }
  return { ok: true, value: hit }
}

/** Every trimmed string value of `name` (lowercase), or of every header when `name` is omitted. */
export function allHeaderStrings(hdrs: HeaderMap, name?: string): string[] {
  if (!isObj(hdrs)) return []
  const out: string[] = []
  for (const [k, v] of Object.entries(hdrs)) {
    if (name && k.trim().toLowerCase() !== name) continue
    if (typeof v === 'string') out.push(v.trim())
    else if (Array.isArray(v)) for (const el of v) if (typeof el === 'string') out.push(el.trim())
  }
  return out
}

/** BH46: host-observed shared-cache hit on a recorded response (see module doc). */
export function responseCacheHit(responseHeaders: HeaderMap): boolean {
  const h = (n: string): string => {
    const r = singleHeader(responseHeaders, n)
    return r.ok ? (r.value ?? '') : ''
  }
  const age = h('age')
  return (
    (/^\d+$/.test(age) && Number(age) > 0) ||
    /(?:^|;)\s*hit\s*(?:[;,]|$)/i.test(h('cache-status')) ||
    /^hit\b/i.test(h('x-cache'))
  )
}

/** Header names that never form a request differential besides the volatile transport set. */
const DIFF_IGNORED_HDRS: ReadonlySet<string> = new Set(['host', 'accept'])

const sortedLines = (pairs: Array<readonly [string, string]>): string =>
  pairs
    .sort(([a, av], [b, bv]) => (a < b ? -1 : a > b ? 1 : av < bv ? -1 : av > bv ? 1 : 0))
    .map(([k, v]) => `${k}:${v}`)
    .join('\n')
/**
 * BH46: canonical request-shaping header differential (sorted `name:value` lines); `''` for no headers, `null` when a
 * kept header carries a non-string value. `attestedAuthHeaders` are the broker-attested custody names of both arms.
 */
export function canonicalDiffHeaders(
  headers: HeaderMap,
  attestedAuthHeaders: readonly string[],
): string | null {
  if (!headers) return ''
  const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders })
  const pairs: Array<readonly [string, string]> = []
  for (const [k, v] of Object.entries(headers)) {
    const lk = k.trim().toLowerCase()
    if (!lk || DIFF_IGNORED_HDRS.has(lk) || isVolatileTransportHeader(lk)) continue
    if (isAuth(lk) || isSessionCaptureHeader(lk)) continue
    if (typeof v !== 'string') return null
    pairs.push([lk, v.trim()])
  }
  return sortedLines(pairs)
}

/** The kernel's JS prototype-pollution key set: the host's single-sourced `core/js/proto-keys.ts` table. */
export { RESERVED_PROTO_KEYS as PROTO_KEYS } from '../../core/js/proto-keys.ts'
const isProtoKey = (k: string): boolean => RESERVED_PROTO_KEYS.has(k)
const sameSet = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean =>
  a.size === b.size && [...a].every(x => b.has(x))

/**
 * BH46: both arms carry the same principal-custody header names (credentials, broker-attested custody names and
 * anti-forgery replay headers), each single-valued and non-empty. Their values may rotate, but a custody header
 * present on one arm only, empty on one arm, or repeated under case-variant keys means the arms were not issued under
 * the same session, so the differential is never the variant input.
 */
export function custodyHeadersAgree(
  control: HeaderMap,
  probe: HeaderMap,
  attestedAuthHeaders: readonly string[],
): boolean {
  const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders })
  const custody = (h: HeaderMap): Set<string> | null => {
    if (h != null && !isObj(h)) return null
    const out = new Set<string>(),
      seen = new Set<string>()
    for (const [k, v] of Object.entries(h ?? {})) {
      if (isProtoKey(k)) return null
      const lk = k.trim().toLowerCase()
      if (!lk || !(isAuth(lk) || isSessionCaptureHeader(lk))) continue
      if (typeof v !== 'string' || seen.has(lk)) return null
      seen.add(lk)
      if (v.trim()) out.add(lk)
    }
    return out
  }
  const cc = custody(control),
    cp = custody(probe)
  return cc !== null && cp !== null && sameSet(cc, cp)
}

const sameSeq = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((x, i) => x === b[i])
const headerTokensOf = (ps: ReadonlyArray<readonly [string, string]>, k: string): string[] =>
  ps.filter(([n]) => n === k).map(([, t]) => t)
const headerKeysOf = (ps: ReadonlyArray<readonly [string, string]>): string[] => [
  ...new Set(ps.map(([k]) => k)),
]
const hasDupHeaderName = (h: HeaderMap): boolean => {
  const seen = new Set<string>()
  for (const k of Object.keys(h ?? {})) {
    const lk = k.trim().toLowerCase()
    if (!lk) continue
    if (seen.has(lk)) return true
    seen.add(lk)
  }
  return false
}

/** Exact-case host-known tenants: raw recorded spellings take precedence over lowercased fallbacks. */
export function exactTenants(
  rawTenants: Iterable<string | null | undefined>,
  foldedFallback: ReadonlySet<string>,
): Set<string> {
  const out = new Set<string>(),
    seen = new Set<string>()
  for (const raw of rawTenants) {
    const t = typeof raw === 'string' ? raw.trim() : ''
    if (!t) continue
    out.add(t)
    seen.add(t.toLowerCase())
  }
  for (const t of foldedFallback) {
    const lt = t.trim().toLowerCase()
    if (lt && !seen.has(lt)) out.add(t.trim())
  }
  return out
}

/**
 * True when `pRaw` preserves `cRaw`'s token sequence: every control run must appear in order with at least as many
 * contiguous tokens on the probe (probe may repeat a control token, never drop a control repeat to clean up a dirty
 * control). Case-folding applies ONLY to tokens whose control spelling matches a host-known canonical tenant in
 * `canonicalTenants`, so a wrong-cased control cannot confirm by being fixed to canonical case on the probe.
 */
function tokensPreserve(
  cRaw: readonly string[],
  pRaw: readonly string[],
  canonicalTenants: ReadonlySet<string>,
): boolean {
  if (cRaw.length === 0 || pRaw.length < cRaw.length) return false
  if (sameSeq(cRaw, pRaw)) return true
  const runs: Array<[fold: boolean, token: string, count: number]> = []
  for (const t of cRaw) {
    const fold = canonicalTenants.has(t),
      key = fold ? t.toLowerCase() : t,
      last = runs[runs.length - 1]
    if (last && last[0] === fold && last[1] === key) last[2] += 1
    else runs.push([fold, key, 1])
  }
  let i = 0
  for (const [fold, key, minCount] of runs) {
    let n = 0
    while (i < pRaw.length && (fold ? pRaw[i]!.toLowerCase() === key : pRaw[i] === key)) {
      i += 1
      n += 1
    }
    if (n < minCount) return false
  }
  return i === pRaw.length
}

/**
 * BH46: tenant-selecting headers agree. A header carrying a host-known tenant identity on either arm (any list token,
 * trimmed and case-folded) selects the target: the control carries no duplicate header names, both arms carry the same
 * header, and the probe preserves every control token run (case-folding only canonical host-known tenant spellings,
 * never dropping control repeats or fixing wrong-cased controls). No header-name list: identity comes from host facts.
 */
export function tenantSelectorsAgree(
  control: HeaderMap,
  probe: HeaderMap,
  tenantIds: ReadonlySet<string>,
): boolean {
  if ((control != null && !isObj(control)) || (probe != null && !isObj(probe))) return false
  if (hasDupHeaderName(control)) return false
  const canonicalTenants = new Set([...tenantIds].map(t => t.trim()).filter(Boolean)),
    foldedTenants = new Set([...canonicalTenants].map(t => t.toLowerCase()))
  const pairs = (h: HeaderMap): Array<readonly [string, string]> | null => {
    const out: Array<readonly [string, string]> = []
    for (const [k, v] of Object.entries(h ?? {})) {
      if (isProtoKey(k) || typeof v !== 'string') return null
      const lk = k.trim().toLowerCase()
      if (!lk) continue
      for (const t of v.split(',')) out.push([lk, t.trim()])
    }
    return out
  }
  const pc = pairs(control),
    pp = pairs(probe)
  if (!pc || !pp) return false
  const selectors = (ps: ReadonlyArray<readonly [string, string]>) =>
    ps.filter(([, t]) => foldedTenants.has(t.toLowerCase())).map(([k]) => k)
  return [...new Set([...selectors(pc), ...selectors(pp)])].every(k =>
    tokensPreserve(headerTokensOf(pc, k), headerTokensOf(pp, k), canonicalTenants),
  )
}

/**
 * QA 00a3229a9: both arms keep every header selection. A header value can select the object (an id header beside an
 * unchanged URL), so a probe that drops, re-values, reorders, list-extends, adds empty tokens, or cleans up a repeated
 * or wrong-cased control header addresses another object and is never the request differential. Only header
 * differential kinds (`header_normalization`, `hop_by_hop_smuggling`) may add extra non-ignored headers on the probe or
 * repeat / re-case canonical tenant tokens; `host`/`accept` and all non-header differentials bind symmetrically with
 * exact trimmed header values and no duplicate header names. Custody, session-capture and transport headers may rotate,
 * and a `content_type_confusion` re-declares its carrier. No header-name list.
 */
export function differentialSelectorsBound(
  kind: string,
  control: HeaderMap,
  probe: HeaderMap,
  attestedAuthHeaders: readonly string[],
  tenantIds: ReadonlySet<string>,
): boolean {
  if (!tenantSelectorsAgree(control, probe, tenantIds)) return false
  const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders }),
    canonicalTenants = new Set([...tenantIds].map(t => t.trim()).filter(Boolean)),
    headerDiff = kind === 'header_normalization' || kind === 'hop_by_hop_smuggling'
  if (!headerDiff && hasDupHeaderName(probe)) return false
  const rawLines = (h: HeaderMap): Array<readonly [string, string]> | null => {
    if (h != null && !isObj(h)) return null
    const out: Array<readonly [string, string]> = []
    for (const [k, v] of Object.entries(h ?? {})) {
      if (isProtoKey(k)) return null
      const lk = k.trim().toLowerCase()
      if (!lk || isVolatileTransportHeader(lk)) continue
      if (isAuth(lk) || isSessionCaptureHeader(lk)) continue
      if (kind === 'content_type_confusion' && lk === 'content-type') continue
      if (typeof v !== 'string') return null
      out.push([lk, v.trim()])
    }
    return out
  }
  const lc = rawLines(control),
    lp = rawLines(probe)
  if (!lc || !lp) return false
  const kc = headerKeysOf(lc),
    kp = new Set(headerKeysOf(lp))
  if (!headerDiff) {
    return (
      kc.length === kp.size && kc.every(k => sameSeq(headerTokensOf(lc, k), headerTokensOf(lp, k)))
    )
  }
  for (const k of DIFF_IGNORED_HDRS) if (kp.has(k) && !kc.includes(k)) return false
  const splitVals = (vs: readonly string[]): string[] =>
    vs.flatMap(v => v.split(',').map(t => t.trim()))
  return kc.every(k => {
    const cv = headerTokensOf(lc, k),
      pv = headerTokensOf(lp, k)
    if (DIFF_IGNORED_HDRS.has(k)) return sameSeq(cv, pv)
    return tokensPreserve(splitVals(cv), splitVals(pv), canonicalTenants)
  })
}

/** One request arm's headers plus the broker-attested custody header names of its wire credential. */
interface HeaderArm {
  readonly step: { readonly requestHeaders?: Readonly<Record<string, string>> | null }
  readonly wireCredentialProvenance?: { readonly vaultHeaderNames?: readonly string[] } | null
}
/**
 * QA 658c20706 n6: every request header outside the custody plane (credentials, broker-attested custody names,
 * anti-forgery replay headers), signature carriers and volatile transport, sorted. No shaping-name list: any header can
 * select the object or shape the request, so an unlisted one differing between arms unbinds the control. A signature
 * carrier is the differential a forged-credit control is denied for, so it never has to match; a shaping-list name never
 * counts as one. `null` on a malformed plane.
 */
function nonCustodyHeaders(h: HeaderMap, isAuth: (lk: string) => boolean): string | null {
  if (h != null && !isObj(h)) return null
  const pairs: Array<readonly [string, string]> = []
  for (const [k, v] of Object.entries(h ?? {})) {
    if (isProtoKey(k)) return null
    const lk = k.trim().toLowerCase()
    if (!lk || isVolatileTransportHeader(lk) || isAuth(lk) || isSessionCaptureHeader(lk)) continue
    // signature carrier (x-signature, x-hmac-sha256, x-hub-sig); a shaping name (accept-signature) stays bound as on main
    if (!isNonCredentialShapingHeader(lk) && /signature|hmac|(?:^|[-_])sig(?:[-_]|$)/.test(lk))
      continue
    if (typeof v !== 'string') return null
    pairs.push([lk, v.trim()])
  }
  return sortedLines(pairs)
}
/**
 * BH62: two requests carry the same headers for a denied-control binding: equal values for every non-custody header
 * (a control refused as another effective method, content type, cross-origin fetch or header-selected object never
 * stands in), the same custody header names (credentials, broker-attested custody names, anti-forgery replay headers)
 * and tenant selectors that agree both ways. Only credential and signature-carrier values may differ: a signature
 * carrier is the differential a forged-credit control is denied for.
 */
export function requestHeadersBound(
  c: HeaderArm,
  t: HeaderArm,
  tenants: ReadonlySet<string>,
): boolean {
  const att = [c, t].flatMap(e => e.wireCredentialProvenance?.vaultHeaderNames ?? []),
    isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders: att }),
    [hc, ht] = [c.step.requestHeaders, t.step.requestHeaders],
    sc = nonCustodyHeaders(hc, isAuth)
  return (
    sc !== null &&
    sc === nonCustodyHeaders(ht, isAuth) &&
    custodyHeadersAgree(hc, ht, att) &&
    tenantSelectorsAgree(hc, ht, tenants) &&
    tenantSelectorsAgree(ht, hc, tenants)
  )
}

type JsonPath = ReadonlyArray<string | 0>
/** Key paths, scalar leaves and repeated-key paths of one JSON body. Segments are keys; `0` marks an array element. */
interface JsonScan {
  /** `JSON.stringify(path)` of every value (containers included). */
  paths: Set<string>
  /** Every scalar leaf as `[path, value]`, repeated keys kept. */
  leaves: Array<readonly [JsonPath, unknown]>
  /** Paths of keys repeated inside one object (raw scan only). */
  dups: JsonPath[]
}
const pathKey = (p: JsonPath): string => JSON.stringify(p)
const leafKey = (p: JsonPath, v: unknown): string => JSON.stringify([p, v])

/** The scan of a decoded body (`JSON.parse` already folded any repeated key). */
function scanDecoded(root: unknown): JsonScan {
  const out: JsonScan = { paths: new Set(), leaves: [], dups: [] },
    stack: Array<[JsonPath, unknown]> = [[[], root]]
  while (stack.length > 0) {
    const [path, n] = stack.pop()!
    if (path.length > 0 || n != null) out.paths.add(pathKey(path))
    if (Array.isArray(n)) for (const el of n) stack.push([[...path, 0], el])
    else if (n && typeof n === 'object')
      for (const [k, v] of Object.entries(n)) stack.push([[...path, k], v])
    else if (path.length > 0 || n != null) out.leaves.push([path, n])
  }
  return out
}

/**
 * The scan of a raw JSON text, keeping each repeated key (a lexical scan; `JSON.parse` would fold duplicates). `null`
 * when the text is not one well-formed JSON value.
 */
function scanRawJson(raw: string): JsonScan | null {
  const out: JsonScan = { paths: new Set(), leaves: [], dups: [] },
    s = raw
  let i = 0
  const ws = () => {
    while (i < s.length && /\s/.test(s[i]!)) i += 1
  }
  const str = (): string | null => {
    let j = i + 1
    while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1
    if (j >= s.length) return null
    const lit = s.slice(i, j + 1)
    i = j + 1
    const v: unknown = JSON.parse(lit)
    return typeof v === 'string' ? v : null
  }
  const scalar = (path: JsonPath, v: unknown): boolean => {
    out.leaves.push([path, v])
    return true
  }
  const value = (path: JsonPath): boolean => {
    ws()
    out.paths.add(pathKey(path))
    const open = s[i]
    if (open === '{' || open === '[') {
      const close = open === '{' ? '}' : ']',
        seen = new Set<string>()
      i += 1
      ws()
      if (s[i] === close) {
        i += 1
        return true
      }
      for (;;) {
        ws()
        let seg: string | 0 = 0
        if (open === '{') {
          const k = s[i] === '"' ? str() : null
          ws()
          if (k === null || s[i] !== ':') return false
          i += 1
          if (seen.has(k)) out.dups.push([...path, k])
          seen.add(k)
          seg = k
        }
        if (!value([...path, seg])) return false
        ws()
        const c = s[i]
        i += 1
        if (c === close) return true
        if (c !== ',') return false
      }
    }
    if (open === '"') {
      const v = str()
      return v !== null && scalar(path, v)
    }
    const m = /^(?:-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/.exec(s.slice(i))
    if (!m) return false
    i += m[0].length
    return scalar(path, JSON.parse(m[0]) as unknown)
  }
  try {
    const ok = value([])
    ws()
    return ok && i === s.length ? out : null
  } catch {
    // Malformed escape, number or nesting beyond the stack: not one JSON value, so nothing binds (fail closed).
    return null
  }
}

const hasPrefix = (p: JsonPath, prefix: JsonPath): boolean =>
  prefix.length <= p.length && prefix.every((seg, k) => p[k] === seg)

/**
 * BH46: a duplicate-key probe re-sends the control object. Every probe value sits at a control key path (so a repeated
 * key is a control key, and no extra field addresses another object), every control leaf is carried at its own path,
 * and a probe leaf that differs from the control is only ever under a repeated key.
 */
function duplicateKeyBodyBound(control: unknown, probeRaw: string): boolean {
  const c = scanDecoded(control),
    p = scanRawJson(probeRaw)
  if (!p || ![...p.paths].every(k => c.paths.has(k))) return false
  const cl = new Set(c.leaves.map(([path, v]) => leafKey(path, v))),
    pl = new Set(p.leaves.map(([path, v]) => leafKey(path, v)))
  return (
    [...cl].every(k => pl.has(k)) &&
    p.leaves.every(([path, v]) => cl.has(leafKey(path, v)) || p.dups.some(d => hasPrefix(path, d)))
  )
}

/** One parser-differential arm's request body: raw recorded text plus its decoded fields. */
export interface DifferentialBody {
  raw: string
  fields: unknown
}

/**
 * BH46: the arms' bodies address the same object. A header, framing or path variant carries a byte-identical body; a
 * content-type confusion re-sends the same bytes or the same structured decoded fields; a duplicate-key variant re-sends the control object
 * (`duplicateKeyBodyBound`), so a probe naming a different object never stands in for the denied request.
 */
export function differentialBodiesBound(
  kind: string,
  control: DifferentialBody,
  probe: DifferentialBody,
): boolean {
  if (kind === 'content_type_confusion') return requestBodiesAgree(control, probe)
  if (kind === 'duplicate_json_key') return duplicateKeyBodyBound(control.fields, probe.raw)
  return control.raw === probe.raw
}

/**
 * BH87: the probe readings a differential puts under test. A duplicate-key probe reads as each parser's fold
 * ({@link parserReadings}), so its operation binds only when it does not depend on which copy a parser keeps; any
 * other probe reads as itself.
 */
export const differentialReadings = <T extends { readonly requestBody?: unknown }>(
  kind: string,
  probe: T,
): T[] => (kind === 'duplicate_json_key' ? parserReadings(probe) : [probe])

/**
 * BH56: two requests carry the same body: byte-identical text, or the same structured decoded fields. Decoded fields
 * bind only when both sides decode to structured fields; an opaque body binds by its bytes.
 */
export function requestBodiesAgree(a: DifferentialBody, b: DifferentialBody): boolean {
  const structured = (x: DifferentialBody) => x.fields !== null && typeof x.fields === 'object'
  return (
    a.raw === b.raw ||
    (structured(a) && structured(b) && canonicalJson(a.fields) === canonicalJson(b.fields))
  )
}

/** True when a raw JSON text repeats a key inside one object (a lexical scan; `JSON.parse` would fold it). */
export function hasDuplicateJsonKeyInRaw(raw: string): boolean {
  const s = raw.trim()
  if (!s.startsWith('{') && !s.startsWith('[')) return false
  const stack: Array<Set<string> | null> = []
  for (let i = 0; i < s.length;) {
    const ch = s[i]!
    if (ch === '{') {
      stack.push(new Set<string>())
      i += 1
    } else if (ch === '[') {
      stack.push(null)
      i += 1
    } else if (ch === '}' || ch === ']') {
      stack.pop()
      i += 1
    } else if (ch === '"') {
      let j = i + 1
      while (j < s.length) {
        if (s[j] === '\\') {
          j += 2
          continue
        }
        if (s[j] === '"') break
        j += 1
      }
      const key = s.slice(i + 1, j)
      let k = j + 1
      while (k < s.length && /\s/.test(s[k]!)) k += 1
      const top = stack[stack.length - 1]
      if (s[k] === ':' && top instanceof Set) {
        if (top.has(key)) return true
        top.add(key)
      }
      i = j + 1
    } else i += 1
  }
  return false
}

// ---- BH46: settled order record (economic underpaid_fulfillment operands) ----

type StrRec = Record<string, unknown>

/** A finite number, or a strict decimal string (`"80.00"`); anything else (booleans, prose, null) is not one. */
const decimalOf = (v: unknown): number | undefined =>
  typeof v === 'number'
    ? Number.isFinite(v)
      ? v
      : undefined
    : typeof v === 'string' && /^-?\d+(?:\.\d+)?$/.test(v.trim())
      ? Number(v.trim())
      : undefined

const ownEntries = (node: StrRec, keys: readonly string[]): unknown[] =>
  Object.entries(node)
    .filter(([ek]) => keys.includes(ek.toLowerCase()))
    .map(([, v]) => v)

function settledRecord(root: unknown, chargeKeys: readonly string[]): StrRec | undefined {
  for (let n = root; isObj(n);) {
    if (ownEntries(n, chargeKeys).length > 0) return n
    const vs = Object.values(n)
    if (vs.length !== 1) return undefined
    n = vs[0]
  }
  return undefined
}

export interface SettledOrderOperands {
  paid: number
  total: number
  state: string | undefined
}

/** Charge, settled total and state of the one settled order record (see module doc); `undefined` when unknown. */
export function settledOrderOperands(
  root: unknown,
  chargeKeys: readonly string[],
  totalKeys: readonly string[],
  stateKeys: readonly string[],
): SettledOrderOperands | undefined {
  const rec = settledRecord(root, chargeKeys)
  if (!rec) return undefined
  const paid = ownEntries(rec, chargeKeys).flatMap(v => decimalOf(v) ?? []),
    totalsRaw = ownEntries(rec, totalKeys),
    totals = totalsRaw.flatMap(v => decimalOf(v) ?? [])
  if (paid.length === 0 || totals.length === 0 || totals.length !== totalsRaw.length)
    return undefined
  const state = ownEntries(rec, stateKeys).find(
    (v): v is string => typeof v === 'string' && v.trim().length > 0,
  )
  return { paid: Math.max(...paid), total: Math.min(...totals), state: state?.trim() }
}

// Bare English words such as `hidden` are ordinary cookie/header values, never placeholders.
// @syntactic-regex: whole-value credential redaction placeholder syntax (bracketed/angled/masked-run forms only)
const REDACTED_CRED_TOKEN_RE =
  // @syntactic-regex: (literal of the declaration above)
  /^(?:[a-z][a-z0-9._-]{0,31}\s+)?["']?(?:<[^>]{0,160}>|\[[^\]]{0,160}\]|\*{2,160}|•{2,160})["']?$/i
// @syntactic-regex: host broker [redacted / vault [persona: / ZDR [pii: / masked *** marker
const REDACTED_CRED_EMBED_RE = /\[(?:redacted\b|persona:|pii:[a-z]+\b)|\*{3}|•{3}/i
// @syntactic-regex: RFC 7235 auth-scheme token with no credentials
const BARE_AUTH_SCHEME_RE = /^(?:bearer|basic|token|digest)$/i
const isRedactedCredVal = (v: string): boolean =>
  // @syntactic-regex: applies the two placeholder-syntax regexes above
  REDACTED_CRED_TOKEN_RE.test(v) || REDACTED_CRED_EMBED_RE.test(v)

/**
 * Sorted `name:value` pairs of the kernel credential headers a request carried (`[]` when it carried none). `null`
 * (unreadable) on a non-object header map, a non-string or prototype-key entry, a credential header repeated under
 * another case, CR/LF control characters, a bare auth scheme, or any redacted/scrubbed credential value: a principal
 * that cannot be read never binds.
 */
export function credHeaderPairs(
  r: { readonly requestHeaders?: Readonly<Record<string, string>> | null } | undefined,
): string[] | null {
  const hdrs: unknown = r?.requestHeaders
  if (hdrs == null) return []
  if (!isObj(hdrs)) return null
  const seen = new Set<string>(),
    out: string[] = []
  for (const [k, v] of Object.entries(hdrs)) {
    if (isProtoKey(k) || typeof v !== 'string') return null
    const lk = k.trim().toLowerCase()
    if (!CREDENTIAL_HEADERS.has(lk)) continue
    // @syntactic-regex: CR/LF header-value control characters
    if (seen.has(lk) || /[\r\n]/.test(v)) return null
    seen.add(lk)
    const tv = v.trim()
    if (!tv) continue
    if (lk === 'cookie') {
      let hasPair = false
      for (const seg of tv.split(';')) {
        const s = seg.trim()
        if (!s) continue
        const eq = s.indexOf('=')
        const name = eq > 0 ? s.slice(0, eq).trim() : ''
        const val = (eq < 0 ? s : s.slice(eq + 1)).trim()
        // @syntactic-regex: RFC 6265 cookie-value DQUOTE wrapping
        const unq = val.replace(/^"|"$/g, '').trim()
        if ((unq && isRedactedCredVal(unq)) || (name && isRedactedCredVal(name))) return null
        if (name && unq) hasPair = true
      }
      if (hasPair) out.push(`${lk}:${tv}`)
      continue
    }
    if (
      isRedactedCredVal(tv) ||
      // @syntactic-regex: RFC 7235 bare auth-scheme check (BARE_AUTH_SCHEME_RE)
      ((lk === 'authorization' || lk === 'proxy-authorization') && BARE_AUTH_SCHEME_RE.test(tv))
    )
      return null
    out.push(`${lk}:${tv}`)
  }
  return out.sort()
}

/**
 * QA-64359e0e9: a post-revocation success `sec` presented the baseline's (pre-revocation) credential: identical
 * readable credential headers, no conflicting capability handle, and a non-empty shared identity (headers or
 * handle). A freshly minted credential, or one that cannot be read, never binds to the revoked one.
 */
export function sameBaselineCred(
  base: CredentialBearing | undefined,
  sec: CredentialBearing | undefined,
): boolean {
  if (!base || !sec) return false
  const bHdr = credHeaderPairs(base),
    sHdr = credHeaderPairs(sec)
  if (!bHdr || !sHdr || bHdr.length !== sHdr.length || bHdr.some((p, i) => p !== sHdr[i]))
    return false
  if (
    (base.capabilityHandle != null && typeof base.capabilityHandle !== 'string') ||
    (sec.capabilityHandle != null && typeof sec.capabilityHandle !== 'string')
  )
    return false
  const bCap = typeof base.capabilityHandle === 'string' ? base.capabilityHandle.trim() : '',
    sCap = typeof sec.capabilityHandle === 'string' ? sec.capabilityHandle.trim() : ''
  if ((bCap && isRedactedCredVal(bCap)) || (sCap && isRedactedCredVal(sCap))) return false
  if (bCap && sCap && bCap !== sCap) return false
  return sHdr.length > 0 || (sCap !== '' && sCap === bCap)
}
interface CredentialBearing {
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly capabilityHandle?: string | null
}

/**
 * c60-2ad13e4832: a recorded JSON payload through the sealed reading (`readBodyJson`, headers included so a broker cut
 * reads `unread`): the parsed value, else `undefined` (absent, or `unread`: a repeated key, a cut, a refused body).
 */
export function recordedJsonPayload(rec: StepJsonSource): unknown {
  const reading = readBodyJson(rec)
  return reading.kind === 'parsed' ? reading.value : undefined
}

const ABSOLUTE_URL_RE = /^[a-z][a-z0-9+.-]*:\/\//i,
  ORIGIN_CONTROL_WS_RE = /[\s\x00-\x1f]/,
  // @syntactic-regex: wire-grammar WHATWG URL §4.1 special schemes with a tuple origin (minus `ftp:`)
  ORIGIN_SCHEMES: ReadonlySet<string> = new Set(['http:', 'https:', 'ws:', 'wss:'])
/** Exchange origin of a host record: its `origin`, else an absolute URL target; `''` when unparseable. */
export interface OriginBearing {
  readonly origin?: string | null | undefined
  readonly pathAndQuery?: string | null
  readonly route?: string | null
  readonly step?: { readonly pathAndQuery?: string | null; readonly route?: string | null } | null
}
export type OriginParityRejection =
  | 'control_origin_mismatch'
  | 'control_origin_asymmetric'
  | 'control_origin_unparseable'
  | 'control_origin_missing'
export type OriginParityResult =
  | { readonly ok: true; readonly origin: string | null }
  | { readonly ok: false; readonly rejectedBy: OriginParityRejection; readonly reason: string }

export function normalizeExchangeOrigin(x: OriginBearing | null | undefined): string | null {
  const cands = [x?.pathAndQuery, x?.route, x?.step?.pathAndQuery, x?.step?.route]
  const raw =
    (typeof x?.origin === 'string' ? x.origin.trim() : '') ||
    (cands
      .find((u): u is string => typeof u === 'string' && ABSOLUTE_URL_RE.test(u.trim()))
      ?.trim() ??
      '')
  if (!raw) return null
  if (ORIGIN_CONTROL_WS_RE.test(raw)) return ''
  try {
    const p = new URL(raw),
      o = p.origin
    return !ORIGIN_SCHEMES.has(p.protocol) || p.username || p.password || !o || o === 'null'
      ? ''
      : o.toLowerCase()
  } catch {
    return ''
  }
}

/** Control vs. variant origin parity: both arms on one origin (fail closed on asymmetric or unparseable). */
export function evaluateOriginParity(
  control: OriginBearing | null | undefined,
  variant: OriginBearing | null | undefined,
  opts: { readonly requireOrigin?: boolean } = {},
): OriginParityResult {
  const a = normalizeExchangeOrigin(control),
    b = normalizeExchangeOrigin(variant)
  const fail = (rejectedBy: OriginParityRejection, why: string): OriginParityResult => ({
    ok: false,
    rejectedBy,
    reason: `Control vs. variant origin parity failed closed: ${why}.`,
  })
  if (a === '' || b === '')
    return fail('control_origin_unparseable', 'an exchange origin is unparseable')
  if (a === null && b === null)
    return opts.requireOrigin
      ? fail('control_origin_missing', 'host-signed exchanges carry no origin')
      : { ok: true, origin: null }
  if (a === null || b === null)
    return fail(
      'control_origin_asymmetric',
      `only one arm carries an origin (${a ?? '(missing)'} vs ${b ?? '(missing)'})`,
    )
  return a === b
    ? { ok: true, origin: a }
    : fail('control_origin_mismatch', `control origin ${a} differs from variant origin ${b}`)
}

export const originsAgree = (
  a: OriginBearing | null | undefined,
  b: OriginBearing | null | undefined,
  requireOrigin = false,
): boolean => evaluateOriginParity(a, b, { requireOrigin }).ok

/** True when a host carrier holds no request body region (request line, optionally the exact header block). */
function carrierBodyless(carrier: string | undefined, headers: HeaderMap): boolean {
  const lines = carrier?.split('\n') ?? []
  if (lines.length <= 1) return true
  const rest = lines.slice(1).join('\n'),
    h = Object.entries(headers ?? {})
  return (
    h.length > 0 &&
    (rest === JSON.stringify(headers) || rest === h.map(([k, v]) => `${k}: ${v}`).join('\n'))
  )
}
/**
 * BH62: the recorded request body of a host entry (`''` when none was recorded). `requestBody` keeps the unfolded wire
 * text beside `requestJson` (BH67). `null` (never binds): a body recorded only in the host carrier (no decoded field
 * to compare here), or decoded JSON that may have lost wire identity (an integer past 2^53 or a non-finite number
 * re-serializes to another object's bytes). The text is custody, verbatim: a digest-only leaf keeps its sealed
 * stand-in spelling, so a reader of its CONTENT (a token search, a decode, a walk) reads it through
 * `observedCustodyText` (`body-observation.ts`, c60-9eb05ce9a4: `null` when any leaf was only hashed; recorded bytes
 * read verbatim), never the stand-in as sent text.
 */
export function stepRequestBody(e: {
  readonly carrierText?: string
  readonly step: {
    readonly requestJson?: unknown
    readonly requestBody?: string | null
    readonly requestHeaders?: Readonly<Record<string, string>> | null
  }
}): string | null {
  const s = e.step
  if (typeof s.requestBody === 'string') return s.requestBody
  if (typeof s.requestJson === 'string') return s.requestJson.trim()
  if (s.requestJson == null) return carrierBodyless(e.carrierText, s.requestHeaders) ? '' : null
  let lossy = false
  try {
    const raw = JSON.stringify(s.requestJson, (_k, v: unknown) => {
      if (
        typeof v === 'number' &&
        !Number.isSafeInteger(v) &&
        (Number.isInteger(v) || !Number.isFinite(v))
      )
        lossy = true
      return v
    })
    return lossy || raw === undefined ? null : raw
  } catch {
    return null // an unserializable body never binds
  }
}

/* BH87 balance_minting evidence: one complete account set on both reads (`balanceSnapshotSums`, `isClippedSnapshot`). */
/**
 * A balance or ledger read lists more rows than the registered JSON walk ceiling (`KERNEL_JSON_WALK_MAX_NODES`, the
 * kernel mirror of `WITNESS_RESPONSE_MAX_JSON_LEAVES`), counted per row as an upper bound (a row holds at least one
 * leaf): it is no balance read, so the equation fails closed. Below it every row is read; none is dropped.
 */
export const isClippedSnapshot = (rows: readonly unknown[]): boolean =>
  rows.length > KERNEL_JSON_WALK_MAX_NODES

/**
 * The one balance a subtree names. Every object node carrying a balance key is a hit (lists included); exactly one hit,
 * read once at its first present key in priority order, is the value: a null or string there never falls through to a
 * later key (another field, maybe another unit, than the other snapshot reads). Two balance-bearing nodes (sibling
 * wallets, pockets, a row list beside a total), an unreadable hit, a node past the registered depth or a walk past the registered
 * node ceiling name no single balance (fails closed).
 */
export function uniqueBalance(root: unknown, keys: readonly string[]): number | undefined {
  const keySet: ReadonlySet<string> = new Set(keys),
    hits: Array<number | undefined> = [],
    queue: Array<{ node: unknown; depth: number }> = [{ node: root, depth: 0 }]
  for (let seen = 0; queue.length > 0 && hits.length < 2; seen += 1) {
    const { node, depth } = queue.shift()!
    if (node === null || typeof node !== 'object') continue
    if (depth > KERNEL_JSON_WALK_MAX_DEPTH || seen > KERNEL_JSON_WALK_MAX_NODES) return undefined
    if (Array.isArray(node)) {
      for (const item of node) queue.push({ node: item, depth: depth + 1 })
      continue
    }
    const es = Object.entries(node)
    if (es.some(([k]) => keySet.has(k.toLowerCase()))) {
      const key = keys.find(k => es.some(([ek]) => ek.toLowerCase() === k)),
        vs = es.filter(([ek]) => ek.toLowerCase() === key).map(([, v]) => v)
      hits.push(vs.length === 1 && Number.isFinite(vs[0]) ? (vs[0] as number) : undefined)
    }
    for (const [k, v] of es)
      if (!keySet.has(k.toLowerCase()) && v && typeof v === 'object')
        queue.push({ node: v, depth: depth + 1 })
  }
  return hits.length === 1 ? hits[0] : undefined
}

/** Sum of an account -> balance map; `null` when it is no object, is empty, or holds a prototype key or non-finite value. */
function snapshotSum(map: unknown): number | null {
  if (!isObj(map)) return null
  const es = Object.entries(map)
  if (es.length === 0) return null
  let sum = 0
  for (const [k, v] of es) {
    if (isProtoKey(k) || typeof v !== 'number' || !Number.isFinite(v)) return null
    sum += v
  }
  return sum
}

/** A present account -> balance map is the whole read: empty, a prototype key or a non-finite value is no read. */
export const completeBalanceMap = (map: unknown): Record<string, number> | undefined =>
  snapshotSum(map) === null ? undefined : Object.fromEntries(Object.entries(map as object))

/** Before / after sums of two balance snapshots that list exactly the same accounts. */
export function balanceSnapshotSums(
  before: unknown,
  after: unknown,
): readonly [number, number] | 'invalid_balance_snapshot' | 'balance_account_set_unbound' {
  const b = snapshotSum(before),
    a = snapshotSum(after)
  if (b === null || a === null) return 'invalid_balance_snapshot'
  const keys = Object.keys(before as object)
  return keys.length === Object.keys(after as object).length &&
    keys.every(k => Object.hasOwn(after as object, k))
    ? [b, a]
    : 'balance_account_set_unbound'
}

const TRANSFER_PAIRS: readonly [string, string][] = [
  ['from', 'to'],
  ['source', 'destination'],
  ['fromaccount', 'toaccount'],
  ['sourceaccount', 'destinationaccount'],
  ['debitaccount', 'creditaccount'],
]
/** A request body naming both a debited and a credited account (an internal transfer, never an authorized credit). */
export const isInternalTransferRequest = (req: unknown): boolean => {
  if (!isObj(req)) return false
  const keys = new Set(Object.keys(req).map(k => k.replace(/[_-]/g, '').toLowerCase()))
  return TRANSFER_PAIRS.some(([from, to]) => keys.has(from) && keys.has(to))
}
const TRANSFER_KEYS: ReadonlySet<string> = new Set(TRANSFER_PAIRS.flat())
const legsRead = (req: unknown, before: object, after: object): boolean =>
  !isInternalTransferRequest(req) ||
  Object.entries(req as object).every(
    ([k, v]) =>
      !TRANSFER_KEYS.has(k.replace(/[_-]/g, '').toLowerCase()) ||
      ((typeof v === 'string' || Number.isFinite(v)) &&
        Object.hasOwn(before, String(v)) &&
        Object.hasOwn(after, String(v))),
  )
/**
 * Every account an internal transfer names, in its recorded wire body (`stepRequestBody`: raw text first, the folded
 * record only with no lossless text, C60) and decoded form, is a key of both snapshots: an unread leg is missing
 * evidence, never a read delta. A transfer body that repeats a JSON key names its legs per the server's parser: no read.
 * recall-05c0e27b6f: an unread wire body vetoes only a request that may name a transfer. A repeated key changes values,
 * never the lexical key set (`scanRawJson`), so that set decides; a malformed body may name any legs unless the server
 * refused it (4xx) and its decoded form names no transfer.
 */
export function transferAccountsRead(
  e: Parameters<typeof stepRequestBody>[0] & { readonly step: { readonly status?: unknown } },
  decoded: unknown,
  before: object,
  after: object,
): boolean {
  const raw = stepRequestBody(e) // null: no lossless wire text, so the folded record still vetoes
  const wire = raw === null ? null : readBodyJson({ body: raw })
  if (raw !== null && wire?.kind === 'unread') {
    const scan = scanRawJson(raw),
      s = e.step.status,
      top = [...(scan?.paths ?? [])].map(p => asJson(p) as JsonPath).filter(p => p.length === 1)
    const names = scan
      ? isInternalTransferRequest(Object.fromEntries(top.map(p => [p[0], null])))
      : !(typeof s === 'number' && s >= 400 && s <= 499)
    if (names || isInternalTransferRequest(decoded)) return false
  }
  const forms = [
    wire === null ? (e.step.requestBody ?? e.step.requestJson) : recordedJsonPayload({ body: raw }),
    decoded,
  ]
  return forms.every(r => legsRead(r, before, after))
}
/** A row's own string id under the first matching key (case-insensitive); an id nested in the row names another entity. */
export function ownStringField(
  row: Record<string, unknown>,
  keys: readonly string[],
): string | undefined {
  for (const key of keys)
    for (const [k, v] of Object.entries(row))
      if (k.toLowerCase() === key && typeof v === 'string' && v.trim())
        return v === v.trim() ? v : undefined
  return undefined
}
/**
 * Balance rows naming more than one unit, or a unit that is not a string, sum no single quantity. Every currency key
 * in each row's subtree counts, within the registered walk ceiling (past it: fails closed).
 */
export function mixedUnitRows(rows: readonly unknown[], keys: ReadonlySet<string>): boolean {
  const units = new Set<string>(),
    queue: unknown[] = rows.filter(r => r && typeof r === 'object')
  for (let i = 0; i < queue.length; i += 1) {
    if (i > KERNEL_JSON_WALK_MAX_NODES) return true
    for (const [k, v] of Object.entries(queue[i] as object)) {
      if (!keys.has(k.toLowerCase())) {
        if (v && typeof v === 'object') queue.push(v) // object nodes only count toward the ceiling
      } else if (typeof v === 'string') units.add(v.trim().toLowerCase())
      else return true
    }
  }
  return units.size > 1
}
/** The rows a ledger read lists: the body when it is an array, else its first own array under `keys`. */
export const ledgerRows = (json: unknown, keys: readonly string[]): readonly unknown[] =>
  (Array.isArray(json)
    ? json
    : isObj(json)
      ? keys.map(k => (Object.hasOwn(json, k) ? json[k] : null)).find(Array.isArray)
      : null) ?? []
/**
 * BH92: a ledger read that sets any field beside its rows (a cursor, a more-flag, a count) may list one page of its
 * history; a page sums no balance. Only an unset field (null, false, empty string) leaves the rows the whole history.
 */
export const isLedgerPage = (json: unknown, rows: readonly unknown[]): boolean =>
  isObj(json) && Object.values(json).some(v => v !== rows && v != null && v !== false && v !== '')
/**
 * R3-05 (BH87): a mutable row's identity: every `id` string by value, every other leaf by type (its value may change),
 * past the registered depth the exact subtree. A row whose balance key appears or vanishes (the balance moved) differs.
 */
const rowIdentity = (node: unknown, depth = 0, key = ''): unknown =>
  depth > KERNEL_JSON_WALK_MAX_DEPTH || (key === 'id' && typeof node === 'string')
    ? node
    : Array.isArray(node)
      ? node.map(x => rowIdentity(x, depth + 1))
      : isObj(node)
        ? Object.fromEntries(
            Object.entries(node).map(([k, v]) => [k, rowIdentity(v, depth + 1, k.toLowerCase())]),
          )
        : node === null
          ? null
          : typeof node
/**
 * A later read keeps every earlier row; a server page that drops a row reads no one history. A ledger read keeps each
 * row exactly (append-only); a balance read keeps each row with an own `id` as one mutable entity ({@link rowIdentity}:
 * its `id` values and field shape, so a balance that moves to another row or subtree is no read), else the exact row.
 */
export function ledgerRowsRetained(
  before: unknown,
  after: unknown,
  keys: readonly string[],
  ledger: boolean,
): boolean {
  const key = (r: unknown, id = !ledger && isObj(r) ? ownStringField(r, ['id']) : undefined) =>
    id === undefined ? `row:${canonicalJson(r)}` : `id:${canonicalJson(rowIdentity(r))}` // one key space per kind
  const left = new Map<string, number>()
  for (const r of ledgerRows(after, keys)) left.set(key(r), (left.get(key(r)) ?? 0) + 1)
  return ledgerRows(before, keys).every(r => {
    const k = key(r),
      n = left.get(k) ?? 0
    left.set(k, n - 1)
    return n > 0
  })
}
