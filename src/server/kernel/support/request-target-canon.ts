/**
 * Canonical request-target forms: the exact path, the dot-segment-normalized path match and the non-auth query. A leaf
 * module (no hydrator import), so every kernel layer can read them without joining the hydrator import cycle.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { sha256Hex } from '../../core/receipts/host-record-hmac.ts'

type OptStr = string | null | undefined
const AUTH_QUERY_KEYS: ReadonlySet<string> = new Set(
  'sig signature hmac mac token access_token code state nonce ts timestamp expires exp'.split(' '),
)
export const cleanExactPath = (p: OptStr): string =>
  (p ?? '').split(/[?#]/, 1)[0]!.replace(/\/+$/, '').toLowerCase()
export function matchesNormalizedDotSegmentPath(cRaw: OptStr, rRaw: OptStr): boolean {
  const norm = (s: string) => {
    const st: string[] = []
    for (const seg of cleanExactPath(s).split('/')) {
      if (!seg || seg === '.') continue
      if (seg === '..') st.pop()
      else st.push(seg)
    }
    return '/' + st.join('/')
  }
  const cp = cleanExactPath(cRaw),
    rp = cleanExactPath(rRaw)
  return Boolean(
    cp &&
    rp &&
    (rp.includes('/..') || rp.includes('/.') || cp.includes('/..') || cp.includes('/.')) &&
    norm(cp) === norm(rp),
  )
}
const canonQueryPart = (
  raw: string,
): { ok: true; decoded: string; encoded: string } | { ok: false } => {
  const decPlus: string[] = [],
    encPlus: string[] = []
  for (const pp of raw.split('+')) {
    const decSemi: string[] = [],
      encSemi: string[] = []
    for (const sp of pp.split(';')) {
      try {
        const d = decodeURIComponent(sp)
        decSemi.push(d)
        encSemi.push(encodeURIComponent(d))
      } catch {
        return { ok: false }
      }
    }
    decPlus.push(decSemi.join(';'))
    encPlus.push(encSemi.join(';'))
  }
  return { ok: true, decoded: decPlus.join('+'), encoded: encPlus.join('+') }
}
export function canonicalNonAuthQuery(p: OptStr): string {
  const qIdx = (p ?? '').indexOf('?')
  if (qIdx < 0) return ''
  const rawQs = (p ?? '').slice(qIdx + 1).split('#', 1)[0]!
  if (!rawQs) return ''
  // QA-8E3EA2A05-DUP-QUERY-KEY-ORDER + R3-05 + PMR-0454806F3D17: parse wire segments directly without `URLSearchParams`
  // so leading `?`, key case, whitespace, bare-key `=`, `+`/`%20`/`%2B`, `;`/`%3B`, and malformed `%` never alias.
  // Valid queries stably sort by case-folded (+-normalized) key while emitting original wire key case (BH79 form).
  // Any malformed `%` (or `;` inside an auth value) disables cross-pair sorting so wire order stays exact for
  // bail-on-error and lenient parsers, while valid auth keys still drop and malformed/semicolon auth values redact
  // behind a `%sig=` digest marker (never leaking raw auth values into `reqView`, never aliasing a clean query).
  const pairs: [string, string][] = []
  let hasMalformed = false
  const segs = rawQs.split('&')
  for (let idx = 0; idx < segs.length; idx += 1) {
    const seg = segs[idx]!
    if (!seg) continue
    const eqIdx = seg.indexOf('='),
      hasEq = eqIdx >= 0
    const rawK = hasEq ? seg.slice(0, eqIdx) : seg,
      rawV = hasEq ? seg.slice(eqIdx + 1) : ''
    let leadQ = '',
      keyBody = rawK
    if (idx === 0 && rawK.startsWith('?')) {
      let i = 0
      while (i < rawK.length && rawK[i] === '?') i += 1
      leadQ = rawK.slice(0, i)
      keyBody = rawK.slice(i)
    }
    const kp = canonQueryPart(keyBody)
    if (!kp.ok) {
      hasMalformed = true
      const wireSeg = idx > 0 && pairs.length === 0 && rawK.startsWith('?') ? `&${seg}` : seg
      pairs.push([(leadQ + keyBody).toLowerCase(), wireSeg])
      continue
    }
    const lk = (leadQ + kp.decoded).toLowerCase()
    const encK = leadQ + kp.encoded
    const vp = hasEq ? canonQueryPart(rawV) : { ok: true as const, decoded: '', encoded: '' }
    if (!vp.ok) hasMalformed = true
    if (AUTH_QUERY_KEYS.has(lk)) {
      if (!vp.ok || rawV.includes(';')) {
        hasMalformed = true
        pairs.push([lk, `%sig=${encK}:${sha256Hex(rawV).slice(0, 16)}`])
      }
      continue
    }
    pairs.push([lk.replaceAll('+', ' '), hasEq ? `${encK}=${vp.ok ? vp.encoded : rawV}` : encK])
  }
  const ordered = hasMalformed ? pairs : pairs.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return ordered.map(([, kv]) => kv).join('&')
}
