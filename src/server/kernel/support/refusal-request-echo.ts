/**
 * DJ-GFT-S1 (R3-05): a refused replay-safe REST read echoes its own request back. A validation error naming the rejected
 * query parameter (`GET /clients?orderBy=1 -> 403 {"errors":[{"parameterName":"orderBy"}]}`, or a `400` naming a projection
 * field) hands no one a handle: the server only repeated what the requester sent. This module subtracts exactly those echoed
 * URL tokens from the issuer planes of the tenancy handle veto, and only when every structural guard holds.
 *
 * Subtraction only: the issuer's standing is always the `denied_or_not_found` {@link wireRefusalStanding} (a cut `400` stays a
 * `full_issuer`, never flips `blind`), and a handle-grade URL token (digit, long non-periodic, random mixed case, baseline
 * object id) is never subtracted, so a handle the victim passed through a refused read still ties. Tokens are case-folded, so
 * the random-mixed-case grade is read on BOTH spellings: a URL token whose case-fold collides with a mixed-case handle the
 * response spells (`?ref=kxpmqrlwzt -> 403 {"value":"KxPmQrLwZt"}`) is a freshly issued handle, never an echo (R3-05 P0), and
 * so is any probe-floor-grade case variant the response alone spells (`{"value":"kXpmqrlwzt"}`): an echo repeats the URL
 * spelling byte-exact.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import {
  type IssuerStanding,
  type ResponseEnvelope,
  wireRefusalStanding,
} from './clean-wire-refusal.ts'
import { asJson, repeatsJsonKey } from './json-leaves.ts'
import { respHdr } from './tenancy-static-media.ts'
import { safeReadGrantVerb } from './tenancy-visibility-helpers.ts'
import {
  foldStatus,
  outcomeIsDeniedOrNotFound,
  outcomeIsMalformedRefusal,
} from './typed-outcome.ts'

/** The veto's case-folded URL / body tokenizer (`floor`: handle floor; `dot`: split non-code dotted pieces). */
export type EchoTokenizer = (s: string, floor: boolean, dot: boolean) => readonly string[]
/** Whether case-folded `token` is handle-grade, reading its raw spelling in `raw` (a URL or a response-side text: mixed case
 * survives only there). */
export type HandleGradePredicate = (token: string, raw: string) => boolean

export interface IssuerReading {
  /** ALWAYS equals `wireRefusalStanding(f, 'denied_or_not_found', envelope).kind` (S1-P0-1). */
  readonly standing: IssuerStanding['kind']
  /** Identity unless all 7 guards hold; strips only non-handle-grade tokens present in `f.pathAndQuery` (S1-P0-2). */
  readonly strip: (s: Set<string> | null) => Set<string> | null
}

/** Random mixed-case handle (`>= 3` `a->A` steps, or `>= 3` capitals across `>= 2` case transitions; zero regexes),
 * distinct from short camelCase (`officeId`, `sortByDate`) and single-acronym (`userURL`, `XMLParser`) param names. */
export const isMixedCaseHandle = (s: string): boolean => {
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
/** A non-null top-level `data` / `result` member (array roots: of any element): the refusal may carry a partial result. */
const carriesResult = (n: unknown): boolean =>
  Array.isArray(n)
    ? n.some(carriesResult)
    : !!n &&
      typeof n === 'object' &&
      ((n as { data?: unknown }).data != null || (n as { result?: unknown }).result != null)

/** Whether the response may carry a top-level `data` / `result` (pre-parsed record or raw wire text). A repeated JSON key
 * (a first-wins reader may see a shadowed `data`), unparseable JSON-like text, a JSON content type or any raw `"data"` /
 * `"result"` spelling in an unparseable body fails closed. */
function mayCarryResult(f: FactExchange, rawResp: string): boolean {
  if (carriesResult(f.responseJson)) return true
  const text = rawResp.trim()
  if (text === '') return false
  if (repeatsJsonKey(text)) return true
  const json = asJson(text)
  if (json !== undefined) return carriesResult(json)
  return (
    text.startsWith('{') ||
    text.startsWith('[') ||
    text.includes('"data"') ||
    text.includes('"result"') ||
    respHdr(f, 'content-type').some(v => v.toLowerCase().includes('json'))
  )
}

/**
 * The non-handle-grade tokens of `f`'s own request URL that its refused safe-read response may merely echo, or `null` when
 * any guard fails: REST only; a wire 401 / 403 / 404 or malformed 400; no `Set-Cookie`; a replay-safe read that is not a
 * share / grant (flag or grant / action verb); a complete clean `client_rejection` wire refusal; no top-level result.
 */
export function safeReadRefusalEcho(
  f: FactExchange,
  isShareOrGrantMutation: boolean,
  envelope: ResponseEnvelope,
  safeRead: (f: FactExchange) => boolean,
  toks: EchoTokenizer,
  isHandleGrade: HandleGradePredicate,
  rawResp: string,
): ReadonlySet<string> | null {
  if (f.transport !== 'rest') return null
  const o = foldStatus(f.status)
  if (!outcomeIsDeniedOrNotFound(o) && !outcomeIsMalformedRefusal(o)) return null
  if (respHdr(f, 'set-cookie').length > 0) return null
  if (!safeRead(f)) return null
  const url = f.pathAndQuery.split('#', 1)[0]!
  if (isShareOrGrantMutation || safeReadGrantVerb(f, url.split('?', 1)[0]!)) return null
  if (wireRefusalStanding(f, 'client_rejection', envelope).kind !== 'refused_complete') return null
  if (mayCarryResult(f, rawResp)) return null
  const spelt = responseSpellings(f, rawResp)
  return new Set(
    toks(url, false, false).filter(
      t =>
        !isHandleGrade(t, url) &&
        !spelt.some(s => isHandleGrade(t, s)) &&
        echoesVerbatim(t, url, spelt, toks),
    ),
  )
}

/** Each case-preserving spelling of case-folded `t` in `s` (every case-insensitive occurrence, sliced as written), or `null`
 * when an occurrence cannot be sliced back to `t` (a case mapping that changes length): unreadable, never an echo. */
function spellingsOf(t: string, s: string): string[] | null {
  const low = s.toLowerCase(),
    out: string[] = []
  for (let i = low.indexOf(t); i >= 0; i = low.indexOf(t, i + 1)) {
    const r = s.slice(i, i + t.length)
    if (r.toLowerCase() !== t) return null
    out.push(r)
  }
  return out
}

/** Whether the response only repeats URL token `t` as sent (R3-05 P0): every response-side spelling of `t` that clears the
 * probe handle floor (`kXpmqrlwzt` for a sent `?ref=kxpmqrlwzt`, not only a random mixed-case one) is byte-exact a URL
 * spelling of it. A floor-grade case variant the response alone spells is a freshly issued handle, never an echo; a
 * below-floor variant (`Fields` for a sent `fields`) is never a probe token, so it stays subtractable. */
function echoesVerbatim(
  t: string,
  url: string,
  spelt: readonly string[],
  toks: EchoTokenizer,
): boolean {
  const sent = new Set(spellingsOf(t, url) ?? [])
  return spelt.every(s => {
    const rs = spellingsOf(t, s)
    return (
      rs !== null &&
      rs.every(
        r => sent.has(r) || (toks(r, true, false).length === 0 && toks(r, true, true).length === 0),
      )
    )
  })
}

/** One JS / JSON escape-decoding round (`\\uXXXX`, `\\xXX` to their character, `\\n`-style to a separator), as the issuer
 * planes unescape a body before tokenizing it. A changed round is strictly shorter, so iterating it reaches a fixpoint. */
const unescRound = (s: string): string =>
  s.replace(/\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|\\[nrtbfv]/gi, (_, u?: string, x?: string) =>
    (u ?? x) === undefined ? ' ' : String.fromCharCode(parseInt((u ?? x)!, 16)),
  )

const isHexDigit = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)
/** One percent-decoding round (`%XX` to its character; zero regexes), as the issuer tokenizer percent-decodes a text before
 * case-folding it. A changed round is strictly shorter, so iterating it reaches a fixpoint. */
const pctRound = (s: string): string => {
  if (!s.includes('%')) return s
  let out = ''
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] === '%' && isHexDigit(s.charCodeAt(i + 1)) && isHexDigit(s.charCodeAt(i + 2))) {
      out += String.fromCharCode(parseInt(s.slice(i + 1, i + 3), 16))
      i += 2
    } else out += s[i]
  }
  return out
}

/** Every response-side text whose spelling the issuer planes may case-fold into a token (a superset, so grading only
 * ever keeps more tokens): the raw body, every key and leaf of the parsed / re-parsed JSON body, every header value, and
 * each escape-decoding round of each, each then percent-decoded round by round (a clipped JSON string decoded, then
 * unescaped, then percent-decoded). */
function responseSpellings(f: FactExchange, rawResp: string): string[] {
  const out: string[] = []
  const add = (s: string) => {
    for (let cur = s, prev = ''; cur !== prev; prev = cur, cur = unescRound(cur))
      for (let p = cur, pp = ''; p !== pp; pp = p, p = pctRound(p)) out.push(p)
  }
  add(rawResp)
  for (const v of Object.values(f.responseHeaders)) add(v)
  const stack: unknown[] = [f.responseJson, asJson(rawResp.trim())]
  while (stack.length > 0) {
    const n = stack.pop()
    if (typeof n === 'string' || typeof n === 'number') add(String(n))
    else if (n && typeof n === 'object')
      for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
        add(k)
        stack.push(v)
      }
  }
  return out
}

/** How `f` stands as a handle issuer, plus the echo subtraction applied to its finished issued planes. */
export function refusalIssuerReading(
  f: FactExchange,
  isShareOrGrantMutation: boolean,
  envelope: ResponseEnvelope,
  safeRead: (f: FactExchange) => boolean,
  toks: EchoTokenizer,
  isHandleGrade: HandleGradePredicate,
  rawResp: string,
): IssuerReading {
  const standing = wireRefusalStanding(f, 'denied_or_not_found', envelope).kind,
    echo = safeReadRefusalEcho(
      f,
      isShareOrGrantMutation,
      envelope,
      safeRead,
      toks,
      isHandleGrade,
      rawResp,
    )
  return {
    standing,
    strip: s => (s && echo ? new Set([...s].filter(t => !echo.has(t))) : s),
  }
}
