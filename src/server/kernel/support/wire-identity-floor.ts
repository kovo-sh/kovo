/**
 * The wire identity floor (pure k2 leaf, zero regexes, zero wordlists): the char-scan grammars that decide whether a
 * decoded wire scalar can name a tenant-issued identity (an object id, a host-format canary, a concrete mailbox) or is a
 * literal the application defines identically for every tenant (a dotted enum / message code, a SCREAMING_SNAKE
 * constant, a SemVer release version).
 *
 * Shared by the causal grant provenance leaf (`./tenancy-grant-provenance.ts`, prober identity / link harvesting) and the
 * causal authority edge (`../causal/authority-edge.ts`, B4 H2 reading 2 volunteered values), so both read one floor.
 * Imports only the `value-provenance` floor leaf, so it adds no member to the kernel file SCC.
 */
import { isHighEntropyTenancyCanary, isValidBaselineObjectId } from './value-provenance.ts'

/** Concrete mailbox identifier (`local@domain.tld`, no whitespace/wildcards/URI delimiters): char scan, zero regexes. */
export function isConcreteMailbox(v: string): boolean {
  if (v.length < 6 || v.length > 128) return false
  const at = v.indexOf('@')
  if (at <= 0 || at === v.length - 1 || v.indexOf('@', at + 1) >= 0) return false
  for (let i = 0; i < v.length; i += 1) {
    const c = v.charCodeAt(i)
    if (
      c <= 32 ||
      c >= 127 ||
      c === 34 || // "
      c === 37 || // %
      c === 39 || // '
      c === 42 || // *
      c === 44 || // ,
      c === 47 || // /
      c === 58 || // :
      c === 59 || // ;
      c === 60 || // <
      c === 62 || // >
      c === 63 // ?
    )
      return false
  }
  const labels = v.slice(at + 1).split('.')
  return labels.length >= 2 && labels.every(l => l.length > 0)
}
const hexDigit = (c: number): number =>
  c >= 48 && c <= 57 ? c - 48 : c >= 65 && c <= 70 ? c - 55 : c >= 97 && c <= 102 ? c - 87 : -1
function decodePercentOnce(s: string): string {
  if (!s.includes('%')) return s
  let out = ''
  for (let i = 0; i < s.length; i += 1) {
    if (s.charCodeAt(i) === 37 && i + 2 < s.length) {
      const hi = hexDigit(s.charCodeAt(i + 1)),
        lo = hexDigit(s.charCodeAt(i + 2))
      if (hi >= 0 && lo >= 0) {
        out += String.fromCharCode((hi << 4) | lo)
        i += 2
        continue
      }
    }
    out += s[i]!
  }
  return out
}
const isMailboxSpanChar = (c: number): boolean =>
  c > 32 &&
  c < 127 &&
  c !== 34 && // "
  c !== 37 && // %
  c !== 38 && // &
  c !== 39 && // '
  c !== 40 && // (
  c !== 41 && // )
  c !== 42 && // *
  c !== 44 && // ,
  c !== 47 && // /
  c !== 58 && // :
  c !== 59 && // ;
  c !== 60 && // <
  c !== 61 && // =
  c !== 62 && // >
  c !== 63 && // ?
  c !== 91 && // [
  c !== 92 && // \
  c !== 93 && // ]
  c !== 123 && // {
  c !== 124 && // |
  c !== 125 // }
/** Extract lowercased concrete mailboxes from raw + single-pass percent-decoded wire text (char scan, zero regexes). */
export function extractMailboxes(s: string): string[] {
  const out: string[] = []
  for (const text of s.includes('%') ? [s, decodePercentOnce(s)] : [s]) {
    if (!text.includes('@')) continue
    let start = -1
    for (let i = 0; i <= text.length; i += 1) {
      const ok = i < text.length && isMailboxSpanChar(text.charCodeAt(i))
      if (ok && start < 0) start = i
      else if (!ok && start >= 0) {
        let end = i
        while (end > start && text.charCodeAt(end - 1) === 46) end -= 1
        const cand = text.slice(start, end)
        if (cand.includes('@') && isConcreteMailbox(cand)) out.push(cand.toLowerCase())
        start = -1
      }
    }
  }
  return out
}
const isCapital = (c: number): boolean => c >= 65 && c <= 90
const isLower = (c: number): boolean => c >= 97 && c <= 122
/**
 * Classify one `.`-separated segment of a candidate dotted code identifier (zero regexes, zero wordlists):
 * - `'iso'`: exact 3-letter all-caps ASCII code (`USD`, `EUR`);
 * - `'lower'`: >= 2 lowercase ASCII letters;
 * - `'camel'`: strict lowerCamelCase ASCII letters starting & ending lowercase, >= 2 leading lowercase letters before
 *   the first capital, no adjacent capitals, no consecutive single-lowercase-tail capital hops (`abCdEf`), and no
 *   `ey[A-Z]` base64url JSON prefix (`eyJ`, `eyI`, `eyA`, ...);
 * - `null`: anything else (PascalCase usernames/hostnames, `_`, digits, > 3-char uppercase tokens, 1-char segments).
 */
function classifyDotSegment(seg: string): 'lower' | 'camel' | 'iso' | null {
  if (seg.length < 2) return null
  let allCaps = true
  for (let i = 0; i < seg.length; i += 1) {
    if (!isCapital(seg.charCodeAt(i))) {
      allCaps = false
      break
    }
  }
  if (allCaps) return seg.length === 3 ? 'iso' : null
  if (!isLower(seg.charCodeAt(0)) || !isLower(seg.charCodeAt(seg.length - 1))) return null
  if (seg.startsWith('ey') && seg.length >= 3 && isCapital(seg.charCodeAt(2))) return null
  let capitals = 0,
    lowerRun = 0,
    shortTail = false
  for (let i = 0; i < seg.length; i += 1) {
    const c = seg.charCodeAt(i)
    if (isLower(c)) {
      lowerRun += 1
    } else if (isCapital(c)) {
      if (capitals === 0 && lowerRun < 2) return null
      if (capitals > 0) {
        if (lowerRun === 0) return null
        if (lowerRun === 1) {
          if (shortTail) return null
          shortTail = true
        } else {
          shortTail = false
        }
      }
      capitals += 1
      lowerRun = 0
    } else return null
  }
  if (capitals > 0 && lowerRun === 1 && shortTail) return null
  return capitals > 0 ? 'camel' : 'lower'
}
/**
 * C10V12-P0-2: a digit-free dotted code identifier (an enum code / message key such as `<camelNamespace>.<member>` or
 * `<namespace>.<ISO3>`) is a literal the application's code defines identically for every tenant, never a pre-run
 * grant or link. Char-scan grammar, zero regexes, zero wordlists: >= 2 dot segments of pure ASCII letters (no `_`,
 * digits, `-`, `:`, `@`, PascalCase, or `ey[A-Z]` base64url JSON segments), a >= 4-char leading namespace (keeps
 * 2-3-char handle prefixes such as `ws.`, `org.`, `usr.`, `tok.`, `inv.` harvested), and either at least one strict
 * lowerCamelCase segment or a 2-segment `<namespace>.<3-letter ISO>` code (never 2-letter ccTLDs, 3-segment hostnames,
 * leading acronyms, or > 3-char uppercase tokens).
 */
export function isDottedCodeIdentifier(v: string): boolean {
  const segments = v.split('.')
  if (segments.length < 2 || segments[0]!.length < 4) return false
  // FIX-C10V13-P0-2 (R3-05): a 2-segment `<PascalType>.<member>` code needs >= 3 PascalCase humps so 2-hump
  // workspaces/tenants/domains (`AcmeCorp.main`, `SharedSpace.team`, `AliceSmith.org`) stay harvested.
  if (segments.length === 2 && pascalHumps(segments[0]!) >= 3)
    return classifyDotSegment(segments[1]!) !== null && classifyDotSegment(segments[1]!) !== 'iso'
  let hasCamel = false
  for (let idx = 0; idx < segments.length; idx += 1) {
    // FIX-C10V13-P0-2 (R3-05): only a 2-segment camel-namespaced code may carry a short digit-tail member (`<camelType>.days365`).
    const kind =
      segments.length === 2 && idx === 1 && isDigitTailMember(segments[idx]!)
        ? 'lower'
        : classifyDotSegment(segments[idx]!)
    if (kind === null) return false
    if (kind === 'iso') return segments.length === 2 && idx === 1
    if (kind === 'camel') hasCamel = true
  }
  return hasCamel
}
/** PascalCase humps of a pure-ASCII-letter segment: each capital followed by >= 2 lowercase letters, nothing else (`0` when not). */
function pascalHumps(seg: string): number {
  let humps = 0
  for (let i = 0; i < seg.length;) {
    if (!isCapital(seg.charCodeAt(i))) return 0
    let j = i + 1
    while (j < seg.length && isLower(seg.charCodeAt(j))) j += 1
    if (j - i < 3) return 0
    humps += 1
    i = j
  }
  return humps
}
const isDigit = (c: number): boolean => c >= 48 && c <= 57
/** `>= 3` lowercase ASCII letters then `1..3` ASCII digits (no leading zero on multi-digit tail), nothing else (`days365`; never `ws948271635`, `user10042`, `member0042`, `a9f3c2d1`). */
function isDigitTailMember(seg: string): boolean {
  let i = 0
  while (i < seg.length && isLower(seg.charCodeAt(i))) i += 1
  const digits = seg.length - i
  if (i < 3 || digits < 1 || digits > 3) return false
  if (digits > 1 && seg.charCodeAt(i) === 48) return false
  for (; i < seg.length; i += 1) if (!isDigit(seg.charCodeAt(i))) return false
  return true
}
/**
 * FIX-C10V13-P0-2: a digit-free, dot-free SCREAMING_SNAKE_CASE constant (>= 2 `_`-separated runs of >= 2 capital ASCII
 * letters, `ACTIVE_STATUS`) is an enum / code constant the application defines for every tenant. A digit, a lowercase
 * letter, an empty or 1-letter run, or any `.` keeps the value harvested.
 */
function isScreamingSnakeConstant(v: string): boolean {
  const runs = v.split('_')
  return (
    runs.length >= 2 &&
    runs.every(r => {
      if (r.length < 2) return false
      for (let i = 0; i < r.length; i += 1) if (!isCapital(r.charCodeAt(i))) return false
      return true
    })
  )
}
/** One low-information release identifier: 1..9 ASCII digits without a leading zero (`0` alone ok), or 1..8 single-case
 * ASCII letters. A letter+digit mix, `_`, `~`, `-`, a mixed-case or longer run is not one (the value stays harvested). */
function isReleaseIdent(s: string): boolean {
  if (s.length === 0) return false
  let digits = 0,
    lower = 0,
    upper = 0
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i)
    if (isDigit(c)) digits += 1
    else if (isLower(c)) lower += 1
    else if (isCapital(c)) upper += 1
    else return false
  }
  if (digits === s.length) return s.length <= 9 && (s.length === 1 || s.charCodeAt(0) !== 48)
  return digits === 0 && s.length <= 8 && (lower === 0 || upper === 0)
}
/**
 * FIX-C10V16-P0-1 (R3-05): a dotted release version names the software build every tenant runs, never an owner-issued
 * handle. SemVer 2.0 (§2 / §9 / §10) char-scan grammar, zero regexes, zero wordlists: an optional `v` / `V`, exactly three
 * `.`-separated all-digit core identifiers, then an optional `-` pre-release and an optional `+` build list of
 * `.`-separated {@link isReleaseIdent} identifiers (`2.38.0`, `v1.2.3-rc.1`, `10.4.12+20241012`). A 2- or 4-part core, an
 * empty identifier, a leading-zero number, a hyphenated / mixed / long identifier (`1.0.0-a9f3c2d1`) is not one.
 */
export function isReleaseVersion(v: string): boolean {
  const body = v.startsWith('v') || v.startsWith('V') ? v.slice(1) : v
  const plus = body.indexOf('+'),
    main = plus < 0 ? body : body.slice(0, plus),
    dash = main.indexOf('-'),
    core = (dash < 0 ? main : main.slice(0, dash)).split('.')
  const list = (s: string | null): boolean => s === null || s.split('.').every(isReleaseIdent)
  return (
    core.length === 3 &&
    core.every(c => c.length > 0 && isDigit(c.charCodeAt(0)) && isReleaseIdent(c)) &&
    list(dash < 0 ? null : main.slice(dash + 1)) &&
    list(plus < 0 ? null : body.slice(plus + 1))
  )
}
/**
 * The wire identity floor: a value counts as a tenant-issued identity on the wire when it passes the
 * `isValidBaselineObjectId` floor and is not an application-wide literal (a dotted enum / message code, a
 * SCREAMING_SNAKE constant or a SemVer release version), or when it is a host-format canary or a concrete mailbox.
 */
export const isWireIdentityValue = (v: string): boolean =>
  (isValidBaselineObjectId(v) &&
    !isDottedCodeIdentifier(v) &&
    !isScreamingSnakeConstant(v) &&
    !isReleaseVersion(v)) ||
  isHighEntropyTenancyCanary(v) ||
  isConcreteMailbox(v)
