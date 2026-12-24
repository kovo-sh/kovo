/**
 * DJBLH W0-B Token-Linked Prior-Grant Closure (`HF-1`, layer `verify`, zero kernel edits). Every lab fork is a clone of
 * one frozen `S_0`, so a disposed `kovo.fork()` universe and the settling proof round mint the same primary keys and
 * share the app's own signing secrets: a stateless HMAC share link (or any other wire token) one universe emitted stays
 * redeemable in the next, with no DB row behind it. That wire token is a causal bridge out of the fork no DB diff sees.
 *
 * The run-wide `priorRunGrants` projection already keeps every credentialed hop and every replay-safe read, whatever
 * universe it dialed; the one class it drops is a persona-less state change (a credentialless host replay of an earlier
 * write probe must not read as a redeemer of that round's own canary). This closure keeps such a hop anyway when a
 * token its RESPONSE emitted reappears on a request plane of the settling round, so the kernel, never the host, decides
 * whether that link is an intervening share or grant. Additive only: no candidate the projection kept is ever dropped.
 *
 * A token is a maximal `[A-Za-z0-9_-]` run of at least 6 characters (the kernel's relayable-credential floor) that
 * names no static `S_0` marker: a letterless run (a seeded primary key, counter, timestamp or date) and a single-case
 * alphabetic run (a JSON key or word) never link. A token the hop's own request already carried is an echo, not an
 * emission. Every plane is the host-recorded fact (never a script-supplied value); a URL plane is read raw and
 * percent-decoded.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'

const isDigit = (c: number): boolean => c >= 48 && c <= 57
const isUpper = (c: number): boolean => c >= 65 && c <= 90
const isLower = (c: number): boolean => c >= 97 && c <= 122
const isTokenChar = (c: number): boolean =>
  isDigit(c) || isUpper(c) || isLower(c) || c === 45 /* - */ || c === 95 /* _ */

/** Whether one maximal token run can name an emitted handle (never a static seed PK or a plain word). */
function isLinkableToken(token: string): boolean {
  if (token.length < 6) return false
  let digit = false
  let upper = false
  let lower = false
  for (let i = 0; i < token.length; i++) {
    const c = token.charCodeAt(i)
    digit ||= isDigit(c)
    upper ||= isUpper(c)
    lower ||= isLower(c)
  }
  // A letterless run (a seeded PK, counter, timestamp or date) never links; a letter run needs a digit or mixed case.
  return (upper || lower) && (digit || (upper && lower))
}

/** Every linkable maximal token run of `text`. */
function linkableTokensOf(text: string, into: Set<string>): Set<string> {
  let start = -1
  for (let i = 0; i <= text.length; i++) {
    const inToken = i < text.length && isTokenChar(text.charCodeAt(i))
    if (inToken && start < 0) start = i
    if (!inToken && start >= 0) {
      const token = text.slice(start, i)
      if (isLinkableToken(token)) into.add(token)
      start = -1
    }
  }
  return into
}

/** The raw text and, when it decodes, the percent-decoded text of one URL plane. */
function urlPlanes(pathAndQuery: string): readonly string[] {
  try {
    return [pathAndQuery, decodeURIComponent(pathAndQuery)]
  } catch (err) {
    // A malformed escape: the raw plane alone still carries every unescaped token (no decode to read).
    if (err instanceof URIError) return [pathAndQuery]
    throw err
  }
}

/** Every linkable token one host-recorded request carried (URL, header values, raw body). */
function requestTokensOf(f: Readonly<HostExchangeFact>, into = new Set<string>()): Set<string> {
  for (const plane of urlPlanes(f.pathAndQuery)) linkableTokensOf(plane, into)
  // An unrecorded header plane (systemic-7f3a7c1298) contributes no tokens: as an echo filter that keeps more emitted
  // tokens (additive), and a round fact carrying one links every candidate (`tokenLinkToRound`).
  for (const value of Object.values(f.requestHeaders ?? {})) linkableTokensOf(value, into)
  if (f.rawRequestBody !== null) linkableTokensOf(f.rawRequestBody, into)
  return into
}

/** Every linkable token one host-recorded response emitted (header values, raw body) that its request never carried. */
function emittedTokensOf(f: Readonly<HostExchangeFact>): ReadonlySet<string> {
  const emitted = new Set<string>()
  for (const value of Object.values(f.responseHeaders)) linkableTokensOf(value, emitted)
  if (f.rawResponseBody !== null) linkableTokensOf(f.rawResponseBody, emitted)
  for (const echoed of requestTokensOf(f)) emitted.delete(echoed)
  return emitted
}

/**
 * The closure predicate of one settling round: `true` when the run fact `f` (outside the round) emitted a token the
 * round's own host-recorded requests carry. The round's request tokens are read once, on the first query.
 */
export function tokenLinkToRound(
  roundFacts: () => readonly Readonly<HostExchangeFact>[],
): (f: Readonly<HostExchangeFact>) => boolean {
  let roundTokens: ReadonlySet<string> | null = null
  let roundPlaneUnrecorded = false
  return f => {
    if (roundTokens === null) {
      const tokens = new Set<string>()
      for (const rf of roundFacts()) {
        roundPlaneUnrecorded ||= rf.requestHeaders === null
        requestTokensOf(rf, tokens)
      }
      roundTokens = tokens
    }
    // A round request whose header plane is unrecorded may carry any token: keep every candidate (the kernel decides).
    if (roundPlaneUnrecorded) return true
    const carried = roundTokens
    if (carried.size === 0) return false
    for (const token of emittedTokensOf(f)) if (carried.has(token)) return true
    return false
  }
}
