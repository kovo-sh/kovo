/**
 * Cookie-jar reads for the tenancy handle veto (pure k2 support leaf, moved verbatim from `oracles/tenancy-handle-veto.ts`).
 *
 * RFC 6265 / RFC 9110 `Cookie` and `Set-Cookie` grammar reads (cookie names, held jar names, same-persona session rolls) plus
 * {@link isRefusedCookielessSafeRead}, the redeemer-plane exclusion for a refused, cookieless, replay-safe REST read.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { type ResponseEnvelope, wireRefusalStanding } from './clean-wire-refusal.ts'
import { respHdr } from './tenancy-static-media.ts'
import { isAnonExchange } from './tenant-identity.ts'
import type { TenancyCanaryExchange } from './tenancy-types.ts'

/** RFC 9110 IMF-fixdate `Expires` (the only comma a single Set-Cookie may legally carry). */
export const IMF_EXPIRES = // @syntactic-regex: RFC 9110 Set-Cookie grammar (IMF-fixdate)
  /;[ \t]*expires=[a-z]{3}, \d{2}[ -][a-z]{3}[ -]\d{2,4} \d{2}:\d{2}:\d{2} gmt[ \t]*(?=;|,|\r|\n|$)/gi
/** Cookie names of `Cookie` (`set: false`, non-empty value only) or `Set-Cookie` field values; a fragment that is not a `name=` pair is `null`. */
export function cookieNames(f: FactExchange, set: boolean): (string | null)[] {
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
export function heldSetCookieNames(f: FactExchange): string[] {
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
export const sameCookieRefresh = (
  ex: TenancyCanaryExchange,
  f: FactExchange,
  held: ReadonlySet<string>,
): boolean =>
  !isAnonExchange(ex) &&
  f.hasAuthHeaders &&
  cookieNames(f, true).length > 0 &&
  cookieNames(f, true).every(n => n !== null && n !== '' && held.has(n))
/** PGI Option C L1 (R3-05): a refused cookieless safe read redeemed nothing. A REST (never RPC / framed: a 4xx error envelope may
 * carry a partial result) replay-safe read (`safeRead`: GET / HEAD Operation-IR read, no verb override, empty request body) that
 * set no cookie and stands as a denied / not-found wire refusal (integer 401 / 403 / 404, no `Location` / `Refresh` /
 * `Authorization` response header: `wireRefusalStanding` is not `full_issuer`) handed no session over and was not fulfilled
 * (RFC 9110 §9.2.1 / §15.5), whether or not its refusal body is whole: on the redeemer plane only the status and the jar decide.
 * Any `Set-Cookie`, a write, an override, a body-carrying read, non-REST transport, and every other status (`400`, `409`, `5xx`,
 * none) keep the hop a redeemer (fail closed). Redeemer plane ONLY: the issuer plane keeps its own standing. */
export const isRefusedCookielessSafeRead = (
  f: FactExchange,
  envelope: ResponseEnvelope,
  safeRead: (f: FactExchange) => boolean,
): boolean =>
  f.transport === 'rest' &&
  safeRead(f) &&
  respHdr(f, 'set-cookie').length === 0 &&
  wireRefusalStanding(f, 'denied_or_not_found', envelope).kind !== 'full_issuer'
