/**
 * The one shared session-end (logout) token table: the read-only privileged guard refuses a session-destroying request
 * with it, and the `temporal_revocation` kernel refuses a protocol challenge whose target path ends the session.
 */
const SESSION_END_TOKENS: ReadonlySet<string> = new Set(['logout', 'signout', 'logoff', 'signoff'])

const isLower = (c: number): boolean => c >= 0x61 && c <= 0x7a
const isUpper = (c: number): boolean => c >= 0x41 && c <= 0x5a
const isDigit = (c: number): boolean => c >= 0x30 && c <= 0x39

/** Lowercased `[a-z0-9]` runs of `text`, split at every other char, at a lower/digit -> upper edge (`doLogout`), and
 * (when `splitAcronym` is set) before the last upper of an acronym -> lower edge (`SSOLogout` -> `sso`, `logout`;
 * `LOGOUTAll` -> `logout`, `all`). */
function tokens(text: string, splitAcronym: boolean): string[] {
  const out: string[] = []
  let cur = ''
  let prevLowerOrDigit = false
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i)
    const upper = isUpper(c)
    if (!(upper || isLower(c) || isDigit(c))) {
      if (cur) out.push(cur)
      cur = ''
      prevLowerOrDigit = false
      continue
    }
    const acronymEdge =
      splitAcronym &&
      upper &&
      cur.length > 0 &&
      !prevLowerOrDigit &&
      i + 1 < text.length &&
      isLower(text.charCodeAt(i + 1))
    if (upper && cur && (prevLowerOrDigit || acronymEdge)) {
      out.push(cur)
      cur = ''
    }
    cur += upper ? String.fromCharCode(c + 0x20) : text[i]
    prevLowerOrDigit = !upper
  }
  if (cur) out.push(cur)
  return out
}

const matchesSessionEnd = (t: readonly string[]): boolean =>
  t.some(
    (tok, i) =>
      SESSION_END_TOKENS.has(tok) ||
      ((tok === 'log' || tok === 'sign') && (t[i + 1] === 'out' || t[i + 1] === 'off')),
  )

/** True when already-decoded `text` names a session end (`logout`, `signOut`, `log-out`, `sign_off`, `doLogout`'s
 * `logout` token, `SSOLogout`, `LOGOUTAll`, `LOGout`, `doLOGout`); a `-all` suffix tokenizes away. */
export function hasSessionEndToken(text: string): boolean {
  return matchesSessionEnd(tokens(text, true)) || matchesSessionEnd(tokens(text, false))
}

/** True when a raw (percent-encoded) pathname, decoded with its case kept so camelCase / acronym edges split, names a
 * session end (either whole or with per-segment `;matrix` parameters stripped so a matrix parameter never breaks a
 * split pair like `/doLog;v=1/out`); an undecodable pathname also reads `true` so a protocol-challenge veto fails
 * closed. */
export function encodedPathEndsSession(pathname: string): boolean {
  let decoded: string
  let stripped: string
  try {
    decoded = decodeURIComponent(pathname)
    stripped = pathname
      .split('/')
      .map(seg => {
        const semi = seg.indexOf(';')
        return decodeURIComponent(semi < 0 ? seg : seg.slice(0, semi))
      })
      .join('/')
  } catch {
    return true
  }
  return hasSessionEndToken(decoded) || hasSessionEndToken(stripped)
}
