/**
 * Hosted-runtime persona session custody (the `createKovoScanRuntime` broker's analogue of `RequestAdmissionEngine`'s
 * `sessionDestructiveLogoutDenial`):
 *
 * - `refuseCredentialedLogout`: a credentialed hop (initial or followed redirect) to a logout / signout route is
 *   refused before the wire write with the structured seam refusal (`BROKER_DENIED`, `session_destructive_logout`),
 *   via the ONE canonical predicate — a logout sent as a persona revokes its server-side session for the whole run.
 * - `absorbPersonaSetCookies`: a response `Set-Cookie` never clears an operator-attested credential cookie on the
 *   shared persona jar, and a `401` never rewrites one; round (`session`) jars stay faithful and fully mutable.
 */
import { sessionDestructiveLogoutDenial } from '../boundary/transport/session-destructive-path.ts'
import { SeamBrokerRefusal } from '../engine/coding-swarm/broker-refusal.ts'
import { assertNever } from '../engine/coding-swarm/seam-contracts.ts'

/** Throws the structured broker refusal when `persona` (null = anonymous) would hit a logout route at `url`. */
export function refuseCredentialedLogout(
  persona: string | null,
  url: URL,
  bump: (name: string) => void,
): void {
  const denial = sessionDestructiveLogoutDenial(
    { kind: 'http', personaHandle: persona },
    url.pathname,
  )
  if (!denial) return
  bump('broker.session_destructive_logout_refused')
  throw new SeamBrokerRefusal(
    'BROKER_DENIED',
    url.origin,
    'session_destructive_logout',
    undefined,
    denial.reason,
  )
}

/** Which jar a response's cookies land in: the shared persona jar guards its attested credential cookie names. */
export type PersonaJarCustody =
  | { readonly kind: 'shared_persona'; readonly credentialCookies: ReadonlySet<string> }
  | { readonly kind: 'unguarded' }

interface ParsedSetCookie {
  readonly name: string
  readonly value: string
  readonly clears: boolean
}

function parseSetCookie(line: string, nowMs: number): ParsedSetCookie | null {
  const [pair = '', ...attrs] = line.split(';')
  const eq = pair.indexOf('=')
  if (eq <= 0) return null
  const name = pair.slice(0, eq).trim()
  const value = pair.slice(eq + 1).trim()
  let clears = value === ''
  for (const attr of attrs) {
    const aeq = attr.indexOf('=')
    if (aeq < 0) continue
    const key = attr.slice(0, aeq).trim().toLowerCase()
    const v = attr.slice(aeq + 1).trim()
    if (key === 'max-age' && /^-?\d+$/.test(v) && Number(v) <= 0) clears = true
    if (key === 'expires') {
      const at = Date.parse(v)
      if (Number.isFinite(at) && at <= nowMs) clears = true
    }
  }
  return { name, value, clears }
}

/**
 * Apply response `Set-Cookie` lines to `jar` (a clearing cookie — empty value, `Max-Age<=0`, past `Expires` — deletes);
 * returns how many credential-cookie writes the shared persona jar refused.
 */
export function absorbPersonaSetCookies(
  jar: Map<string, string>,
  lines: readonly string[],
  input: { readonly custody: PersonaJarCustody; readonly status: number; readonly nowMs: number },
): number {
  const { custody } = input
  let refused = 0
  for (const line of lines) {
    const c = parseSetCookie(line, input.nowMs)
    if (!c) continue
    switch (custody.kind) {
      case 'shared_persona':
        if (custody.credentialCookies.has(c.name) && (c.clears || input.status === 401)) {
          refused += 1
          continue
        }
        break
      case 'unguarded':
        break
      default:
        return assertNever(custody, 'PersonaJarCustody')
    }
    if (c.clears) jar.delete(c.name)
    else jar.set(c.name, c.value)
  }
  return refused
}
