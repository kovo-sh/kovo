/**
 * Wire-credential custody of one `protocol_state` arm (`layer: verify`): every credential the request carried, split
 * by who put it on the wire. `presented` = the principal-credential headers the SCRIPT set (canonical
 * `exchangeAuthHeaderPredicate` over the broker-attested auth header names, never a header wordlist); `attached` =
 * the broker's own attached-credential record (`WireCredentialProvenance`: persona-vault headers / cookies and
 * session-jar cookies, names only), `null` when the host recorded no fact for the exchange. The live seam records the
 * wire record of persona hops only, so an anonymous arm's session-jar exposure is proven from the round itself
 * (`roundJarMayAttach`): the round jar only ever holds cookies a prior response of the same isolated round set.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { decodeURIComponentSafe } from '../../core/dedup/dedupe.ts'
import { exchangeAuthHeaderPredicate } from '../../kernel/support/request-credentials.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

export interface ProtocolWireCredentials {
  /** Sorted `name:value` principal-credential headers the script presented. */
  readonly presented: readonly string[]
  /** Sorted broker-attached credential identities (names only); `null` = no host fact (custody unknown). */
  readonly attached: readonly string[] | null
  /** Whether the broker vouched for a caller-presented credential as a real in-run token (`ephemeral_observed`). */
  readonly observedValid: boolean
}

export function protocolWireCredentialsOf(
  requestHeaders: Readonly<Record<string, string>>,
  fact: Pick<HostExchangeFact, 'wireCredentialProvenance'> | undefined,
): ProtocolWireCredentials {
  const wire = fact?.wireCredentialProvenance
  const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders: wire?.headerNames ?? [] })
  const presented = Object.entries(requestHeaders)
    .filter(([k, v]) => isAuth(k) && v.trim().length > 0)
    .map(([k, v]) => `${k.trim().toLowerCase()}:${v}`)
    .sort()
  if (!fact) return { presented, attached: null, observedValid: false }
  if (!wire) return { presented, attached: [], observedValid: false }
  const persona = wire.personaHandle ?? ''
  const attached = [
    ...wire.vaultHeaderNames.map(n => `vault-header:${persona}:${n.toLowerCase()}`),
    ...wire.vaultCookieNames.map(n => `vault-cookie:${persona}:${n}`),
    ...wire.jarCookieNames.map(n => `jar-cookie:${wire.session ?? ''}:${n}`),
  ].sort()
  return { presented, attached, observedValid: wire.sources.includes('ephemeral_observed') }
}

/**
 * Whether the broker's round jar may have attached a cookie to `arm`: an earlier principal-less exchange of the same
 * isolated round (each round sends on its own fresh jar session; persona hops keep their own jar) received a
 * `Set-Cookie` response. The caller passes the round's principal-less exchanges. Over-approximates the jar
 * (fail-closed): it never reads which cookie the server set, only that the anonymous round jar is no longer empty.
 */
export function roundJarMayAttach(
  round: readonly Pick<RecordedProveExchange, 'seq' | 'responseHeaders'>[],
  arm: Pick<RecordedProveExchange, 'seq'>,
): boolean {
  return round.some(
    ex =>
      ex.seq < arm.seq &&
      Object.entries(ex.responseHeaders).some(
        ([k, v]) => k.trim().toLowerCase() === 'set-cookie' && v.trim().length > 0,
      ),
  )
}

/**
 * Whether a credential the script presented on `arm` was issued by the target in-run: a piece of it
 * ({@link credentialPieces}) occurs as a whole token in a response the host recorded earlier in the round, for any
 * persona: a header value (also percent-decoded), the raw body (also with `\/` unescaped), or a parsed JSON response's
 * string / number leaves and object keys. Replaying an issued credential (an API key the app hands out, a login token,
 * a session id) is genuine authentication, never a forged one, whatever header carries it; only `authorization` has a
 * broker-observed check (`observedValid`).
 */
export function presentsRoundIssuedCredential(
  round: readonly Pick<
    RecordedProveExchange,
    'seq' | 'responseHeaders' | 'responseBody' | 'responseJson'
  >[],
  arm: Pick<RecordedProveExchange, 'seq'>,
  creds: ProtocolWireCredentials,
): boolean {
  const pieces = creds.presented.flatMap(credentialPieces)
  return round.some(ex => {
    if (ex.seq >= arm.seq) return false
    const raw = ex.responseBody
    const body = [raw, raw.replaceAll('\\/', '/'), ...jsonTokens(ex.responseJson, [])]
    const headers = Object.values(ex.responseHeaders).flatMap(h => [h, decodeURIComponentSafe(h)])
    return [...body, ...headers].some(text => pieces.some(v => occursAsToken(text, v)))
  })
}

/**
 * Pieces of one presented `name:value` credential: the whole value; each part of its parameters split at whitespace,
 * `;`, `,` and quotes (a leading bare auth-scheme word is dropped, so a `Bearer` leaf never matches); the value of each
 * `key=value` part; the user and secret of a `Basic` pair (an API key may ride as the user); and the percent-decoded
 * form of each. Pieces without a word character are dropped.
 */
function credentialPieces(nameValue: string): string[] {
  const v = nameValue.slice(nameValue.indexOf(':') + 1).trim()
  const words = v.split(/\s+/)
  const params = (words.length > 1 && /^[\w-]+$/.test(words[0]!) ? words.slice(1) : words).join(' ')
  const parts = params.split(/[\s;,"']+/).flatMap(p => [p, p.slice(p.indexOf('=') + 1)])
  const [user = '', ...secret] =
    words.length === 2 && words[0]!.toLowerCase() === 'basic'
      ? Buffer.from(words[1]!, 'base64').toString('utf8').split(':')
      : []
  const basic = user ? [user, secret.join(':')] : []
  const pieces = [v, ...parts, ...basic]
  return [...new Set([...pieces, ...pieces.map(decodeURIComponentSafe)])].filter(t => /\w/.test(t))
}

/** String and number leaves plus object keys of a parsed JSON value (literals `null` / booleans carry no token). */
function jsonTokens(v: unknown, out: string[]): string[] {
  if (typeof v === 'string' || typeof v === 'number') out.push(String(v))
  else if (Array.isArray(v)) for (const x of v) jsonTokens(x, out)
  else if (v !== null && typeof v === 'object')
    for (const [k, x] of Object.entries(v)) {
      out.push(k)
      jsonTokens(x, out)
    }
  return out
}

/** base64url alphabet (JWT segments, opaque keys): a flanking one means `v` is only part of a longer issued token. */
const TOKEN_CHAR_RE = /[\w-]/
/** `v` occurs in `text` as a whole token: a JWT with its signature stripped (`h.p.`) is not the issued `h.p.s`. */
function occursAsToken(text: string, v: string): boolean {
  for (let i = text.indexOf(v); i >= 0; i = text.indexOf(v, i + 1)) {
    const [before, after] = [text[i - 1] ?? '', text[i + v.length] ?? '']
    if (!TOKEN_CHAR_RE.test(before) && !TOKEN_CHAR_RE.test(after)) return true
  }
  return false
}

/**
 * A forged `jwt_oauth_bypass` arm (tampered probe / invalid control) is credential-free apart from what the script
 * presented: no registered principal, the host recorded the hop, the broker attached no persona or session
 * credential, the round jar was still empty when it was sent, and no presented credential is a broker-observed real
 * token. Anything else fails closed: the server may have authenticated the attached credential and ignored the
 * forged one.
 */
export function isCredentialFreeForgedArm(
  principal: string | null,
  creds: ProtocolWireCredentials,
  jarMayAttach: boolean,
): boolean {
  return (
    principal === null &&
    creds.attached !== null &&
    creds.attached.length === 0 &&
    !jarMayAttach &&
    !creds.observedValid
  )
}

export const FORGED_ARM_CUSTODY_GAP =
  "role:'probe' and role:'control' must be sent as 'anonymous' carrying only the script-presented token: the host " +
  'refuses a forged arm sent as an authenticated persona, one the broker attached a persona or session-jar ' +
  'credential to, one sent after any response of the round set a cookie (the round jar may carry it), or one the ' +
  'host never recorded; send the forged arms before any other request that may set a cookie. The probe must not ' +
  'present a credential value the target issued earlier in the round (an issued key or token is genuine, not forged)'
