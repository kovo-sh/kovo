/**
 * Wire-credential custody of one `protocol_state` arm (`layer: verify`): every credential the request carried, split
 * by who put it on the wire. `presented` = the principal-credential headers the SCRIPT set (canonical
 * `exchangeAuthHeaderPredicate` over the broker-attested auth header names, never a header wordlist); `attached` =
 * the broker's own attached-credential record (`WireCredentialProvenance`: persona-vault headers / cookies and
 * session-jar cookies, names only), `null` when the host recorded no fact for the exchange. The live seam records the
 * wire record of persona hops only, so an anonymous arm's session-jar exposure is proven per arm from the broker's
 * projected wire-auth cookie atoms ({@link armJarCustodyOf}), failing closed when that custody is absent.
 */
import { parseCookieHeaderNames, type HostExchangeFact } from '../../host-fact-log.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { decodeURIComponentSafe } from '../../core/url/decode-uri-component.ts'
import { exchangeAuthHeaderPredicate } from '../../kernel/support/request-credentials.ts'
import { queryPairsOfPathAndQuery } from './prove-exchange-views.ts'
import { requestBodyViewOf } from './prove-csrf-request-view.ts'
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
  requestHeaders: HeaderBag,
  fact: Pick<HostExchangeFact, 'wireCredentialProvenance'> | undefined,
): ProtocolWireCredentials {
  const wire = fact?.wireCredentialProvenance
  const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders: wire?.headerNames ?? [] })
  const presented = Object.entries(requestHeaders ?? {})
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

/** A jar cookie value the host cannot attest (no projected custody, or one name carried twice): never comparable. */
const UNATTESTED_JAR_VALUE = '[redacted]'

/**
 * c60-96d53360f6 G1: the request header plane a kernel arm pairs on, with every session-jar cookie the broker attached
 * (`wireCredentialProvenance.jarCookieNames`) appended to `Cookie` as `name=<run-scoped HMAC>` from the broker's
 * projected wire-auth atoms. The broker overwrites the script's `Cookie` with the jar's, so a script pair of a jar
 * cookie's name never reached the wire: the jar's attested value replaces it. A jar cookie (a `current_org` selector minted by an earlier response)
 * then binds by value across control and probe like a script cookie, instead of diverging off the plane unseen. A jar
 * cookie whose value custody does not attest reads masked, so every pairing over it fails closed. An unrecorded header
 * plane, no host fact, or no jar cookie leaves the script's plane unchanged.
 */
export function wireJarCookiePlaneOf<H extends HeaderBag>(
  requestHeaders: H,
  fact: Pick<HostExchangeFact, 'wireCredentialProvenance' | 'wireAuthCustody'> | undefined,
): H | Readonly<Record<string, string>> {
  if (requestHeaders === null || requestHeaders === undefined) return requestHeaders
  const headers: Record<string, string> = { ...requestHeaders }
  const cookieKey = Object.keys(headers).find(k => k.trim().toLowerCase() === 'cookie')
  const jar = new Set(fact?.wireCredentialProvenance?.jarCookieNames ?? [])
  if (jar.size === 0) return requestHeaders
  const atoms = fact?.wireAuthCustody?.wireCredentialAtoms.filter(a => a.carrier === 'cookie') ?? []
  const pairs = [...jar].map(name => {
    const hmacs = [...new Set(atoms.filter(a => a.name === name).map(a => a.valueHmac))]
    return `${name}=${hmacs.length === 1 ? hmacs[0] : UNATTESTED_JAR_VALUE}`
  })
  const script = (cookieKey === undefined ? '' : (headers[cookieKey] ?? ''))
    .split(';')
    .map(pair => pair.trim())
    .filter(pair => pair !== '' && !jar.has((pair.split('=', 1)[0] ?? '').trim()))
  headers[cookieKey ?? 'cookie'] = [...script, ...pairs].join('; ')
  return headers
}

/**
 * Per-arm session-jar custody of one recorded exchange, read from the broker's projected wire-auth atoms (pre-redaction
 * `Cookie` pairs as sent). `no_jar_cookie`: every cookie on the wire is one the script itself set and no earlier round
 * response minted a cookie of that name (the jar could not have replaced it). `jar_may_attach`: a wire cookie the script
 * never set, or one sharing a name an earlier response of the round minted. `unattested`: no host fact, no projected
 * custody on the arm, or (when the script set a cookie) on an earlier round exchange: fail closed, never guessed.
 */
export type ArmJarCustody =
  | { readonly kind: 'no_jar_cookie' }
  | { readonly kind: 'jar_may_attach'; readonly cookieNames: readonly string[] }
  | {
      readonly kind: 'unattested'
      readonly why: 'no_host_fact' | 'arm_unprojected' | 'round_unprojected'
    }

type JarCustodyFact = Pick<HostExchangeFact, 'wireAuthCustody'> | undefined

export function armJarCustodyOf(
  arm: { readonly seq: number; readonly requestHeaders: HeaderBag; readonly fact: JarCustodyFact },
  round: readonly { readonly seq: number; readonly fact: JarCustodyFact }[],
): ArmJarCustody {
  if (!arm.fact) return { kind: 'unattested', why: 'no_host_fact' }
  const custody = arm.fact.wireAuthCustody
  if (!custody) return { kind: 'unattested', why: 'arm_unprojected' }
  const scriptSet = new Set(parseCookieHeaderNames(headerCI(arm.requestHeaders, 'cookie')))
  const onWire = [
    ...new Set(custody.wireCredentialAtoms.filter(a => a.carrier === 'cookie').map(a => a.name)),
  ]
  const foreign = onWire.filter(n => !scriptSet.has(n))
  if (foreign.length > 0) return { kind: 'jar_may_attach', cookieNames: foreign.sort() }
  if (onWire.length === 0) return { kind: 'no_jar_cookie' }
  const earlier = round.filter(ex => ex.seq < arm.seq).map(ex => ex.fact?.wireAuthCustody)
  if (earlier.some(c => c === undefined)) return { kind: 'unattested', why: 'round_unprojected' }
  const minted = new Set(
    earlier.flatMap(c => c!.setCookieTransitions.filter(t => t.kind === 'minted').map(t => t.name)),
  )
  const shadowed = onWire.filter(n => minted.has(n))
  return shadowed.length > 0
    ? { kind: 'jar_may_attach', cookieNames: shadowed.sort() }
    : { kind: 'no_jar_cookie' }
}

/**
 * Whether a credential the script presented on `arm` was issued by the target in-run: a piece of it
 * ({@link credentialPieces}) occurs as a whole token in a response the host recorded earlier in the round, for any
 * persona: a header value (also percent-decoded), the raw body (also with `\/` unescaped), or a parsed JSON response's
 * string / number leaves and object keys. Replaying an issued credential (an API key the app hands out, a login token,
 * a session id) is genuine authentication, never a forged one, whatever carrier holds it; only `authorization` has a
 * broker-observed check (`observedValid`). The per-carrier, per-piece entry point is {@link replaysRoundIssuedCredential}.
 */
export function presentsRoundIssuedCredential(
  round: readonly Pick<
    RecordedProveExchange,
    'seq' | 'responseHeaders' | 'responseBody' | 'responseJson'
  >[],
  arm: Pick<RecordedProveExchange, 'seq'>,
  creds: Pick<ProtocolWireCredentials, 'presented'>,
): boolean {
  const pieces = creds.presented.flatMap(credentialPieces)
  return round.some(ex => {
    if (ex.seq >= arm.seq) return false
    const raw = ex.responseBody
    const body = [raw, raw.replaceAll('\\/', '/'), ...jsonTokens(ex.responseJson, [], true)]
    const headers = Object.values(ex.responseHeaders).flatMap(h => [h, decodeURIComponentSafe(h)])
    return [...body, ...headers].some(text => pieces.some(v => occursAsToken(text, v)))
  })
}

/** The script-built request plane of one recorded exchange (resolved, before the broker attaches any credential). */
type ScriptRequest = Pick<
  RecordedProveExchange,
  'seq' | 'pathAndQuery' | 'requestHeaders' | 'requestBody' | 'requestJson'
>
type RoundExchange = ScriptRequest &
  Pick<RecordedProveExchange, 'responseHeaders' | 'responseBody' | 'responseJson'>

/**
 * BH109 carrier scan, host-observed: whether `arm` replays a value the target issued earlier in the round, wherever the
 * script put it on the wire. Carriers ({@link requestCarriersOf}): the principal-credential headers the broker attests
 * (`creds.presented`), every query value, and the body (JSON leaves, form values, else the raw text), all split into
 * {@link credentialPieces}; no script-declared carrier or parameter flag is read. A piece counts as issued only when a
 * response carried it before any script request did ({@link presentsRoundIssuedCredential} up to the first request
 * that sent it): a value the script sent and the server echoed back (a write body, a search term) is the script's,
 * never the target's. Script requests are read before broker attachment, so a persona or jar credential the broker
 * put on an earlier hop never makes a later response's copy look script-originated.
 */
export function replaysRoundIssuedCredential(
  round: readonly RoundExchange[],
  arm: ScriptRequest,
  creds: Pick<ProtocolWireCredentials, 'presented'>,
): boolean {
  const pieces = new Set(requestCarriersOf(arm, creds).flatMap(credentialPieces))
  const sent = round
    .filter(ex => ex.seq < arm.seq)
    .map(ex => [ex.seq, scriptRequestTexts(ex)] as const)
  return [...pieces].some(piece => {
    const carried = { presented: [`carried:${piece}`] }
    // The issuance scan reads every sub-piece of `piece`: each one bounds it by the first request that sent it.
    const reads = credentialPieces(carried.presented[0]!)
    const sentAt = sent
      .filter(([, texts]) => texts.some(t => reads.some(r => occursAsToken(t, r))))
      .map(([seq]) => seq)
    return presentsRoundIssuedCredential(round, { seq: Math.min(arm.seq, ...sentAt) }, carried)
  })
}

/**
 * Every credential carrier of one script request as `carrier:value`: the attested principal-credential headers, each
 * query value, and the body's JSON string / number leaves, else its form field values (decoded only when the request
 * declares a form media type) plus the raw body, whose {@link credentialPieces} split also covers form-shaped text an
 * undeclared body may carry (fail closed). Keys are the API's names, never a credential the target issued.
 */
function requestCarriersOf(
  ex: ScriptRequest,
  creds: Pick<ProtocolWireCredentials, 'presented'>,
): string[] {
  const query = queryPairsOfPathAndQuery(ex.pathAndQuery).map(([, v]) => v)
  const body =
    ex.requestJson !== undefined
      ? jsonTokens(ex.requestJson, [], false)
      : [...formFieldValuesOf(ex), ex.requestBody ?? '']
  return [
    ...creds.presented,
    ...query.map(v => `query:${v}`),
    ...body.map(v => `body:${v}`),
  ].filter(c => c.slice(c.indexOf(':') + 1).trim().length > 0)
}

/** Field values of a body the wire grammar decodes as a form (declared url-encoded / multipart media type); none otherwise. */
function formFieldValuesOf(ex: ScriptRequest): string[] {
  const reading = requestBodyViewOf(ex)
  return reading.kind === 'decoded' && reading.body.format === 'form'
    ? reading.body.pairs.map(([, v]) => v)
    : []
}

/** Texts of a script request a value it sent occurs in: path + query, every script-set header, body (also decoded). */
function scriptRequestTexts(ex: ScriptRequest): string[] {
  const body = ex.requestBody ?? ''
  const texts = [ex.pathAndQuery, ...Object.values(ex.requestHeaders), body]
  const form = ex.requestJson === undefined ? formFieldValuesOf(ex) : []
  return [...texts, ...texts.map(decodeURIComponentSafe), body.replaceAll('\\/', '/'), ...form]
}

/**
 * Pieces of one presented `name:value` credential: the whole value; each part of its parameters split at whitespace,
 * `;`, `,` and quotes (a leading bare auth-scheme word is dropped, so a `Bearer` leaf never matches); the value of each
 * `key=value` / `&`-joined form part; the user and secret of a `Basic` pair (an API key may ride as the user);
 * and the percent-decoded form of each. Pieces without a word character are dropped.
 */
function credentialPieces(nameValue: string): string[] {
  const v = nameValue.slice(nameValue.indexOf(':') + 1).trim()
  const words = v.split(/\s+/)
  const params = (words.length > 1 && /^[\w-]+$/.test(words[0]!) ? words.slice(1) : words).join(' ')
  const parts = params.split(/[\s;,"'&]+/).flatMap(p => [p, p.slice(p.indexOf('=') + 1)])
  const [user = '', ...secret] =
    words.length === 2 && words[0]!.toLowerCase() === 'basic'
      ? Buffer.from(words[1]!, 'base64').toString('utf8').split(':')
      : []
  const basic = user ? [user, secret.join(':')] : []
  const pieces = [v, ...parts, ...basic]
  return [...new Set([...pieces, ...pieces.map(decodeURIComponentSafe)])].filter(t => /\w/.test(t))
}

/** String and number leaves (plus object keys when `withKeys`) of a parsed JSON value (`null` / booleans: no token). */
function jsonTokens(v: unknown, out: string[], withKeys: boolean): string[] {
  if (typeof v === 'string' || typeof v === 'number') out.push(String(v))
  else if (Array.isArray(v)) for (const x of v) jsonTokens(x, out, withKeys)
  else if (v !== null && typeof v === 'object')
    for (const [k, x] of Object.entries(v)) {
      if (withKeys) out.push(k)
      jsonTokens(x, out, withKeys)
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
 * credential, its own projected cookie atoms prove no jar cookie rode the wire ({@link armJarCustodyOf}), and no
 * presented credential is a broker-observed real token. Anything else fails closed: the server may have authenticated
 * the attached credential and ignored the forged one.
 */
export function isCredentialFreeForgedArm(
  principal: string | null,
  creds: ProtocolWireCredentials,
  jar: ArmJarCustody,
): boolean {
  return (
    principal === null &&
    creds.attached !== null &&
    creds.attached.length === 0 &&
    jar.kind === 'no_jar_cookie' &&
    !creds.observedValid
  )
}

export const FORGED_ARM_CUSTODY_GAP =
  "the kovo.probe and kovo.control arms must be sent as 'anonymous' carrying only the script-presented token: the host " +
  'refuses a forged arm sent as an authenticated persona, one the broker attached a persona or session-jar ' +
  'credential to (a wire cookie the script did not set, or one named like a cookie an earlier response of the round ' +
  'set), or one whose wire-auth custody the host never recorded; send the forged arms before any other request ' +
  'that may set a cookie. A signed-in user may send the probe only with authMutation, and only when that JWT is the ' +
  'one credential the user carries. The probe must not ' +
  'present a credential value the target issued earlier in the round in any header, query parameter or body field (an ' +
  'issued key or token is genuine, not forged)'
