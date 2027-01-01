/**
 * Non-vault token admission and vault-secret exclusion of the caller plane, both by value and never by header name:
 *
 *  - {@link isRedeemedTokenAdmitted}: whether an anonymous caller may present one token digest on this request's exact
 *    `(run, egress.roundId, fork, origin)`. The round is the host's own stamp, so every jar of one round redeems alike;
 *  - {@link redeemedHeaderNamesOf}: the custom headers (`X-API-Key`, `Private-Token`, ...) of one hop that carry such a
 *    token, so its provenance names them as credentials;
 *  - {@link vaultHeaderGuard}: refuses, before the wire, an anonymous script header whose value is a persona vault secret;
 *  - {@link vaultSecretAbsentFrom}: whether no header, cookie, URL or body value of a sent request was one.
 *
 * A sign-in legitimately submits a password (`user.loginAs`, `user.secret` on a `kovo.jar()` hop), so a body or URL is
 * sealed as a fact and never refused, and a header value the host itself substituted (`hostVaultSecrets`) is let through.
 * What anyone sends before a sign-in (the login email, a public client key) proves no identity and is no vault secret, nor
 * does a declared header value several personas share or the app ships in its own scripts (`app-shipped-values.ts`).
 */
import { createHash } from 'node:crypto'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { credentialBareForms, parseAuthCredentials } from '../../core/http/auth-credentials.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { NamedSecret } from '../../redact.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import {
  MIN_PERSONA_SECRET_NEEDLE_LENGTH,
  MIN_PRIMARY_SECRET_NEEDLE_LENGTH,
} from '../custody/vault-secret-needles.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'
import {
  REDEEMED_TOKEN_ADMITTED_EVENT,
  redeemedForkScopeOf,
  type RedeemedTokenAllowlist,
} from './broker-redeemed-tokens.ts'
import { isRfcRequestCredentialHeader } from './request-admission-headers.ts'

/** Storage event: an anonymous request put a persona vault secret on the wire (a sign-in, or a smuggled value). */
export const VAULT_SECRET_CARRIED_EVENT = 'broker.wire_auth.vault_secret_carried'

const sha256Hex = (value: string): string =>
  createHash('sha256').update(value, 'utf8').digest('hex')

/** A field value whole and every bare secret it carries under any RFC 9110 auth-scheme. */
const credentialForms = (value: string): string[] => [value.trim(), ...credentialBareForms(value)]

/** Match Basic's decoded password for vault exclusion as well as the scheme-generic wire forms. */
function vaultCredentialForms(value: string): string[] {
  const forms = credentialForms(value)
  const credentials = parseAuthCredentials(value)
  if (credentials?.scheme === 'basic' && 'token68' in credentials) {
    const pair = Buffer.from(credentials.token68, 'base64').toString('utf8')
    const colon = pair.indexOf(':')
    forms.push(pair)
    if (colon !== -1) forms.push(pair.slice(colon + 1))
  }
  return forms
}

const isAnonymous = ({ persona, personaHandle }: BrokerHttpRequest): boolean => {
  const handle = persona ?? personaHandle
  return handle === undefined || isUnauthenticatedPersonaId(handle)
}

/** The broker custody one redemption reads. `vaultDigests` is read only for a registered digest. */
export interface RedeemedAdmissionCustody {
  readonly runKey: string
  readonly allowlist: RedeemedTokenAllowlist
  /** The run's retired-credential exclusion overflowed: no token can be proven non-vault. */
  readonly saturated: boolean
  readonly vaultDigests: () => ReadonlySet<string>
  readonly store: SecondOrderStore | undefined
}

/** Whether `req` may present the token on `origin` (module doc); emits `broker.admission.redeemed_token_admitted`. */
export function isRedeemedTokenAdmitted(
  custody: RedeemedAdmissionCustody,
  req: BrokerHttpRequest,
  origin: CanonicalOrigin,
  tokenDigestSha256: string,
): boolean {
  const { runKey, allowlist } = custody
  if (!isAnonymous(req) || custody.saturated) return false
  const scope = {
    round: req.egress.roundId,
    origin,
    forkScope: redeemedForkScopeOf(req.forkDial, origin),
  }
  if (!allowlist.has(runKey, scope, tokenDigestSha256)) return false
  if (custody.vaultDigests().has(tokenDigestSha256)) return false
  custody.store?.event(
    runKey === 'default' ? null : runKey,
    REDEEMED_TOKEN_ADMITTED_EVENT,
    'Captured non-vault token redeemed on the anonymous caller plane.',
    { runId: runKey },
  )
  return true
}

/** Lowercased custom header names of one outbound hop whose value is an admitted redeemed token. */
export function redeemedHeaderNamesOf(
  headers: HeaderBag,
  isRedeemed: (tokenDigestSha256: string) => boolean,
): string[] {
  return Object.entries(headers ?? {}).flatMap(([raw, value]) => {
    const name = raw.trim().toLowerCase()
    if (value === undefined || isRfcRequestCredentialHeader(name)) return []
    return credentialForms(String(value)).some(form => isRedeemed(sha256Hex(form))) ? [name] : []
  })
}

type Personas = ReadonlyMap<string, ResolvedPersona>

/** Values the vault holds that identify no signed-in person (module doc), unless one is also a persona's own secret. */
function publicSignInValues(
  personas: Personas,
  isAppShipped: (value: string) => boolean,
): ReadonlySet<string> {
  const own = new Set<string>()
  const open = new Set<string>()
  const add = (to: Set<string>, value: string | undefined): void => {
    if (value) for (const form of credentialForms(value)) to.add(form)
  }
  const extras = new Map<string, number>()
  for (const { secret, session, loginConfig, extraHeaders } of personas.values()) {
    add(own, secret)
    add(own, session?.value)
    for (const value of [loginConfig?.email, loginConfig?.apiKey, loginConfig?.apikey])
      add(open, value)
    for (const value of Object.values(loginConfig?.headers ?? {})) add(open, value)
    for (const companions of Object.values(session?.headerCustody?.companions ?? {}))
      for (const value of Object.values(companions)) add(open, value)
    for (const value of new Set(Object.values(extraHeaders ?? {})))
      extras.set(value, (extras.get(value) ?? 0) + 1)
  }
  // One static app key several personas send tells none of them apart; nor does one the app hands to everyone.
  for (const [value, holders] of extras) if (holders > 1 || isAppShipped(value)) add(open, value)
  for (const value of own) open.delete(value)
  return open
}

/** Every bare form of the persona vault secrets in `secrets`, without the {@link publicSignInValues}. */
export function vaultSecretValues(
  secrets: readonly NamedSecret[],
  personas: Personas | undefined,
  isAppShipped: (value: string) => boolean,
): ReadonlySet<string> {
  const open = publicSignInValues(personas ?? new Map(), isAppShipped)
  const values = new Set<string>()
  for (const { value } of secrets)
    for (const form of vaultCredentialForms(value))
      if (form.length >= MIN_PRIMARY_SECRET_NEEDLE_LENGTH && !open.has(form)) values.add(form)
  return values
}

/**
 * The pre-wire guard of an anonymous script request's headers (`undefined`: any other request, whose vault values the
 * broker or a page's own sign-in put there). `values` is read at the first header. A secret shorter than a needle may
 * spell an ordinary word, so it only shows in the sealed fact.
 */
export function vaultHeaderGuard(
  req: BrokerHttpRequest,
  values: () => ReadonlySet<string>,
): ((headerValue: string) => boolean) | undefined {
  if (!isAnonymous(req) || req.egress.plane !== 'script_http') return undefined
  const hostValues = new Set((req.hostVaultSecrets ?? []).map(value => value.trim()))
  const substituted = new Set([...hostValues].flatMap(credentialForms))
  let held: ReadonlySet<string> | null = null
  return headerValue => {
    if (hostValues.has(headerValue.trim())) return false
    const forms = vaultCredentialForms(headerValue).filter(
      form => form.length >= MIN_PERSONA_SECRET_NEEDLE_LENGTH && !substituted.has(form),
    )
    if (forms.length === 0) return false
    held ??= values()
    for (const form of forms) if (held.has(form)) return true
    return false
  }
}

/** Every carrier of one sent request, before redaction. */
export interface SentRequestCarriers {
  readonly headers: HeaderBag
  /** The first target and every followed one. */
  readonly urls: readonly URL[]
  readonly body: string | Buffer | null
}

/** The readings of a text: verbatim, and percent-decoded as a form or query spells it. */
function urlReadings(url: URL): string[] {
  const path = url.pathname.split('/').map(segment => {
    try {
      return decodeURIComponent(segment)
    } catch (err) {
      if (!(err instanceof URIError)) throw err
      return segment // a malformed escape is what the wire carried
    }
  })
  return [url.href, ...path, ...[...url.searchParams].flat()]
}

function headerReadings(headers: HeaderBag): string[] {
  return Object.entries(headers ?? {}).flatMap(([name, raw]) => {
    if (raw === undefined) return []
    const value = String(raw)
    if (name.trim().toLowerCase() === 'cookie')
      return [value, ...value.split(';').map(pair => pair.slice(pair.indexOf('=') + 1))]
    return [value]
  })
}

/** Every scalar of a decoded JSON value, as text. */
function jsonScalars(root: unknown): string[] {
  const out: string[] = []
  const open: unknown[] = [root]
  while (open.length > 0) {
    const value = open.pop()
    if (value !== null && typeof value === 'object')
      for (const v of Object.values(value)) open.push(v)
    else out.push(String(value))
  }
  return out
}

/**
 * A body's readings. `opaque`: text of no JSON or form structure, where a short secret is looked for inside it too.
 * `unread`: a compressed body, or JSON the reader cannot settle on one value for, so nothing about it is proven.
 */
type BodyReadings =
  | { readonly kind: 'read'; readonly texts: readonly string[] }
  | { readonly kind: 'opaque'; readonly text: string }
  | { readonly kind: 'unread' }

function bodyReadings(headers: HeaderBag, body: string | Buffer | null): BodyReadings {
  if (body === null || body.length === 0) return { kind: 'read', texts: [] }
  const coding = headerCI(headers, 'content-encoding').trim().toLowerCase()
  if (coding !== '' && coding !== 'identity') return { kind: 'unread' }
  const text = typeof body === 'string' ? body : body.toString('utf8')
  const json = parseWireJsonText(text)
  if (json.kind === 'unique') return { kind: 'read', texts: [text, ...jsonScalars(json.value)] }
  if (json.kind === 'duplicate_key' || json.reason === 'budget_exceeded') return { kind: 'unread' }
  const mediaType = headerCI(headers, 'content-type').split(';')[0]!.trim().toLowerCase()
  return mediaType === 'application/x-www-form-urlencoded'
    ? { kind: 'read', texts: [text, ...[...new URLSearchParams(text)].flat()] }
    : { kind: 'opaque', text }
}

/** Whether no carrier of the request held a value in `values`; `false` too for a body the host cannot read. */
export function vaultSecretAbsentFrom(
  { headers, urls, body }: SentRequestCarriers,
  values: ReadonlySet<string>,
): boolean {
  const read = bodyReadings(headers, body)
  if (read.kind === 'unread') return false
  const texts = [
    ...headerReadings(headers),
    ...urls.flatMap(urlReadings),
    ...(read.kind === 'read' ? read.texts : [read.text]),
  ].flatMap(vaultCredentialForms)
  for (const secret of values) {
    // A secret too short to be told from ordinary text counts only as a whole value.
    const whole = secret.length < MIN_PERSONA_SECRET_NEEDLE_LENGTH
    if (texts.some(text => (whole ? text === secret : text.includes(secret)))) return false
    if (read.kind === 'opaque' && read.text.includes(secret)) return false
  }
  return true
}
