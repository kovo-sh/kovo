/**
 * DJ-AFL S3b host cookie custody (host-only): the ONE map of a prove hop's `RuntimeHostCookieCustody` onto the broker's
 * host-only fields, for every prove send (live egress, Verify-Fix retest, Gate-6 retest).
 */
import { createHash } from 'node:crypto'
import { isHttpToken } from '../../core/http/field-syntax.ts'
import { roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type {
  ForgedSessionCarrier,
  RuntimeForgedSession,
  RuntimeHostCookieCustody,
  RuntimeHostOmitCredentialAtom,
  RuntimeHostOnlyVaultAtom,
  RuntimeJarSnapshotHandle,
  RuntimeMadeUpTwinSource,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../../run-status.ts'
import {
  madeUpAccountOf,
  madeUpCredentialsAccountOf,
  type MadeUpAccount,
} from '../auth/made-up-account.ts'
import { missingCompanionHeaders } from '../custody/vault-header-custody.ts'
import { buildPersonaHeader, type ResolvedPersona } from '../custody/vault.ts'
import type { CredentialPlace } from '../custody/vault-types.ts'
import { BrokerDenied } from './broker-errors.ts'
import type { HopCookieBinding } from './broker-hop-cookie-merge.ts'
import { selectEligibleJarCookies, type JarredCookie } from './broker-hop-cookies.ts'
import type { JarIsolationScope } from './broker-jar-key.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import type { Grant } from './broker.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from './persona-custody-host.ts'

/** The broker fields of one hop's host cookie custody (`{}`: none), its frozen fork source on its broker handle. */
export function hostCookieCustodyBrokerFields(custody: RuntimeHostCookieCustody | undefined): {
  readonly rawCookieCustody?: true
  readonly hostCookiesAlone?: true
  readonly hostCookieSlotSwap?: { readonly name: string; readonly value: string }
  readonly frozenForkFromJarId?: string
  readonly pinnedJarSnapshot?: RuntimeJarSnapshotHandle
  readonly hostOnlyVaultAtom?: RuntimeHostOnlyVaultAtom
  readonly hostOmitCredentialAtoms?: readonly RuntimeHostOmitCredentialAtom[]
  readonly hostMadeUpTwinOf?: RuntimeMadeUpTwinSource
  readonly hostForgedSession?: Pick<RuntimeForgedSession, 'carrier' | 'jws'>
} {
  if (custody === undefined) return {}
  switch (custody.kind) {
    case 'raw_cookie':
      return { rawCookieCustody: true }
    case 'cookies_alone':
      return { hostCookiesAlone: true }
    case 'slot_swap':
      return {
        rawCookieCustody: true,
        hostCookieSlotSwap: { name: custody.swap.name, value: custody.swap.value },
        frozenForkFromJarId: roundSessionBrokerHandle(custody.frozenForkFromJarId),
      }
    case 'jar_snapshot':
      return { pinnedJarSnapshot: custody.snapshot }
    case 'vault_atom':
      return { hostOnlyVaultAtom: custody.atom }
    case 'omit_atoms':
      return {
        hostOmitCredentialAtoms: custody.omit,
        frozenForkFromJarId: roundSessionBrokerHandle(custody.frozenForkFromJarId),
      }
    case 'made_up_twin':
      return { hostMadeUpTwinOf: brokerMadeUpTwinSource(custody.source) }
    case 'capability_readback':
      return {} // an ordinary read on the wire: only its recorded fact differs
    case 'forged_session':
      return { hostForgedSession: { carrier: custody.carrier, jws: custody.jws } }
    default:
      return assertNever(custody, 'RuntimeHostCookieCustody')
  }
}

/** The twin's source with its jar on the jar's broker handle. */
function brokerMadeUpTwinSource(source: RuntimeMadeUpTwinSource): RuntimeMadeUpTwinSource {
  switch (source.kind) {
    case 'persona':
      return source
    case 'session_jar':
      return { ...source, sourceJarId: roundSessionBrokerHandle(source.sourceJarId) }
    default:
      return assertNever(source, 'RuntimeMadeUpTwinSource')
  }
}

/** What the broker knows of the account a made-up twin stands beside. */
export interface MadeUpTwinCustody {
  readonly placeAt: (persona: ResolvedPersona, url: URL) => CredentialPlace
  /** The `Cookie` line the anonymous jar `sourceJarId` sends to `url`; null when it sends none. */
  readonly jarCookieHeaderAt: (sourceJarId: string, url: URL) => string | null
}

/** The `Cookie` line `cookies` make on a same-site read of `url`, longest path first; null when none rides there. */
export function jarCookieHeaderOf(
  cookies: Iterable<JarredCookie> | undefined,
  url: URL,
): string | null {
  const eligible = selectEligibleJarCookies({
    ...{ cookies, url, isCrossSiteHop: false, activeMethod: 'GET' },
  })
  const line = [...eligible.values()].map(({ cookie }) => `${cookie.name}=${cookie.value}`)
  return line.length === 0 ? null : line.join('; ')
}

/** The made-up account `source` names, and the companion headers its real one's reads carry; null when it has none. */
function madeUpTwinAccountOf(
  source: RuntimeMadeUpTwinSource,
  grant: Grant,
  url: URL,
  custody: MadeUpTwinCustody,
): {
  readonly made: MadeUpAccount
  readonly companions: (sent: readonly string[]) => readonly (readonly [string, string])[]
} | null {
  const origin = requireCanonicalOrigin(url.origin)
  switch (source.kind) {
    case 'persona': {
      const real = grant.personas?.get(source.personaHandle)
      const made = real ? madeUpAccountOf(real, origin, custody.placeAt(real, url)) : null
      if (real === undefined || made === null) return null
      return { made, companions: sent => missingCompanionHeaders(sent, real, url) }
    }
    case 'session_jar': {
      const captured = [...source.sourceHeaders]
      const isCookie = ([name]: readonly [string, string]) => name.toLowerCase() === 'cookie'
      const jarred = custody.jarCookieHeaderAt(source.sourceJarId, url)
      const cookies = [
        ...(jarred === null ? [] : [jarred]),
        ...captured.filter(isCookie).map(([, value]) => value),
      ]
      const credentials = [
        ...(cookies.length === 0 ? [] : [['Cookie', cookies.join('; ')] as const]),
        ...captured.filter(header => !isCookie(header)),
      ]
      const made = madeUpCredentialsAccountOf(source.label, origin, credentials)
      return made === null ? null : { made, companions: () => [] }
    }
    default:
      return assertNever(source, 'RuntimeMadeUpTwinSource')
  }
}

/**
 * An anonymous read as it goes out for the made-up twin of the account `hostMadeUpTwinOf` names (`made-up-account.ts`): its
 * own handle and jar, no re-login, no redirect, and nothing of the answer kept. A persona the grant does not hold, or an
 * account that sends no credential to this page, has no twin: the read is denied, since without one it is the anonymous
 * control.
 */
export function madeUpTwinExchangeOf(
  { hostMadeUpTwinOf, session: _roundJar, ...req }: BrokerHttpRequest,
  grant: Grant,
  custody: MadeUpTwinCustody,
): { readonly req: BrokerHttpRequest & JarIsolationScope; readonly grant: Grant } {
  const origin = requireCanonicalOrigin(req.origin)
  const url = new URL(req.pathAndQuery, origin)
  const isAnonymous = req.personaHandle === undefined && req.persona === undefined
  const twin =
    hostMadeUpTwinOf !== undefined && isAnonymous
      ? madeUpTwinAccountOf(hostMadeUpTwinOf, grant, url, custody)
      : null
  if (twin === null)
    throw new BrokerDenied('No made-up twin of this account can be sent; no request was sent.')
  const { persona, secrets } = twin.made
  const own = new Set(
    Object.keys(buildPersonaHeader(persona, origin) ?? {}).map(name => name.toLowerCase()),
  )
  const asked = Object.entries(req.headers ?? {}).filter(([name]) => !own.has(name.toLowerCase()))
  // An app may turn away any request without the headers its own pages send: such a refusal says nothing of the cookie.
  const sent = [...own, ...asked.map(([name]) => name)]
  return {
    req: {
      ...req,
      headers: Object.fromEntries([...asked, ...twin.companions(sent)]),
      ...{ personaHandle: persona.handle, jarIsolation: 'isolated', discardResponseCookies: true },
      ...{ disableAutoReauth: true, followRedirects: false },
      probeClass: PERSONA_LIVENESS_PROBE_CLASS,
    },
    grant: {
      ...grant,
      personas: new Map([[persona.handle, persona]]),
      secrets: [...(grant.secrets ?? []), ...secrets],
    },
  }
}

/** The header line a forged session token rides. */
export function forgedSessionHeaderOf(
  carrier: ForgedSessionCarrier,
  jws: string,
): { readonly name: 'Cookie' | 'Authorization'; readonly value: string } {
  switch (carrier.kind) {
    case 'cookie':
      return { name: 'Cookie', value: `${carrier.name}=${jws}` }
    case 'authorization_bearer':
      return { name: 'Authorization', value: `Bearer ${jws}` }
    default:
      return assertNever(carrier, 'ForgedSessionCarrier')
  }
}

/** Every credential value and individual cookie pair value the run's vault holds. */
function vaultValuesOf(grant: Pick<Grant, 'personas' | 'secrets'>): readonly string[] {
  const pairValues = (raw: string): string[] =>
    raw
      .split(';')
      .map(part => {
        const eq = part.indexOf('=')
        return eq > 0 ? part.slice(eq + 1).trim() : part.trim()
      })
      .filter(v => v.length > 0)
  const personas = [...(grant.personas?.values() ?? [])].flatMap(
    ({ secret, secretHistory, session }) => {
      const rawLines = [
        secret,
        ...(secretHistory ?? []),
        session?.value ?? '',
        ...(session?.bundle?.cookies ?? []).map(cookie => cookie.value),
        ...Object.values(session?.bundle?.headers ?? {}).flatMap(header =>
          typeof header === 'string' ? [header] : [],
        ),
      ]
      return rawLines.flatMap(line => (line ? [line, ...pairValues(line)] : []))
    },
  )
  const extras = (grant.secrets ?? []).flatMap(({ value }) =>
    value ? [value, ...pairValues(value)] : [],
  )
  return [...personas, ...extras]
}

// @syntactic-regex: rfc RFC 7515 — JWS compact serialization
const isCompactJws = (t: string): boolean => /^[\w-]+\.[\w-]+\.[\w-]+$/.test(t)

/** SHA-256 hex digest of a forged JWS serialization. */
export const forgedSessionDigestOf = (jws: string): string =>
  createHash('sha256').update(jws, 'utf8').digest('hex')

/**
 * The one credential of a forged session hop, or why it may not be sent. Each vault value and cookie pair is checked on
 * its own (never via whole-header fingerprint): a token that any persona already holds, or that the run already saw on
 * a non-forged hop or served response, is that credential and no forgery.
 */
export function forgedSessionBindingOf(
  req: Pick<
    BrokerHttpRequest,
    'hostForgedSession' | 'hostCookieSlotSwap' | 'pinnedJarSnapshot' | 'authMutation' | 'csrfBind'
  >,
  forged: NonNullable<BrokerHttpRequest['hostForgedSession']>,
  hop: {
    readonly method: string
    readonly includePersona: boolean
    readonly jarCookies: number
    readonly credentialHeaders: readonly string[]
    readonly grant: Pick<Grant, 'personas' | 'secrets'>
    readonly seenNonForgedAuthAtom: boolean
    readonly servedEphemeral: boolean
  },
):
  | { readonly kind: 'refused'; readonly why: string }
  | {
      readonly kind: 'bound'
      readonly header: ReturnType<typeof forgedSessionHeaderOf>
      readonly binding: HopCookieBinding
    } {
  const refused = (why: string) => ({ kind: 'refused', why }) as const
  if (hop.method !== 'GET' && hop.method !== 'HEAD') return refused('the hop is not a read')
  if (!isCompactJws(forged.jws)) return refused('the token is not a signed compact JWS')
  if (forged.carrier.kind === 'cookie' && !isHttpToken(forged.carrier.name))
    return refused('the cookie carrier name is not a valid token')
  if (hop.includePersona || hop.jarCookies > 0 || hop.credentialHeaders.length > 0)
    return refused('the hop holds another credential')
  if (req.hostCookieSlotSwap || req.pinnedJarSnapshot || req.authMutation || req.csrfBind)
    return refused('the hop binds another credential')
  if (hop.servedEphemeral)
    return refused('the token matches a served ephemeral token from this run')
  if (hop.seenNonForgedAuthAtom)
    return refused('the token matches a previously seen wire credential atom from this run')
  if (vaultValuesOf(hop.grant).some(value => value === forged.jws || value.includes(forged.jws)))
    return refused('a persona vault holds this very token, so it is no forgery')
  const { carrier, jws } = forged
  return {
    kind: 'bound',
    header: forgedSessionHeaderOf(carrier, jws),
    binding: {
      mergedCookies: new Map(carrier.kind === 'cookie' ? [[carrier.name, jws]] : []),
      jarCookieNames: [],
      vaultCookieNames: [],
    },
  }
}

/**
 * `base` with its `cookie` set to the raw outbound `Cookie` the broker captured (`null`: none was sent, so none is
 * recorded). Only the fact log holds it: the kernel's cookie ablation reads it, every other surface stays masked.
 */
function withRawCookie(
  base: Record<string, string>,
  rawRequestCookie: string | null | undefined,
): Record<string, string> {
  if (rawRequestCookie === undefined) return base
  const out = Object.fromEntries(Object.entries(base).filter(([k]) => k.toLowerCase() !== 'cookie'))
  return rawRequestCookie === null ? out : { ...out, cookie: rawRequestCookie }
}

/**
 * The stamps of one answered hop over its `masked` request headers, for every recorder (live egress and both retests). A
 * hop under host custody records the raw `Cookie` it sent.
 * A capability is emitted only when this very answer served the secret. A forged hop records the credential line it
 * sent, which the broker masks everywhere else, and its attestation digests that exact token.
 */
export function hostCustodyFactStamps(
  custody: RuntimeHostCookieCustody | undefined,
  masked: Record<string, string>,
  rawRequestCookie: string | null | undefined,
  answer: { readonly status: number; readonly body: string },
) {
  const recorded = custody === undefined ? masked : withRawCookie(masked, rawRequestCookie)
  switch (custody?.kind) {
    case 'capability_readback':
      return answer.status === 200 && answer.body.includes(custody.secret)
        ? { requestHeaders: recorded, emittedCapabilities: [custody.capabilityId] }
        : { requestHeaders: recorded }
    case 'forged_session': {
      const { name, value } = forgedSessionHeaderOf(custody.carrier, custody.jws)
      const key = name.toLowerCase()
      const rest = Object.entries(recorded).filter(([k]) => k.toLowerCase() !== key)
      const requestHeaders = { ...Object.fromEntries(rest), [key]: value }
      if (custody.attestation.kind === 'control') return { requestHeaders }
      const { kind: _derived, ...derivation } = custody.attestation
      const artifactDigest = createHash('sha256').update(custody.jws).digest('hex')
      return { requestHeaders, cryptoAttestations: [{ ...derivation, artifactDigest }] }
    }
    case undefined:
    case 'raw_cookie':
    case 'cookies_alone':
    case 'slot_swap':
    case 'jar_snapshot':
    case 'vault_atom':
    case 'omit_atoms':
    case 'made_up_twin':
      return { requestHeaders: recorded }
    default:
      return assertNever(custody, 'RuntimeHostCookieCustody')
  }
}
