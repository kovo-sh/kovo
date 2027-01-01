/**
 * DJ-AFL S3b host cookie custody (host-only): the ONE map of a prove hop's `RuntimeHostCookieCustody` onto the broker's
 * host-only fields, for every prove send (live egress, Verify-Fix retest, Gate-6 retest).
 */
import type { IncomingHttpHeaders } from 'node:http'
import { roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type {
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
import { parseSetCookieHeaderEntries } from './broker-jar-cookies.ts'
import type { JarIsolationScope } from './broker-jar-key.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import type { Grant } from './broker.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from './persona-custody-host.ts'

/** The broker fields of one hop's host cookie custody (`{}`: none), its frozen fork source on its broker handle. */
export function hostCookieCustodyBrokerFields(custody: RuntimeHostCookieCustody | undefined): {
  readonly rawCookieCustody?: true
  readonly hostCookieSlotSwap?: { readonly name: string; readonly value: string }
  readonly frozenForkFromJarId?: string
  readonly pinnedJarSnapshot?: RuntimeJarSnapshotHandle
  readonly hostOnlyVaultAtom?: RuntimeHostOnlyVaultAtom
  readonly hostOmitCredentialAtoms?: readonly RuntimeHostOmitCredentialAtom[]
  readonly hostOmitCookieValues?: readonly WireBindingHmac[]
  readonly hostMadeUpTwinOf?: RuntimeMadeUpTwinSource
} {
  if (custody === undefined) return {}
  switch (custody.kind) {
    case 'raw_cookie':
      return { rawCookieCustody: true }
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
    case 'omit_cookie_values':
      return { hostOmitCookieValues: custody.values }
    case 'made_up_twin':
      return { hostMadeUpTwinOf: brokerMadeUpTwinSource(custody.source) }
    default:
      return assertNever(custody, 'RuntimeHostCookieCustody')
  }
}

/** Why `req` may not leave out the cookie values it names (`null`: it may, or it names none). */
export function cookieValueOmissionRefusal(
  req: BrokerHttpRequest,
  /** The caller prepared the exchange itself (a batch or a race burst). */
  preAdmitted: boolean,
): string | null {
  const values = req.hostOmitCookieValues
  if (values === undefined) return null
  if (values.length === 0) return 'it names no cookie value'
  if (!isReplaySafeReadMethod(req.method)) return 'the hop is no safe read'
  if (req.personaHandle === undefined && req.persona === undefined) return 'the hop has no persona'
  const isAltered =
    req.authMutation ||
    req.hostCookieSlotSwap ||
    req.hostOnlyVaultAtom ||
    req.hostOmitCredentialAtoms ||
    req.hostTokenAlone ||
    req.hostCrossSite ||
    req.pinnedJarSnapshot
  if (isAltered) return 'the hop changes its credentials in another way'
  if (req.disableAutoReauth !== true) return 'the hop may sign in again'
  return preAdmitted ? 'the hop was prepared elsewhere' : null
}

/** The cookies one hop leaves out by value (`hostOmitCookieValues`). */
export interface CookieValueOmission {
  /** What the hop still sends. */
  readonly binding: HopCookieBinding
  /** Names of the cookies left out. */
  readonly names: ReadonlySet<string>
  readonly isOmittedValue: (value: string) => boolean
}

/** Take every cookie whose value is one of `values` off a hop's merged cookies. Names decide nothing. */
export function cookieValueOmissionOf(
  values: readonly WireBindingHmac[],
  whole: HopCookieBinding,
  hmac: (value: string) => WireBindingHmac,
): CookieValueOmission {
  const omitted = new Set(values)
  const isOmittedValue = (value: string): boolean => omitted.has(hmac(value.trim()))
  const names = new Set(
    [...whole.mergedCookies].flatMap(([name, value]) => (isOmittedValue(value) ? [name] : [])),
  )
  const rides = (name: string): boolean => !names.has(name)
  return {
    ...{ names, isOmittedValue },
    binding: {
      mergedCookies: new Map([...whole.mergedCookies].filter(([name]) => rides(name))),
      jarCookieNames: whole.jarCookieNames.filter(rides),
      vaultCookieNames: whole.vaultCookieNames.filter(rides),
    },
  }
}

/**
 * The response headers whose cookies the jar may keep. An app that misses a cookie sets it anew: the jar holds it already,
 * so a line for an omitted cookie, or with an omitted value, is dropped.
 */
export function splitOmittedSetCookies(
  omission: CookieValueOmission,
  headers: IncomingHttpHeaders,
  url: URL,
): { readonly stored: IncomingHttpHeaders; readonly refused: IncomingHttpHeaders } {
  const lines = headers['set-cookie']
  if (lines === undefined) return { stored: headers, refused: {} }
  const isOmitted = (line: string): boolean =>
    parseSetCookieHeaderEntries({ 'set-cookie': [line] }, url).some(
      ({ entry: { cookie } }) =>
        omission.names.has(cookie.name) || omission.isOmittedValue(cookie.value),
    )
  return {
    stored: { ...headers, 'set-cookie': lines.filter(line => !isOmitted(line)) },
    refused: { 'set-cookie': lines.filter(isOmitted) },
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
