/**
 * DJ-AFL S3b host cookie custody (host-only): the ONE map of a prove hop's `RuntimeHostCookieCustody` onto the broker's
 * host-only fields, for every prove send (live egress, Verify-Fix retest, Gate-6 retest).
 */
import { roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type {
  RuntimeHostCookieCustody,
  RuntimeHostOmitCredentialAtom,
  RuntimeHostOnlyVaultAtom,
  RuntimeJarSnapshotHandle,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../../run-status.ts'
import { madeUpAccountOf } from '../auth/made-up-account.ts'
import { missingCompanionHeaders } from '../custody/vault-header-custody.ts'
import { buildPersonaHeader, type ResolvedPersona } from '../custody/vault.ts'
import type { CredentialPlace } from '../custody/vault-types.ts'
import { BrokerDenied } from './broker-errors.ts'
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
  readonly hostMadeUpTwinOf?: string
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
    case 'made_up_twin':
      return { hostMadeUpTwinOf: custody.personaHandle }
    default:
      return assertNever(custody, 'RuntimeHostCookieCustody')
  }
}

/**
 * An anonymous read as it goes out for the made-up twin of the persona `hostMadeUpTwinOf` names (`madeUpAccountOf`): its
 * own handle and jar, no re-login, no redirect, and nothing of the answer kept. A persona the grant does not hold, or one
 * that sends no credential to this page, has no twin: the read is denied, since without one it is the anonymous control.
 */
export function madeUpTwinExchangeOf(
  { hostMadeUpTwinOf, session: _roundJar, ...req }: BrokerHttpRequest,
  grant: Grant,
  placeAt: (persona: ResolvedPersona, url: URL) => CredentialPlace,
): { readonly req: BrokerHttpRequest & JarIsolationScope; readonly grant: Grant } {
  const real = grant.personas?.get(hostMadeUpTwinOf ?? '')
  const origin = requireCanonicalOrigin(req.origin)
  const url = new URL(req.pathAndQuery, origin)
  const isAnonymous = req.personaHandle === undefined && req.persona === undefined
  const made = real && isAnonymous ? madeUpAccountOf(real, origin, placeAt(real, url)) : null
  if (real === undefined || made === null)
    throw new BrokerDenied('No made-up twin of this persona can be sent; no request was sent.')
  const { persona, secrets } = made
  const own = new Set(
    Object.keys(buildPersonaHeader(persona, origin) ?? {}).map(name => name.toLowerCase()),
  )
  const asked = Object.entries(req.headers ?? {}).filter(([name]) => !own.has(name.toLowerCase()))
  // An app may turn away any request without the headers its own pages send: such a refusal says nothing of the cookie.
  const sent = [...own, ...asked.map(([name]) => name)]
  return {
    req: {
      ...req,
      headers: Object.fromEntries([...asked, ...missingCompanionHeaders(sent, real, url)]),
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
