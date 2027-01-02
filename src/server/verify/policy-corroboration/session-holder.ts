/**
 * Whose session an anonymous jar holds (`ridesIssuedSession`), asked against the principal whose reads show the change. A
 * jar that redeemed that reader's own sign-in code acts as the reader and crosses nothing; one that signed itself up, or
 * redeemed a third persona's code, is somebody else. Pure over the sealed facts, and any doubt is "may be the reader".
 *
 * Not seen: a code the reader got off the record (a mail) that the jar redeemed in a write naming no identity of theirs.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { custodyOf, isCredentialFree } from './credential-free.ts'
import { headerValuesOf } from './fork-universe-scope.ts'
import {
  cookieJarOf,
  isPageVisit,
  isSignedOutOrJar,
  issuedCredentialsSentBy,
  ridesIssuedSession,
  sentCredentialsOf,
  setCookiesOf,
  unnamedPathIdsOf,
} from './issued-session.ts'
import { windowOf } from './recorded-window.ts'
import { scalarsWithinCeiling } from './settled-view.ts'
import { identitiesOf } from './shared-account.ts'
import { decodedRequestOf, objectArgsOf, principalOf, requestTextOf } from './wire-request.ts'

/** What `hop` passed that its jar may have been signed in by, folded; `null`: its arguments cannot be read whole. */
function passedValuesOf(hop: KisFact, probe: KisFact): readonly string[] | null {
  const args = objectArgsOf(hop, decodedRequestOf(hop))
  const scalars = args === null ? null : scalarsWithinCeiling(args)
  if (scalars === null) return null
  const headers = (custodyOf(hop)?.wireCredentialAtoms ?? []).flatMap(a =>
    a.carrier === 'header' ? headerValuesOf(headerCI(hop.requestHeaders, a.name)) : [],
  )
  return [
    ...scalars.flatMap(([, v]) => (v === null || typeof v === 'boolean' ? [] : [String(v)])),
    ...kisQueryPairsOf(hop).map(([, v]) => v),
    ...unnamedPathIdsOf(hop, probe),
    ...headers,
  ].flatMap(v => (v.trim() === '' ? [] : [v.trim().toLowerCase()]))
}

/** The answer of `f` as folded text. */
const answerTextOf = (f: KisFact): string =>
  [
    f.responseBody ?? '',
    JSON.stringify(f.responseJson) ?? '',
    ...Object.values(f.responseHeaders ?? {}).map(String),
  ]
    .join('\n')
    .toLowerCase()

/** `text` shows `value`, as it is or escaped in a link or a redirect. */
const showsValue = (text: string, value: string): boolean =>
  text.includes(value) || text.includes(encodeURIComponent(value).toLowerCase())

/** The anonymous `probe` rode an issued session that may be the one of the principal who sent `read`. */
export function mayRideSessionOfReader(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  read: KisFact,
): boolean {
  if (!ridesIssuedSession(snapshot, probe)) return false
  const { account, handle } = principalOf(snapshot, read)
  if (handle === null || isUnauthenticatedPersonaId(handle)) return true
  const isReader = (f: KisFact): boolean => f.actorPersona !== null && account.has(f.actorPersona)
  const issued = issuedCredentialsSentBy(snapshot, probe)
  const mints = new Map<string, string>(
    (snapshot.runGrantCustody?.mintedBearers ?? []).map(({ provenance: p }) => [
      p.tokenHmac,
      p.mintExchangeId,
    ]),
  )
  const isIssuerOf = (f: KisFact, v: string): boolean =>
    setCookiesOf(f).includes(v) || mints.get(v) === f.exchangeId
  const holds = (f: KisFact, v: string): boolean =>
    isIssuerOf(f, v) || sentCredentialsOf(f)?.has(v) === true
  const jar = new Set(cookieJarOf(snapshot, probe))
  if (snapshot.facts.some(f => isReader(f) && (jar.has(f) || issued.some(v => holds(f, v)))))
    return true

  const { precedes } = windowOf(snapshot, probe)
  const isOfJar = (f: KisFact): boolean =>
    jar.has(f) || (isSignedOutOrJar(f) && issued.some(v => isIssuerOf(f, v)))
  const hops = snapshot.facts.filter(
    f => f !== probe && !precedes(probe, f) && isOfJar(f) && !isPageVisit(f, probe),
  )
  // What the probe itself names is its object, and a tenant is no one account's.
  const named = new Set([
    ...(passedValuesOf(probe, probe) ?? []),
    ...snapshot.personas.flatMap(p => p.tenantRef?.toLowerCase() ?? []),
  ])
  const readerNames = new Set(
    [...account].flatMap(who => [who.toLowerCase(), ...identitiesOf(snapshot, who)]),
  )
  const others = snapshot.facts.filter(f => !isOfJar(f) && f !== probe)
  /** Who the jar was by `hop`: `unclear` may be the reader, and `unsaid` tells nothing. */
  const readingOf = (hop: KisFact): 'another' | 'unclear' | 'unsaid' => {
    const passed = passedValuesOf(hop, probe)?.filter(v => !named.has(v))
    // A vault secret is some persona's own password or token, and the capsule does not say whose.
    if (passed === undefined || custodyOf(hop)?.vaultSecretAbsent !== true) return 'unclear'
    if (passed.some(v => readerNames.has(v))) return 'unclear'
    const earlier = others.filter(f => !precedes(hop, f))
    const isGivenBy = (f: KisFact): boolean => {
      const answer = answerTextOf(f)
      return passed.some(v => showsValue(answer, v))
    }
    const isReaders = (f: KisFact): boolean => {
      const request = requestTextOf(f)
      return isGivenBy(f) || passed.some(v => request.includes(v))
    }
    if (earlier.some(f => isReader(f) && isReaders(f))) return 'unclear'
    // Another jar may itself hold the reader's session.
    const isOtherJar = (f: KisFact): boolean =>
      isSignedOutOrJar(f) && !isCredentialFree(snapshot, f)
    if (earlier.some(f => isOtherJar(f) && isGivenBy(f))) return 'unclear'
    // A write may have signed up an account of its own; a read creates none, so its code has to be someone else's.
    const isAnothers =
      !decodedRequestOf(hop).isReadOperation ||
      earlier.some(f => !isSignedOutOrJar(f) && isGivenBy(f))
    return isAnothers ? 'another' : 'unsaid'
  }
  const readings = new Map(hops.map(hop => [hop, readingOf(hop)]))
  if ([...readings.values()].includes('unclear')) return true
  const isJarAnother = [...readings.values()].includes('another')
  const isAnothersCredential = (v: string): boolean => {
    if (snapshot.facts.some(f => !isSignedOutOrJar(f) && holds(f, v))) return true
    const issuers = snapshot.facts.filter(f => isSignedOutOrJar(f) && isIssuerOf(f, v))
    return issuers.length > 0 && isJarAnother && issuers.every(f => readings.get(f) !== 'unsaid')
  }
  return !issued.every(isAnothersCredential)
}
