/**
 * Whose session an anonymous jar holds (`ridesIssuedSession`), asked against the principal whose reads show the change. A
 * jar that redeemed that reader's own sign-in code acts as the reader and crosses nothing; one that signed itself up, or
 * redeemed a third persona's code, is somebody else. Pure over the sealed facts, and any doubt is "may be the reader": a
 * jar is somebody else only on what a hop of it positively says (`HolderReading`), never because a hop was a write.
 *
 * The hops are read in order (`isAnotherAfter`): one that could not have redeemed a code leaves the jar whoever it was.
 *
 * Not told apart: a sign-up by name beside a value that may be a code (a long user name, an anti-forgery token) reads as
 * the reader; a login of the reader's that neither the host attests nor the reader's own traffic shows, and a password
 * reset by a short code that names no account, read as somebody else's.
 */
import { assertNever } from '../../run-status.ts'
import { cookieCredentialValue } from '../../boundary/auth/credential-values.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import { mailbox } from '../../kernel/support/tenancy-grant-scalars.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isScrubPlaceholder } from '../replay/kis-fingerprint.ts'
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

/**
 * `value` may be a sign-in code: one unspaced run long enough to be a credential (every sealed one is), a bare number, or
 * a value the capsule hides. A shorter code is guessable, so a server asks for the account beside it.
 */
const mayBeCode = (value: string): boolean =>
  cookieCredentialValue(value) !== null ||
  [...value].every(c => c >= '0' && c <= '9') ||
  isScrubPlaceholder(value)

/**
 * `hop` passed one password beside a name, and nothing that may be a code: a sign-up, or a login with a password of its
 * own. Only the `password` member (RFC 6749 §4.3.2) is one a caller chooses; any other secret may have been mailed.
 */
function signsInByName(hop: KisFact, passed: readonly string[]): boolean {
  const scalars = scalarsWithinCeiling(objectArgsOf(hop, decodedRequestOf(hop))) ?? []
  const passwords = new Set(
    scalars.flatMap(([keys, v]) =>
      typeof v === 'string' && String(keys.at(-1)).toLowerCase().endsWith('password')
        ? [v.trim().toLowerCase()]
        : [],
    ),
  )
  const beside = passed.filter(v => !passwords.has(v))
  return passwords.size === 1 && beside.length > 0 && !beside.some(mayBeCode)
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

/**
 * Who one hop says its jar acts as:
 *   - `redeems_anothers`: it passed a value that another signed-in account was shown;
 *   - `names_another`: a write that passed a mailbox, or a name and a password, not known as the reader's: a sign-up, or
 *     an invitation sent by whoever the jar already was;
 *   - `keeps_holder`: it passed nothing that may be a code (an onboarding step), so a signed-in jar stays who it was;
 *   - `unclear`: it passed something of the reader's, or something nobody can read;
 *   - `unsaid`: it tells nothing. A code the reader got off the record (a mail) looks like this, by any method.
 */
type HolderReading = 'redeems_anothers' | 'names_another' | 'keeps_holder' | 'unclear' | 'unsaid'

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
  // Identities the host withheld may hold any mailbox.
  const isWithheld = (snapshot.runGrantCustody?.personaIdentities ?? []).some(
    p => account.has(p.persona) && p.kind === 'unattested' && p.reason === 'identity_redacted',
  )
  const readingOf = (hop: KisFact): HolderReading => {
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
    if (earlier.some(f => !isSignedOutOrJar(f) && isGivenBy(f))) return 'redeems_anothers'
    // A read signs nobody up.
    const isNaming =
      !decodedRequestOf(hop).isReadOperation && (passed.some(mailbox) || signsInByName(hop, passed))
    if (isNaming) return isWithheld ? 'unclear' : 'names_another'
    return passed.some(mayBeCode) ? 'unsaid' : 'keeps_holder'
  }
  const readings = new Map(hops.map(hop => [hop, readingOf(hop)]))
  if ([...readings.values()].includes('unclear')) return true
  const maySignIn = (hop: KisFact): boolean =>
    !decodedRequestOf(hop).isReadOperation || setCookiesOf(hop).length > 0
  /** The hops after which the jar is shown to be somebody else, each judged on the ones that surely ended before it. */
  const shown = new Map<KisFact, boolean>()
  const isAnotherAfter = (hop: KisFact, reading: HolderReading): boolean => {
    const known = shown.get(hop)
    if (known !== undefined) return known
    const isAnother = (): boolean => {
      const settled = [...readings].flatMap(([f, r]) =>
        precedes(f, hop) && isAnotherAfter(f, r) ? [f] : [],
      )
      // A hop that may have signed the reader in, and that no later one overrides.
      const isInDoubt = hops.some(
        f =>
          f !== hop &&
          !precedes(hop, f) &&
          maySignIn(f) &&
          !settled.some(g => g === f || precedes(f, g)),
      )
      switch (reading) {
        case 'redeems_anothers':
          return true
        case 'names_another':
          return !isInDoubt
        case 'keeps_holder':
          return !isInDoubt && settled.length > 0 && (sentCredentialsOf(hop)?.size ?? 0) > 0
        case 'unclear':
        case 'unsaid':
          return false
        default:
          return assertNever(reading, 'HolderReading')
      }
    }
    const result = isAnother()
    shown.set(hop, result)
    return result
  }
  const verdicts = new Map(
    [...readings].map(([hop, reading]) => [hop, isAnotherAfter(hop, reading)]),
  )
  const isJarAnother = [...verdicts.values()].includes(true)
  const isAnothersCredential = (v: string): boolean => {
    if (snapshot.facts.some(f => !isSignedOutOrJar(f) && holds(f, v))) return true
    const issuers = snapshot.facts.filter(f => isSignedOutOrJar(f) && isIssuerOf(f, v))
    // A page visit is no hop: the cookie it set is whoever the jar became.
    return issuers.length > 0 && isJarAnother && issuers.every(f => verdicts.get(f) ?? true)
  }
  return !issued.every(isAnothersCredential)
}
