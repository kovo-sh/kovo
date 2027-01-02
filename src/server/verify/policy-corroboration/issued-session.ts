/**
 * Whether an anonymous request rode a session the target had issued: nobody signed in on the host's record, yet the jar
 * may act as an account. Whose account is asked apart (`session-holder.ts`). Pure over the sealed custody: values are compared by their
 * fingerprints, never by a cookie's name.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import { canonicalLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import { isJarAccountPersona } from '../coding-prove/persona-aliases.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { custodyOf } from './credential-free.ts'
import { windowOf } from './recorded-window.ts'
import { isAnonymousKisFact, pathAndQueryOf } from './wire-request.ts'

/** The credentials `f` sent; `null`: not recorded. */
export function sentCredentialsOf(f: KisFact): ReadonlySet<string> | null {
  const custody = custodyOf(f)
  return custody === null ? null : new Set(custody.wireCredentialAtoms.map(a => a.valueHmac))
}

/** The cookie values the answer of `f` set. */
export const setCookiesOf = (f: KisFact): readonly string[] =>
  (custodyOf(f)?.setCookieTransitions ?? []).flatMap(t =>
    t.kind === 'minted' ? [t.valueHmac] : [],
  )

/** Sent signed out, or as the account a `kovo.jar()` signed in as. */
export const isSignedOutOrJar = ({ actorPersona: who }: KisFact): boolean =>
  isUnauthenticatedPersonaId(who) || isJarAccountPersona(who ?? '')

/**
 * Every exchange that shares a cookie with `probe`, directly or through one another: the capsule names no jar, so what one
 * answer set and another request sent ties them. A persona's own requests never ride such a jar. A cookie value two jars
 * share joins both, which only asks more hops to be free of vault secrets.
 */
export function cookieJarOf(snapshot: KernelInputSnapshotV1, probe: KisFact): readonly KisFact[] {
  const jar = new Set<KisFact>()
  const values = new Set<string>()
  const join = (f: KisFact): void => {
    jar.add(f)
    for (const v of [...(sentCredentialsOf(f) ?? []), ...setCookiesOf(f)]) values.add(v)
  }
  join(probe)
  const others = snapshot.facts.filter(isSignedOutOrJar)
  const isTied = (f: KisFact): boolean =>
    !jar.has(f) && [...(sentCredentialsOf(f) ?? []), ...setCookiesOf(f)].some(v => values.has(v))
  for (let next = others.find(isTied); next !== undefined; next = others.find(isTied)) join(next)
  return [...jar]
}

/** A signed-in request of the capsule sent `value`, or an answer set it as a cookie: the target issued it to somebody. */
export const isKnownCredential = (s: KernelInputSnapshotV1, value: string): boolean =>
  s.facts.some(
    f =>
      setCookiesOf(f).includes(value) ||
      (!isAnonymousKisFact(s, f) && sentCredentialsOf(f)?.has(value) === true),
  )

/**
 * The ids in the path of `f` that the probe's own path does not name too (`/orders/7/edit` before `/orders/7`): any may be
 * a one-time sign-in code.
 */
export function unnamedPathIdsOf(f: KisFact, probe: KisFact): readonly string[] {
  const named = new Set(probe.path.split('/'))
  const folded = canonicalLeadOperationKey(f.method, f.path).split('/').slice(1)
  const sent = f.path.split('/').slice(1)
  return sent.filter((segment, i) => folded[i] === ':id' && !named.has(segment))
}

/** A plain page visit: a read that passed nothing, so it signed nobody in. */
export function isPageVisit(f: KisFact, probe: KisFact): boolean {
  if (!isReplaySafeReadMethod(f.method) || (f.requestBody ?? '') !== '') return false
  return !pathAndQueryOf(f).includes('?') && unnamedPathIdsOf(f, probe).length === 0
}

/** The cookies of `f` the broker itself took from a session jar: an answer set them, even one the capsule does not hold. */
const jarCookiesOf = ({ armIdentity: arm }: KisFact): readonly string[] =>
  arm?.kind === 'attested'
    ? arm.atoms.flatMap(a =>
        a.source.kind === 'jar_entry' && !a.source.guest ? [a.valueHmac] : [],
      )
    : []

const mintedBearersOf = (snapshot: KernelInputSnapshotV1): ReadonlySet<string> =>
  new Set((snapshot.runGrantCustody?.mintedBearers ?? []).map(b => b.provenance.tokenHmac))

/** The cookies and tokens `f` sent that the target had issued to somebody, without the ones the host holds for any guest. */
export function issuedCredentialsSentBy(s: KernelInputSnapshotV1, f: KisFact): readonly string[] {
  const guest = new Set<string>(custodyOf(f)?.guestAtomHmacs ?? [])
  const bearers = mintedBearersOf(s)
  const fromJar = new Set<string>(jarCookiesOf(f))
  return [...(sentCredentialsOf(f) ?? [])].filter(
    v => !guest.has(v) && (fromJar.has(v) || bearers.has(v) || isKnownCredential(s, v)),
  )
}

/**
 * The anonymous `probe` carried a cookie or token the target had issued, and its jar had done more than visit pages: it may
 * have been signed in, as anybody. A visitor's own cookie (an anti-forgery one) and a credential nobody was issued (a
 * forged identity header) are no such session; what a sign-in opened is credited to the sign-in (`minted-reach-effect.ts`).
 */
export function ridesIssuedSession(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  if (!isAnonymousKisFact(snapshot, probe)) return false
  const issued = issuedCredentialsSentBy(snapshot, probe)
  if (issued.length === 0) return false
  const bearers = mintedBearersOf(snapshot)
  // Only a cookie that an answer on record gave a signed-out caller can be a visitor's.
  const handedOut = new Set(snapshot.facts.filter(isSignedOutOrJar).flatMap(setCookiesOf))
  const isSentSignedIn = snapshot.facts.some(
    f => !isSignedOutOrJar(f) && issued.some(v => sentCredentialsOf(f)?.has(v)),
  )
  if (isSentSignedIn || issued.some(v => bearers.has(v) || !handedOut.has(v))) return true
  const { precedes } = windowOf(snapshot, probe)
  return cookieJarOf(snapshot, probe).some(
    f => f !== probe && !precedes(probe, f) && !isPageVisit(f, probe),
  )
}
