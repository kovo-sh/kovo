/**
 * An answer that only renewed a session. Many servers issue a fresh token on every response, and such a token is read as a
 * value the exchange may have handed to any later request. When the host's own custody shows that the probe's account never
 * used it, it granted that account nothing: whatever else the exchange did is then judged as if no token came back.
 *
 * It rests on whose credentials rode the wire, never on the name of a header or a route. What an exchange changed on the
 * server (a role, a share, an accepted invite) is no token, so its route, its words and its answer still count in full.
 */
import { RFC_CREDENTIAL_HEADERS, CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import {
  sealedPersonaSession,
  sealWireAuthCustody,
} from '../../kernel/support/evidence-binding-types.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { headerValuesOf, isIncomparable, presentedValuesOf } from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { perFact } from './per-fact-memo.ts'
import { accountHandlesOf } from './shared-account.ts'

const isCredentialHeader = (name: string): boolean => {
  const lower = name.trim().toLowerCase()
  return CREDENTIAL_HEADERS.has(lower) || RFC_CREDENTIAL_HEADERS.has(lower)
}

/**
 * The values `f` issued in credential headers of its answer and had not sent itself, folded. Two hidden values only look
 * alike, so an issued one always counts. `null`: its request cannot be read.
 */
const issuedCredentialsOf = perFact((f): readonly string[] | null => {
  const sent = presentedValuesOf(f)
  if (sent === null) return null
  return Object.entries(f.responseHeaders ?? {})
    .filter(([name]) => isCredentialHeader(name))
    .flatMap(([, value]) => headerValuesOf(String(value)))
    .map(v => v.trim().toLowerCase())
    .filter(v => v !== '' && (isIncomparable(v) || !sent.values.has(v)))
})

const withoutCredentialHeaders = perFact((f): KisFact => ({
  ...f,
  responseHeaders: Object.fromEntries(
    Object.entries(f.responseHeaders ?? {}).filter(([name]) => !isCredentialHeader(name)),
  ),
}))

const custodyOf = ({ wireAuthCustody: plane }: KisFact) =>
  plane?.kind === 'projected' ? plane.custody : null

/** The credentials `f` carried, as the broker recorded them. `null`: it recorded none of this exchange. */
const sentAtomsOf = (f: KisFact) => custodyOf(f)?.wireCredentialAtoms ?? null

/** `f` without its `Cookie` header, once the broker recorded which cookies it carried: their fingerprints say whose they are. */
const withoutRecordedCookies = perFact((f): KisFact => {
  if (!sentAtomsOf(f)?.some(a => a.carrier === 'cookie')) return f
  const beside = Object.entries(f.requestHeaders ?? {}).filter(
    ([name]) => name.trim().toLowerCase() !== 'cookie',
  )
  return { ...f, requestHeaders: Object.fromEntries(beside) }
})

/**
 * What `read` presents, for the comparison with an issued value: every value, and whether one beside the vault's reads as
 * issued. `null`: it cannot be compared. A hidden `Cookie` header can: the broker's fingerprints speak for it.
 */
const comparedValuesOf = perFact(read => {
  const presented = presentedValuesOf(read)
  const besideCookies = presentedValuesOf(withoutRecordedCookies(read))
  if (presented === null || besideCookies === null || presented.files.length > 0) return null
  const besideVault = [...besideCookies.planes.request_non_vault]
  if (besideVault.some(isIncomparable)) return null
  return { values: presented.values, readsAsIssued: besideVault.some(readsAsIssued) }
})

/**
 * Whether a request, each of whose credentials is accounted for, spells none of the `issued` values anywhere. An issued one
 * that cannot be compared may be any value a server could issue.
 */
function presentsNoneOf(issued: readonly string[]): (read: KisFact) => boolean {
  const comparable = issued.filter(v => !isIncomparable(v))
  const isOneHidden = comparable.length < issued.length
  return read => {
    const presented = comparedValuesOf(read)
    if (presented === null || (isOneHidden && presented.readsAsIssued)) return false
    return !comparable.some(v => presented.values.has(v))
  }
}

/** The cookies the answer of `f` set, as the broker recorded them. `null`: it recorded none of this exchange. */
function mintedCookiesOf(f: KisFact): ReadonlySet<string> | null {
  const custody = custodyOf(f)
  if (custody === null) return null
  return new Set(
    custody.setCookieTransitions.flatMap(t => (t.kind === 'minted' ? [t.valueHmac] : [])),
  )
}

/** `a` provably completed before `b` was sent. */
type Order = (a: KisFact, b: KisFact) => boolean

/** `inOrder`, unless both exchanges carry the host's own stamps on one axis: those decide alone. */
function completedBefore(a: KisFact, b: KisFact, inOrder: Order): boolean {
  if (a.runSpan && b.runSpan) return a.runSpan.doneOrder < b.runSpan.sentOrder
  if (typeof a.doneOrder === 'number' && typeof b.sentOrder === 'number')
    return a.doneOrder < b.sentOrder
  return inOrder(a, b)
}

/** The session cookies of `f` the broker itself traced, renewal by renewal, to the vault values `roots` of `persona`. */
const tracedRenewalOf = perFact(f => {
  const custody = sealWireAuthCustody(f.wireAuthCustody)
  if (custody === null || sealedPersonaSession(custody) === null) return null
  const binding = custody.hostPersonaBinding
  if (binding.kind === 'unbound') return null
  const renewal = binding.kind === 'renewed_persona' ? binding : binding.companionRenewal
  if (renewal === undefined) return null
  return { persona: binding.personaHandle, atoms: renewal.atomHmacs, roots: renewal.rootHmacs }
})

/**
 * Every credential the requests `ofAccount` carried is the account's own: one the vault holds for it (`held`), a session
 * cookie the broker traced back to such a value, or a cookie an earlier answer set for a request of the account that was
 * itself signed in by nothing else. A server that renews its session on each answer leaves most requests with the last two.
 * One that anybody else, or nobody on record, was also given or sent is nobody's own, and so is a cookie a visitor holds.
 */
function areAllItsOwn(
  facts: readonly KisFact[],
  ofAccount: readonly KisFact[],
  account: ReadonlySet<string>,
  held: ReadonlySet<string>,
  inOrder: Order,
): boolean {
  const isSigned = (f: KisFact): boolean => f.actorPersona !== null && account.has(f.actorPersona)
  const foreign = new Set<string>(
    facts
      .filter(f => !isSigned(f))
      .flatMap(f => [
        ...(sentAtomsOf(f) ?? []).map(a => a.valueHmac),
        ...(mintedCookiesOf(f) ?? []),
      ]),
  )
  const isTraced = (f: KisFact, atom: string): boolean => {
    const renewal = tracedRenewalOf(f)
    return (
      renewal !== null &&
      account.has(renewal.persona) &&
      renewal.atoms.some(h => h === atom) &&
      renewal.roots.every(h => held.has(h))
    )
  }
  const own = new Set<KisFact>()
  /** The account's answers so far known to have set a cookie, by its name and value. */
  const setBy = new Map<string, KisFact[]>()
  const isOwn = (f: KisFact): boolean => {
    const custody = custodyOf(f)
    if (custody === null) return false
    const guest = new Set<string>(custody.guestAtomHmacs ?? [])
    return custody.wireCredentialAtoms.every(({ carrier, name, valueHmac }) => {
      if (held.has(valueHmac)) return true
      if (!isSigned(f) || foreign.has(valueHmac) || guest.has(valueHmac)) return false
      if (carrier !== 'cookie') return false
      if (isTraced(f, valueHmac)) return true
      const setters = setBy.get(JSON.stringify([name, valueHmac])) ?? []
      return setters.some(m => completedBefore(m, f, inOrder))
    })
  }
  const note = (f: KisFact): void => {
    own.add(f)
    const custody = custodyOf(f)
    // An answer to a request that carried no credential, or one the host withheld, may have set a visitor's cookie.
    if (custody === null || !isSigned(f) || custody.livenessAblatedAtomHmac !== null) return
    if (custody.wireCredentialAtoms.length === 0) return
    for (const t of custody.setCookieTransitions) {
      if (t.kind !== 'minted') continue
      const key = JSON.stringify([t.name, t.valueHmac])
      setBy.set(key, [...(setBy.get(key) ?? []), f])
    }
  }
  // The facts are in no promised order, so a pass repeats while it still finds a request it can account for.
  let known = -1
  while (known !== own.size) {
    known = own.size
    for (const f of ofAccount) if (!own.has(f) && isOwn(f)) note(f)
  }
  return own.size === ofAccount.length
}

/**
 * `snapshot` with the credential headers taken off each answer whose tokens the probe's account never used: every credential
 * that account sent is its own (`areAllItsOwn`), none is a cookie the answer set, and none of its requests spells an issued
 * value. Without that custody, or when the probe ran under a session nothing ties to the account, nothing is taken off
 * (fail closed). A request nobody is on record as sending may be the account's own: it may carry a visitor's credentials,
 * but one that used what an answer issued keeps that answer whole. `inOrder`: the order of two exchanges the host stamped
 * on no common axis.
 */
export function withoutUnusedRenewals(
  snapshot: KernelInputSnapshotV1,
  inOrder: Order,
): KernelInputSnapshotV1 {
  const { claims, facts, runGrantCustody } = snapshot
  const probe = facts.find(f => f.exchangeId === claims.probe)
  const vault = runGrantCustody?.wireAuthCustody
  if (!probe?.actorPersona || vault?.kind !== 'attested') return snapshot
  const renewals = facts.filter(f =>
    Object.keys(f.responseHeaders ?? {}).some(name => isCredentialHeader(name)),
  )
  if (renewals.length === 0) return snapshot
  const account = accountHandlesOf(snapshot, probe.actorPersona)
  const held = new Set<string>(
    vault.atomsByPersona.flatMap(p => (account.has(p.persona) ? p.atomHmacs : [])),
  )
  // An anonymous probe has no principal to keep.
  if ((sentAtomsOf(probe)?.length ?? 0) === 0) return snapshot
  const ofAccount = facts.filter(f => f.actorPersona === null || account.has(f.actorPersona))
  const signedOfAccount = facts.filter(f => f.actorPersona !== null && account.has(f.actorPersona))
  if (!areAllItsOwn(facts, signedOfAccount, account, held, inOrder)) return snapshot
  const isUnused = (f: KisFact): boolean => {
    const [issued, minted] = [issuedCredentialsOf(f), mintedCookiesOf(f)]
    if (issued === null || minted === null) return false
    const presentsNone = presentsNoneOf(issued)
    return ofAccount.every(
      r => r === f || (!sentAtomsOf(r)?.some(a => minted.has(a.valueHmac)) && presentsNone(r)),
    )
  }
  const unused = new Set(renewals.filter(isUnused))
  if (unused.size === 0) return snapshot
  return { ...snapshot, facts: facts.map(f => (unused.has(f) ? withoutCredentialHeaders(f) : f)) }
}
