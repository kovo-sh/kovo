/**
 * An answer that only renewed a session. Many servers issue a fresh token on every response, and such a token is read as a
 * value the exchange may have handed to any later request. When the host's own custody shows that the probe's account never
 * used it, it granted that account nothing: whatever else the exchange did is then judged as if no token came back.
 *
 * It rests on whose credentials rode the wire, never on the name of a header or a route. What an exchange changed on the
 * server (a role, a share, an accepted invite) is no token, so its route, its words and its answer still count in full.
 */
import { RFC_CREDENTIAL_HEADERS, CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { headerValuesOf, isIncomparable, presentedValuesOf } from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { perFact } from './per-fact-memo.ts'
import { accountHandlesOf } from './shared-account.ts'

const isCredentialHeader = (name: string): boolean => {
  const lower = name.trim().toLowerCase()
  return CREDENTIAL_HEADERS.has(lower) || RFC_CREDENTIAL_HEADERS.has(lower)
}

/** The values `f` issued in credential headers of its answer and had not sent itself, folded. `null`: its request cannot be read. */
const issuedCredentialsOf = perFact((f): readonly string[] | null => {
  const sent = presentedValuesOf(f)
  if (sent === null) return null
  return Object.entries(f.responseHeaders ?? {})
    .filter(([name]) => isCredentialHeader(name))
    .flatMap(([, value]) => headerValuesOf(String(value)))
    .map(v => v.trim().toLowerCase())
    .filter(v => v !== '' && !sent.values.has(v))
})

const withoutCredentialHeaders = perFact((f): KisFact => ({
  ...f,
  responseHeaders: Object.fromEntries(
    Object.entries(f.responseHeaders ?? {}).filter(([name]) => !isCredentialHeader(name)),
  ),
}))

/** `read` spells none of the `issued` values anywhere. One that cannot be compared may be any value a server could issue. */
function presentsNone(read: KisFact, issued: readonly string[]): boolean {
  const presented = presentedValuesOf(read)
  if (presented === null || presented.files.length > 0) return false
  const besideVault = [...presented.planes.request_non_vault]
  if (besideVault.some(isIncomparable)) return false
  if (issued.some(isIncomparable) && besideVault.some(readsAsIssued)) return false
  return !issued.some(v => !isIncomparable(v) && presented.values.has(v))
}

/** The cookies the answer of `f` set, as the broker recorded them. `null`: it recorded none of this exchange. */
function mintedCookiesOf({ wireAuthCustody }: KisFact): ReadonlySet<string> | null {
  if (wireAuthCustody?.kind !== 'projected') return null
  return new Set(
    wireAuthCustody.custody.setCookieTransitions.flatMap(t =>
      t.kind === 'minted' ? [t.valueHmac] : [],
    ),
  )
}

/**
 * `snapshot` with the credential headers taken off each answer whose tokens the probe's account never used: every credential
 * that account sent is one the host's vault holds for it, none is a cookie the answer set, and none of its requests spells
 * an issued value. Without that custody, or when the probe ran under a session the run itself opened, nothing is taken off
 * (fail closed). A request nobody is on record as sending may be the account's own.
 */
export function withoutUnusedRenewals(snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 {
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
  const sentBy = (f: KisFact): readonly string[] | null =>
    f.wireAuthCustody?.kind === 'projected'
      ? f.wireAuthCustody.custody.wireCredentialAtoms.map(a => a.valueHmac)
      : null
  // An anonymous probe has no principal to keep.
  if ((sentBy(probe)?.length ?? 0) === 0) return snapshot
  const ofAccount = facts.filter(f => f.actorPersona === null || account.has(f.actorPersona))
  if (!ofAccount.every(f => sentBy(f)?.every(atom => held.has(atom)) === true)) return snapshot
  const isUnused = (f: KisFact): boolean => {
    const [issued, minted] = [issuedCredentialsOf(f), mintedCookiesOf(f)]
    if (issued === null || minted === null) return false
    return ofAccount.every(
      r => r === f || (!sentBy(r)?.some(atom => minted.has(atom)) && presentsNone(r, issued)),
    )
  }
  const unused = new Set(renewals.filter(isUnused))
  if (unused.size === 0) return snapshot
  return { ...snapshot, facts: facts.map(f => (unused.has(f) ? withoutCredentialHeaders(f) : f)) }
}
