/**
 * Whom a credential minted on a `kovo.jar()` signs in (`layer: verify`, pure over recorded exchanges). The jar seal
 * (`prove-auth-jar-transition.ts`) proves that a fresh credential rode a read, never whose it is; the read's own answer
 * says that, at a JSON leaf that serves an identity the host attests for one persona. Shared by the login-stage step-up
 * settlement and the account takeover producer (`prove-auth-jar-takeover.ts`).
 */
import type { HostFactLog } from '../../host-fact-log.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { proberIdentityAttestationOf } from './prove-prior-run-custody.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** A recorded exchange by its id and sender; its answer is read from the fact log. */
type ActorExchange = Pick<RecordedProveExchange, 'exchangeId' | 'actorPersona'>

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

const isNonEmptyScalar = (v: unknown): v is string | number =>
  (typeof v === 'string' && v.trim() !== '') || (typeof v === 'number' && Number.isFinite(v))

function readJsonLeaf(root: unknown, segs: readonly string[]): unknown {
  let cur = root
  for (const seg of segs) {
    if (!isRecord(cur) || !Object.hasOwn(cur, seg)) return undefined
    cur = cur[seg]
  }
  return cur
}

/**
 * Every own-property path of the exchange's JSON answer that serves an identity the host attests for `persona`: the leaves
 * {@link resolveElevatedPrincipal} can bind that persona at (`[]`: none, or the host attests no identity for it).
 */
export function principalLeafPathsOf(
  factLog: HostFactLog,
  persona: string,
  { exchangeId }: Pick<RecordedProveExchange, 'exchangeId'>,
): readonly (readonly string[])[] {
  const identity = proberIdentityAttestationOf(factLog, persona)
  const root = factLog.toImpactStep(exchangeId)?.json
  if (identity.kind !== 'attested' || !isRecord(root)) return []
  const paths: (readonly string[])[] = []
  const stack: (readonly [Readonly<Record<string, unknown>>, readonly string[]])[] = [[root, []]]
  for (let next = stack.pop(); next; next = stack.pop()) {
    const [node, at] = next
    for (const [key, value] of Object.entries(node)) {
      if (isRecord(value)) stack.push([value, [...at, key]])
      else if (isNonEmptyScalar(value) && identity.identities.has(String(value)))
        paths.push([...at, key])
    }
  }
  return paths
}

/**
 * True iff `enroll` carries a leaf equal to one of `identities` (the enrolled persona id / named tenant) at some
 * own-property JSON path where `after` carries a DIFFERENT non-empty scalar (another principal elevated).
 */
function hasPrincipalLeafMismatch(
  enrollJson: unknown,
  afterJson: unknown,
  identities: ReadonlySet<string>,
): boolean {
  if (!isRecord(enrollJson) || !isRecord(afterJson) || identities.size === 0) return false
  const stack: Array<
    readonly [Readonly<Record<string, unknown>>, Readonly<Record<string, unknown>>]
  > = [[enrollJson, afterJson]]
  for (let next = stack.pop(); next; next = stack.pop()) {
    const [eObj, aObj] = next
    for (const [k, ev] of Object.entries(eObj)) {
      if (!Object.hasOwn(aObj, k)) continue
      const av = aObj[k]
      if (isRecord(ev) && isRecord(av)) {
        stack.push([ev, av])
      } else if (
        typeof ev === 'string' &&
        identities.has(ev.trim().toLowerCase()) &&
        isNonEmptyScalar(av) &&
        String(av).trim().toLowerCase() !== ev.trim().toLowerCase()
      ) {
        return true
      }
    }
  }
  return false
}

/**
 * Principal attributed to `afterRead` once `AuthCredentialTransitionFact` seals the fresh session the probe minted (a
 * cookie or a JSON bearer). The jar seal proves only that this credential rode `afterRead`, never WHOM it
 * authenticates, so the enrolled persona is attributed only when both sealed readbacks serve a value attested for the
 * enrolled persona, and the credential-free `beforeRead` does not. A shared scalar chosen by the script
 * cannot stand in for the vault's identity attestation.
 */
export function resolveElevatedPrincipal(
  core: Pick<ProveHostCore, 'personaMap'>,
  factLog: HostFactLog,
  identityPath: readonly string[],
  enroll: ActorExchange,
  before: ActorExchange,
  after: ActorExchange,
):
  | { readonly kind: 'bound'; readonly principal: string }
  | { readonly kind: 'unmatched' }
  | { readonly kind: 'unattested' } {
  const unmatched = { kind: 'unmatched' } as const
  const enrollInfo = personaInfoOf(core, enroll.actorPersona)
  if (!enrollInfo.authenticated) return unmatched
  const enrollJson = factLog.toImpactStep(enroll.exchangeId)?.json
  const afterJson = factLog.toImpactStep(after.exchangeId)?.json
  const eLeaf = readJsonLeaf(enrollJson, identityPath)
  if (!isNonEmptyScalar(eLeaf) || readJsonLeaf(afterJson, identityPath) !== eLeaf) return unmatched
  if (readJsonLeaf(factLog.toImpactStep(before.exchangeId)?.json, identityPath) === eLeaf)
    return unmatched
  const identity = proberIdentityAttestationOf(factLog, enroll.actorPersona)
  if (identity.kind !== 'attested' || !identity.identities.has(String(eLeaf)))
    return { kind: 'unattested' }
  const identities = new Set<string>([enroll.actorPersona.trim().toLowerCase()])
  if (enrollInfo.tenant && enrollInfo.tenant !== 'unresolved') {
    identities.add(enrollInfo.tenant.trim().toLowerCase())
  }
  for (const id of identity.identities) identities.add(id.toLowerCase())
  if (hasPrincipalLeafMismatch(enrollJson, afterJson, identities)) return unmatched
  return { kind: 'bound', principal: enroll.actorPersona }
}
