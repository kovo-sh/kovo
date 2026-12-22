/**
 * P2-2C P-2b-6: the exact credential-only anonymous replay reading of the `tenancy_canary` causal effect (`layer: kernel`
 * k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). The effect asks {@link anonReplayWithheld} only for a
 * `read` claim, after its own readings (`wireDenied`, `withheld`) failed. The anonymous arm is credential-free and
 * method-override-free, binds principal_a's served safe-read probe on origin, operation, object (exact payload) and
 * request plane (every non-credential header), and the probe's every credential rides a non-cookie header, so the two
 * requests differ ONLY by that credential (a consent / locale cookie in a session jar can never explain the divergence).
 * Its non-substantive answer is a wire malformed-request `400` whose body carries neither the seed (any encoding) nor a
 * probed id: the server refused the exact request once the credential was gone. A quiet grant window from the anchor to
 * the anonymous control itself is required too (an owner privatize between the probe and a later control would
 * otherwise turn a post-grant refusal into a non-entitlement witness).
 */
import { all, evaluateObligationTree, quiet } from '../../primitives/obligation-core.ts'
import { anonIdentityOf } from '../../support/anon-replay-refusal.ts'
import { canaryByteView, carriesCanaryBytes } from '../../support/canary-bytes.ts'
import { requestPathSegments } from '../../support/object-address.ts'
import { credentialHeaderEntries } from '../../support/request-credentials.ts'
import { boundedContains } from '../../support/tenancy-grant-provenance.ts'
import { isMethodOverridden } from '../../support/tenancy-visibility-helpers.ts'
import {
  foldStatus,
  outcomeIsMalformedRefusal,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import type { FactExchange } from '../../fact-graph/types.ts'
import { served } from '../effects/read-disclosure-effect.ts'

/** The effect's round as this leaf reads it (structurally the effect's `TenancyCanaryEffect`; no import cycle). */
export interface TenancyAnonRound {
  readonly seed: { readonly canary: string }
  readonly anchor: CustodyArm
  readonly probe: CustodyArm
  readonly anonControl: CustodyArm
}

const ANON_QUIET = all(quiet('anchor', 'anon', 'grants', 'anon_window_intruded'))
const EXACT_REPLAY = ['origin', 'operation', 'object', 'requestPlane'] as const

const credentialFree = (f: FactExchange): boolean =>
  anonIdentityOf({ labelledAnon: f.isAnonymous, fingerprint: null, fact: f }) === 'credential_free'

/** Every credential the request carried rides a non-cookie header (header plane and broker atoms alike). */
const cookieFreeCredentials = (f: FactExchange): boolean =>
  credentialHeaderEntries(f).every(([k]) => k.trim().toLowerCase() !== 'cookie') &&
  (f.wireAuthCustody === null ||
    f.wireAuthCustody.wireCredentialAtoms.every(a => a.carrier !== 'cookie'))

/** Whether the exact credential-only replay of principal_a's served safe read was refused (module doc); pure. */
export function anonReplayWithheld(
  p: FactEvidenceProjection,
  r: TenancyAnonRound,
  grants: readonly string[],
): boolean {
  const [a, pf] = [r.anonControl.fact, r.probe.fact]
  if (!credentialFree(a) || isMethodOverridden(a) || isMethodOverridden(pf)) return false
  if (!pf.isReadOperation || !a.isReadOperation || !served(p, r.probe) || a.isSubstantive)
    return false
  if (!cookieFreeCredentials(pf) || !outcomeIsMalformedRefusal(foldStatus(a.status))) return false
  const arms = { anchor: r.anchor.fact.exchangeId, anon: a.exchangeId }
  if (!evaluateObligationTree(ANON_QUIET, p.view, { arms, groups: { grants } }).ok) return false
  if ('kind' in p.view.bind(r.probe.ref, r.anonControl.ref, EXACT_REPLAY, { baseline: null }))
    return false
  const body = p.view.rawBodyText(r.anonControl.ref, 'response')
  if ('kind' in body) return false
  const text = p.view.read(body)
  // The probed ids: the probe's decoded leaf segment and every id the fact builder read off its request (whole token).
  const leaf = requestPathSegments(pf.pathAndQuery)
  if (leaf === null) return false
  const ids = [...leaf.slice(-1), ...pf.objectIds]
    .filter(id => id !== '')
    .map(id => id.toLowerCase())
  const names = ids.some(id => boundedContains(canaryByteView(text), id))
  return !names && !carriesCanaryBytes(text, r.seed.canary)
}
