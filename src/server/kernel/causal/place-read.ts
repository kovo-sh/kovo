/**
 * May one user read a value where it lives? (`layer: kernel` k2; pure, sync, zero-I/O.)
 *
 * The host reads one address twice: first as the user in question, then as the value's owner. The owner being shown the
 * value proves that the address is its place, and that it was still there after the first read. The refusal is judged by
 * the one negative-control rule ({@link dischargeNegControl}, `peer_denied`): the same request, two different users, a
 * `403` or `404` in a media type that agrees with the served answer's, and never a stale session or a login wall.
 *
 * The broker may have cut the owner's answer, so that nobody can look for the value in it. The address is then its place
 * only when it ends in the id that the effect's own request names and its control does not ({@link isCutItemRefused}).
 */
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { isPlainOkStatus } from '../../protocol/wire-outcome.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import { isSessionUnattested, type RawFactExchangeInput } from '../fact-graph/types.ts'
import { custodyWitness } from '../support/custody-token.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { namesHandle } from '../support/first-sight.ts'
import {
  credentialAtomContrast,
  credentialHeaderEntries,
  credentialValueAtoms,
} from '../support/request-credentials.ts'
import {
  foldSealedOutcome,
  isCreditedForbidden,
  mediaTypesAgree,
  outcomeAdmits,
  projectFactEvidence,
  responseMediaType,
  SERVED_2XX_JSON_FAMILY,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { decodeComponentOrNull, sealedBodyText } from '../wire-leaves.ts'
import { dischargeNegControl } from './neg-control.ts'
import type { Finding } from './ruled-out.ts'

/** One recorded read and the host-attested user who sent it. */
export interface UserRead {
  readonly actorId: string
  readonly exchange: RawFactExchangeInput
}

/** The two reads of one address, the reader's first. */
export interface PlaceRead {
  readonly reader: UserRead
  readonly owner: UserRead
}

/** Whose reading is in question, and the request by which that user caused the effect. */
export interface PlaceReadClaim {
  readonly value: string
  readonly readerId: string
  readonly ownerId: string
  readonly origin: string
  /** The headers of the request that caused the effect. */
  readonly sentAs: Readonly<Record<string, string>>
  /** When that request was sent, on the host's wall clock. */
  readonly sentAtMs: number
  /** The whole request that caused the effect, and its control for another object. */
  readonly sent: string
  readonly control: string
}

/**
 * The read rode the session that caused the effect: a cookie added since is fine, another or no session is not. The
 * broker named the read's credential headers, so the same names are credentials of the earlier request.
 */
function sameSession({ sentAs }: PlaceReadClaim, { fact }: CustodyArm): boolean {
  const { attestedAuthHeaders } = fact
  const a = credentialHeaderEntries({ requestHeaders: sentAs, attestedAuthHeaders })
  const b = credentialHeaderEntries(fact)
  if (a.length === 0 || b.length === 0) return a.length === b.length
  return credentialAtomContrast(credentialValueAtoms(a), credentialValueAtoms(b)) !== 'disjoint'
}

/** The reader was refused the very item the effect's request names, which the owner was served in a cut answer. */
function isCutItemRefused(
  p: FactEvidenceProjection,
  asked: CustodyArm,
  served: CustodyArm,
  { sent, control }: PlaceReadClaim,
): boolean {
  const { fact } = served
  const id = decodeComponentOrNull(fact.pathAndQuery.split('/').at(-1) ?? '')
  return (
    id !== null &&
    id !== '' &&
    namesHandle(sent, id) &&
    !namesHandle(control, id) &&
    carriesBrokerCutMark(fact.responseHeaders) &&
    isPlainOkStatus(fact.status) &&
    fact.method === 'GET' &&
    bindEvidence([
      operationRequirement(fact, asked.fact),
      { dimension: 'origin', claim: fact.origin, citation: asked.fact.origin },
    ]).bound &&
    fact.pathAndQuery === asked.fact.pathAndQuery &&
    !isSessionUnattested(asked.fact) &&
    (isCreditedForbidden(p, asked) ||
      outcomeAdmits(foldSealedOutcome(p.view, asked.ref), 'not_found', 'credit')) &&
    mediaTypesAgree(responseMediaType(p, asked), responseMediaType(p, served))
  )
}

/** `explains`: the reader was shown the value. `excludes`: the reader was refused it where its owner was shown it. */
export function judgePlaceRead({ reader, owner }: PlaceRead, claim: PlaceReadClaim): Finding {
  const { value } = claim
  const graph = buildEvidenceFactGraph({ exchanges: [reader.exchange, owner.exchange] })
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  const armOf = (id: string): CustodyArm | null => {
    const fact = graph.exchangesById.get(id)
    return fact === undefined ? null : (p?.arm(fact) ?? null)
  }
  const [asked, served] = [armOf(reader.exchange.exchangeId), armOf(owner.exchange.exchangeId)]
  if (p === null || asked === null || served === null) return 'unclear'
  const planesOf = (arm: CustodyArm): readonly string[] | null => {
    const body = sealedBodyText(p.view, arm.ref, 'response')
    return body === null ? null : [body, ...Object.entries(arm.fact.responseHeaders).flat()]
  }
  const [shownToReader, shownToOwner] = [planesOf(asked), planesOf(served)]
  if (shownToReader === null) return 'unclear'
  if (reader.actorId !== claim.readerId || owner.actorId !== claim.ownerId) return 'unclear'
  if (custodyWitness(shownToReader, value, 'presence')) return 'explains'
  const askedAtMs = asked.fact.hostMs?.startedAtMs ?? null
  const isPlaceRefused =
    custodyWitness(shownToReader, value, 'absence') &&
    asked.fact.origin === claim.origin &&
    asked.fact.method === 'GET' &&
    sameSession(claim, asked) &&
    askedAtMs !== null &&
    askedAtMs > claim.sentAtMs &&
    p.view.order(asked.ref, served.ref) === 'before' &&
    (shownToOwner === null
      ? isCutItemRefused(p, asked, served, claim)
      : custodyWitness(shownToOwner, value, 'presence') &&
        !custodyWitness([served.fact.pathAndQuery], value, 'presence') &&
        dischargeNegControl(
          p,
          { dimension: 'cross_tenant', probe: served },
          { kind: 'peer_denied', ctrl: asked, tenancy: 'cross_tenant' },
          SERVED_2XX_JSON_FAMILY,
        ).ok)
  return isPlaceRefused ? 'excludes' : 'unclear'
}
