/**
 * An export request that names no record (`POST /api/export`) answers every tenant with that tenant's OWN file, so the
 * other tenant's send of it is served and can never be the refusal Tier 1 needs. This module (`layer: verify`, pure)
 * recognizes that answer, so the producer arms the round in the kernel's `single_tenant_scope_unattested` scope, which
 * judges every other wire law and then always rejects for policy review; and it words the rejection for the author.
 * It can only withhold a Tier 1 verdict: that scope never confirms.
 */
import type { ExportedArtifactRejectReason } from '../../kernel/causal/effects/exported-artifact-read-effect.ts'
import type { CausalProofMiss } from './causal/producer-kit.ts'
import type { ExportedArtifactCausalRequest } from './prove-causal-exported-artifact-producer.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'
import { isServedOk } from './support/wire-reading.ts'

/** Every send of the source read and of the export by another tenant's principal, beside the owner's own arms. */
export interface OutsiderSends {
  readonly source: readonly RecordedProveExchange[]
  readonly exports: readonly RecordedProveExchange[]
  readonly trigger: RecordedProveExchange
  readonly probe: RecordedProveExchange
  readonly canary: string
}

const isRefused = (e: RecordedProveExchange): boolean => e.status === 403 || e.status === 404

/** The answer's headers and body as text, or `null` when the body is not whole readable text (it rules nothing out). */
function answerOf(e: RecordedProveExchange): string | null {
  if (e.binaryCustody !== undefined || carriesBodyTruncatedMark(e.responseHeaders)) return null
  return [...Object.values(e.responseHeaders), e.responseBody].join('\n').replaceAll('\\/', '/')
}

/** A served export that shows neither the owner's data nor the owner's file, nor merely repeats the owner's answer. */
function isOwnExport(e: RecordedProveExchange, s: OutsiderSends): boolean {
  const answer = answerOf(e)
  return (
    isServedOk(e) &&
    answer !== null &&
    e.responseBody !== s.trigger.responseBody &&
    !answer.includes(s.canary) &&
    !answer.includes(s.probe.path)
  )
}

/**
 * Whether the other tenant was refused the source record on every send, yet the export request served it an export of
 * its own. Anything else (a readable source, the owner's data or file in the answer, an unreadable answer) keeps the
 * cited refusals, which the kernel rejects as `outsider_not_refused`.
 */
export function outsiderGotOwnExport(s: OutsiderSends): boolean {
  const served = s.exports.filter(e => !isRefused(e))
  return (
    s.source.length > 0 &&
    s.source.every(isRefused) &&
    served.length > 0 &&
    served.every(e => isOwnExport(e, s))
  )
}

const SCOPE_UNATTESTED: ExportedArtifactRejectReason = 'single_tenant_scope_unattested'

/** What the author does next after such a round passed every other wire law (`null`: refused on something else). */
export function ownExportSteering(
  request: ExportedArtifactCausalRequest,
  { unsat }: CausalProofMiss,
): string | null {
  if ('cause' in unsat || unsat.reason !== SCOPE_UNATTESTED) return null
  const trigger = request.ledger.find(r => r.exchangeId === request.exportTrigger)
  const own = request.ledger.find(
    r =>
      trigger?.tenant != null &&
      r.tenant != null &&
      r.tenant !== trigger.tenant &&
      r.origin === trigger.origin &&
      r.method === trigger.method &&
      r.pathAndQuery === trigger.pathAndQuery &&
      r.status != null &&
      r.status >= 200 &&
      r.status < 300,
  )
  if (own === undefined) return null
  return (
    `${own.actorPersona ?? 'The other tenant'} sent the same exportTrigger request and was served its own export ` +
    `(${own.exchangeId}, ${own.status}), so this request cannot show another tenant being refused. Every other wire ` +
    `check passed and the host sealed the round for policy review (${SCOPE_UNATTESTED}): do not repeat it. Only an ` +
    `exportTrigger whose URL names the owner's record, and which the other tenant is refused with 403 or 404, can ` +
    `confirm here.`
  )
}
