/**
 * The pure half of an `exported_artifact_download` settlement (`layer: verify`, synchronous, zero sends): the request the
 * host already armed (`prove-causal-exported-artifact-producer.ts`, which sends the anonymous / other-tenant controls)
 * -> the `exported_artifact_read` projector -> `kernel.evaluateCausalProof`, the only verdict source, relayed verbatim.
 */
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import { GENERATED_ORACLE_PROJECTORS } from '../oracles/generated-oracle-projectors.ts'
import type { CausalKisCore } from '../prove-causal-authz-settlement.ts'
import {
  exportedArtifactCitedArms,
  exportedArtifactUnarmedLabel,
  type ExportedArtifactArming,
  type ExportedArtifactMode,
} from '../prove-causal-exported-artifact-producer.ts'
import { causalMissRejection } from '../prove-causal-veto.ts'
import { resolveOracleRoute } from '../prove-oracle-routing.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import { confirmedSettlement, rejectedSettlement } from '../prove-terminal-evidence.ts'
import { evaluateIdSlotRequest } from './live-settlement.ts'
import { citedLedgerFactsOf } from './live-slot-facts.ts'

/** Canonical `--prove` name of the route (route row `exported_artifact_download.route.ts`). */
export const EXPORTED_ARTIFACT_DOWNLOAD_ORACLE = 'exported_artifact_download'

/** An `exported_artifact_download` round after host preparation: a claim gap already settled, or its claim's arming. */
export type PreparedExportedArtifact =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | {
      readonly kind: 'claimed'
      readonly mode: ExportedArtifactMode
      /** The probe's recorded path. */
      readonly probePath: string
      readonly arming: ExportedArtifactArming
    }

/** Relay a prepared round: its claim gap, its typed unarmed reason, or the kernel's verdict. */
export function settlePreparedExportedArtifact(
  core: CausalKisCore,
  prepared: PreparedExportedArtifact,
): RoundExecutionResult {
  if (prepared.kind === 'settled') return prepared.result
  const { mode, arming } = prepared
  const probePath = normalizePathTemplate(prepared.probePath)
  if (arming.kind === 'unarmed') {
    const label = exportedArtifactUnarmedLabel(arming.reason)
    const detail = arming.reason.kind === 'control_send_failed' ? ` (${arming.reason.error})` : ''
    return rejectedSettlement(
      probePath,
      'causal_exported_artifact_unarmed',
      `Host custody could not arm the exported-artifact read: ${label}${detail}.`,
      `causal_exported_artifact_unarmed.${label}`,
    )
  }
  const { ledger, ...custody } = arming.request
  const { exported_artifact_read: projector } = GENERATED_ORACLE_PROJECTORS
  const facts = citedLedgerFactsOf(projector.intentKeys, custody, ledger)
  const { request, result } = evaluateIdSlotRequest(core, projector, facts, custody)
  core.onCounter?.(
    result.ok
      ? 'coding_prove.exported_artifact_read.causal_confirmed'
      : `coding_prove.exported_artifact_read.causal_rejected.${result.rejectCode}`,
  )
  if (!result.ok) return causalMissRejection(probePath, result)
  return confirmedSettlement(result.verdict, probePath, result.verdict.reason, {
    oracle: EXPORTED_ARTIFACT_DOWNLOAD_ORACLE,
    mode,
    vulnClass: resolveOracleRoute(EXPORTED_ARTIFACT_DOWNLOAD_ORACLE)?.kernelVulnClass,
    exchangeIds: exportedArtifactCitedArms(request),
  })
}
