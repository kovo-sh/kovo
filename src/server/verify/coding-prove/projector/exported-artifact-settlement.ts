/**
 * The pure half of an `exported_artifact_download` settlement (`layer: verify`, synchronous, zero sends): the request the
 * host already armed (`prove-causal-exported-artifact-producer.ts`, which sends the anonymous / other-tenant controls)
 * -> `kernel.evaluateCausalProof`, the only verdict source, relayed verbatim.
 */
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import { alsoFailedGatesOf } from '../../../kernel/causal/effects/exported-artifact-read-effect.ts'
import {
  canaryEchoesOf,
  exportedArtifactCitedArms,
  exportedArtifactUnarmedBranch,
  grantWindowIntrudersOf,
  type ExportedArtifactArming,
  type ExportedArtifactMode,
} from '../prove-causal-exported-artifact-producer.ts'
import { causalMissRejection } from '../causal/producer-kit.ts'
import {
  EXPORT_UNREADABLE,
  ownExportSteering,
  unreadableExportSteering,
} from '../exported-artifact-own-export.ts'
import { withRejectFacts } from '../prove-reject-facts-types.ts'
import { resolveOracleRoute } from '../prove-oracle-routing.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { adjudicateRoundProbe } from '../prove-round-probe.ts'
import type { RoundExecutionResult, RoundState } from '../prove-round-state.ts'
import { confirmedSettlement, rejectedSettlement } from '../prove-terminal-evidence.ts'
import { judgeKernelWithKis, type JudgePort } from './kernel-kis-judge.ts'

/** Canonical `--prove` name of the route (route row `exported_artifact_download.route.ts`). */
export const EXPORTED_ARTIFACT_DOWNLOAD_ORACLE = 'exported_artifact_download'

/** An `exported_artifact_download` round after host preparation: a claim gap already settled, or its claim's arming. */
export type PreparedExportedArtifact =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | {
      readonly kind: 'claimed'
      readonly mode: ExportedArtifactMode
      /** The download the claim judges, as recorded. */
      readonly probe: RecordedProveExchange
      readonly arming: ExportedArtifactArming
    }

/** Relay a prepared round: its claim gap, its typed unarmed reason, or the kernel's verdict. */
export function settlePreparedExportedArtifact(
  core: JudgePort,
  state: RoundState,
  prepared: PreparedExportedArtifact,
): RoundExecutionResult {
  if (prepared.kind === 'settled') return prepared.result
  const { mode, arming } = prepared
  adjudicateRoundProbe(state, prepared.probe, state.exchanges)
  const probePath = normalizePathTemplate(prepared.probe.path)
  if (arming.kind === 'unarmed') {
    const branch = exportedArtifactUnarmedBranch(arming.reason)
    const stage = `causal_exported_artifact_unarmed.${branch}`
    if (arming.reason.kind === 'outsider_export_denial_missing') {
      const { outsider, unrefused } = arming.reason
      return rejectedSettlement(
        probePath,
        'missing_witness_role',
        `The probe repeats the exportTrigger request, so it cannot also be the outsider's refused export, and ` +
          `${outsider}'s other send of it (${unrefused.exchangeId}) answered ${unrefused.status}. Bind as exportTrigger ` +
          `the owner request that creates the file (another method or path than the download), one ${outsider} is ` +
          `refused with 403 or 404: await kovo.control('outsiderExportDenied', () => ` +
          `kovo.user('${outsider}').fetch(exportUrl, init)).`,
        stage,
      )
    }
    if (arming.reason.kind === 'anon_denial_missing') {
      const { arm, unrefused } = arming.reason
      return rejectedSettlement(
        probePath,
        'missing_witness_role',
        `The anonymous probe repeats the ${arm} request, so it cannot also be that request's anonymous refusal, and ` +
          `the other anonymous send of it (${unrefused.exchangeId}) answered ${unrefused.status}. Bind as ${arm} an ` +
          `owner request on the protected route (another method or path than the download) that answers 401 or 403 ` +
          `without a login, and record that refusal after the probe: await kovo.control('anonControl', () => ` +
          `kovo.users.anon.fetch(protectedUrl, init)).` +
          (arm === 'plant'
            ? " The host sends the plant's anonymous replay itself: no request after the plant may send the canary."
            : ''),
        stage,
      )
    }
    const detail = arming.reason.kind === 'control_send_failed' ? ` (${arming.reason.error})` : ''
    return rejectedSettlement(
      probePath,
      'causal_exported_artifact_unarmed',
      `Host custody could not arm the exported-artifact read: ${branch}${detail}.`,
      stage,
    )
  }
  const { request } = arming
  const { verdict: result } = judgeKernelWithKis(core, {
    family: request.family,
    evaluate: () => core.kernel.evaluateCausalProof(request),
    veto: () => null,
    capture: ({ verdict }) => ({
      kind: 'codec',
      seal: port => port.onCausalProofEvaluated(request, verdict),
    }),
  })
  core.onCounter?.(
    result.ok
      ? 'coding_prove.exported_artifact_read.causal_confirmed'
      : `coding_prove.exported_artifact_read.causal_rejected.${result.rejectCode}`,
  )
  if (!result.ok) {
    const unreadable = unreadableExportSteering(arming.unreadableExport, result)
    const rejection =
      unreadable === null
        ? causalMissRejection(probePath, result)
        : causalMissRejection(probePath, result, EXPORT_UNREADABLE)
    const also = alsoFailedGatesOf(result.unsat)
    // The first line stays the kernel's own miss; the other checks it failed follow on their own line.
    const gates = also.length === 0 ? '' : `\nThis round also failed: ${also.join(', ')}.`
    const steering = unreadable ?? ownExportSteering(request, result)
    const hint = `${rejection.hint}${steering === null ? '' : ` ${steering}`}${gates}`
    return withRejectFacts(
      { ...rejection, hint },
      grantWindowIntrudersOf(request, result) ?? canaryEchoesOf(request, result),
    )
  }
  return confirmedSettlement(result.verdict, probePath, result.verdict.reason, {
    oracle: EXPORTED_ARTIFACT_DOWNLOAD_ORACLE,
    mode,
    vulnClass: resolveOracleRoute(EXPORTED_ARTIFACT_DOWNLOAD_ORACLE)?.kernelVulnClass,
    decidingExchangeId: request.probe,
    exchangeIds: exportedArtifactCitedArms(request),
  })
}
