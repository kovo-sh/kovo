/**
 * The `auth_bypass` settlement (`layer: verify`, synchronous, zero sends): the sealed round -> the causal kernel
 * (`settleAuthBypassLedger`), the only judge of the class. The round's exchanges are its ledger; every other exchange
 * the run's fact log signed rides beside them and can only refuse the proof (a key an earlier round was issued or sent).
 */
import { settleAuthBypassLedger } from '../../../kernel/index.ts'
import { assertNever } from '../../../run-status.ts'
import type { ArmedAuthContract } from '../prove-auth-contract-arms.ts'
import { HANDSHAKE_HOP_ROLE } from '../prove-handshake-ledger.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { FACT_LOG_UNBOUND } from '../prove-host-ports.ts'
import { withSettledProbe } from '../prove-receipt-probe.ts'
import type { ProofRoundEnvelope } from '../prove-round-envelope.ts'
import { inferPathTemplate, type RoundExecutionResult } from '../prove-round-state.ts'
import {
  collectTerminalEvidence,
  rejectedSettlement,
  selectTerminalTarget,
} from '../prove-terminal-evidence.ts'
import { confirmedSettlement, machineCode } from '../settlement-result.ts'
import { boundTerminalReceiptCitations } from '../terminal-receipt-citations.ts'
import { judgeKernelWithKis } from './kernel-kis-judge.ts'

/** Canonical `--prove` name of the route (route row `auth_bypass.route.ts`). */
export const AUTH_BYPASS_ORACLE = 'auth_bypass'
const FAILED_STAGE = 'auth_bypass_causal'

/** Settle one `auth_bypass` round, its host causal arms sent, on the causal kernel's verdict, relayed as is. */
export function settleAuthBypassRound(
  core: ProveHostCore,
  envelope: ProofRoundEnvelope,
  { input }: ArmedAuthContract,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, envelope)
  const { evidence } = core
  switch (evidence.kind) {
    case 'recorded':
      break
    case 'unbound':
      return rejectedSettlement(
        pathTemplate,
        FACT_LOG_UNBOUND,
        `Oracle "${AUTH_BYPASS_ORACLE}" requires a bound host fact log (${evidence.reason}).`,
      )
    default:
      return assertNever(evidence, 'ProveEvidenceBinding')
  }
  const { factLog, recordedIds } = evidence
  // A host sign-in hop rides under its own ledger id, never the recorder's: it is no evidence step of the script. The
  // kernel still reads it in `factExchanges`, where a non-arm exchange can only refuse the proof.
  const evidenceSteps = envelope.exchanges.filter(e => e.roleTag !== HANDSHAKE_HOP_ROLE)
  const recorded = evidenceSteps.filter(e => recordedIds.has(e.exchangeId))
  if (recorded.length === 0 || recorded.length < evidenceSteps.length)
    return rejectedSettlement(
      pathTemplate,
      'evidence_not_in_fact_log',
      `Oracle "${AUTH_BYPASS_ORACLE}": ${recorded.length} of the round's ${evidenceSteps.length} exchange(s) ` +
        'are in the host fact log; send every evidence step through user.fetch in this round.',
    )
  const target = selectTerminalTarget(
    recorded,
    // Only the recorded refs pick the target: the kernel reads which controls were denied.
    collectTerminalEvidence(
      recorded,
      () => true,
      () => null,
    ),
  )
  if (target.kind === 'ambiguous')
    return rejectedSettlement(
      pathTemplate,
      'ambiguous_probe_exchange',
      `No probe-slot exchange and the ${target.candidates.length} unbound candidates name different targets; send ` +
        'the bypassing request inside kovo.probe(fn).',
      FAILED_STAGE,
    )
  const taggedIds = (tag: string | undefined): readonly string[] =>
    recorded.filter(e => e.roleTag === tag).map(e => e.exchangeId)
  const tagged = taggedIds('probe')
  const probes = tagged.length > 0 ? tagged : taggedIds(undefined)
  const origin = target.kind === 'selected' ? target.target.origin : core.targetOrigin
  const inRound = new Set(recorded.map(e => e.exchangeId))
  const { verdict } = judgeKernelWithKis(core, {
    family: AUTH_BYPASS_ORACLE,
    evaluate: () =>
      settleAuthBypassLedger({
        targetOrigin: core.allowedOrigins.has(origin) ? origin : core.targetOrigin,
        ledger: envelope.factExchanges,
        controls: taggedIds('control'),
        probes,
        priorRun: (factLog.toHostSignedTranscript().entries ?? []).filter(
          e => !inRound.has(e.exchangeId),
        ),
        canaries: envelope.mintedCanaries,
      }),
    veto: () => null,
    capture: () => ({ kind: 'direct', probeIds: probes }),
  })
  if (!verdict.confirmed) {
    core.onCounter?.(`coding_prove.auth_bypass.causal_refused.${verdict.rejectedBy}`)
    return rejectedSettlement(
      pathTemplate,
      machineCode(verdict.rejectedBy, verdict.stageCode),
      `Auth bypass rejected: ${verdict.reason}.`,
      FAILED_STAGE,
    )
  }
  const { controlExchangeId, probeExchangeId } = verdict
  const cited = boundTerminalReceiptCitations(
    AUTH_BYPASS_ORACLE,
    recorded.map(({ exchangeId, roleTag }) => ({
      exchangeId,
      rank:
        exchangeId === controlExchangeId || exchangeId === probeExchangeId
          ? 'anchor'
          : roleTag !== undefined
            ? 'tagged'
            : 'exploration',
    })),
  )
  const exchangeIds =
    cited.kind === 'over_cap' ? [controlExchangeId, probeExchangeId] : [...cited.exchangeIds]
  return withSettledProbe(
    confirmedSettlement(verdict, pathTemplate, 'kernel_confirmed', {
      oracle: AUTH_BYPASS_ORACLE,
      exchangeIds,
    }),
    probeExchangeId,
  )
}
