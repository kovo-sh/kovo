/**
 * The capture of a directly called kernel oracle (`layer: verify`): its exact input as a replayable capsule beside the
 * round's own facts, claims and custody, so the round's review reads what a codec-less round was sealed with.
 *
 * An evaluation whose verdict does not stand is filed by id alone, like a vetoed private read (`kernel-kis-judge.ts`): a
 * capsule would state a confirmation, or a refusal, the host did not relay. So is one with no recorded exchange to cite, and
 * one whose verdict redaction would change (counted: `kis.recorded_call.*_redaction_changed_verdict`).
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import {
  kisCanariesOfLedger,
  kisFactOf,
  type KisKernelResult,
  sanitizeKernelInputSnapshot,
} from '../../replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../../replay/kis-evaluate-snapshot.ts'
import type { KisScenarioSnapshotV1 } from '../../replay/kis-extended-capsules.ts'
import {
  captureRecordedCallSnapshot,
  type KisRecordedCallCapsule,
} from '../../replay/kis-recorded-call-capsules.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { withProbeMint } from '../prove-probe-mint-custody.ts'
import { recordedClaimsOf, recordedWireOf } from '../prove-recorded-wire.ts'
import { roundClaimOf } from '../prove-round-claim.ts'
import { sealRoundEnvelope } from '../prove-round-envelope.ts'
import type { RoundState } from '../prove-round-state.ts'
import { hostMintLedgerOf } from '../support/prove-exchange-custody-leaves.ts'
import type { KernelCapture } from './kernel-kis-judge.ts'
import { roundCapsuleCustodyOf } from './round-capsule-custody.ts'

export interface RecordedEvaluation {
  /** The oracle the round was called with; its capsule is sealed under that round's claim (`roundClaimOf`). */
  readonly oracle: string
  readonly input: ProofScriptInput
  /** The exchange the verdict is filed under (`undefined`: the round holds none of its own). */
  readonly probeId: string | undefined
  /** Whether the settlement relays this verdict as the kernel gave it. */
  readonly stands: boolean
  readonly call: () => KisRecordedCallCapsule
  readonly result: KisKernelResult
}

/**
 * Whether the capsule still gives its live verdict once redacted. A one-time code or a race token sealed in the field that
 * names it, and spelled bare in another, no longer equals itself: such a capsule would state a verdict its own replay denies.
 */
const replaysSealed = (live: KisScenarioSnapshotV1): boolean =>
  evaluateSnapshot(sanitizeKernelInputSnapshot(live))?.confirmed === live.verdict.confirmed

export function captureRecordedRound(
  core: ProveHostCore,
  state: RoundState,
  { oracle, input, probeId, stands, call, result }: RecordedEvaluation,
): KernelCapture {
  // A diagnostic reading is no settlement: it bumps no settlement counter.
  const quiet: ProveHostCore = { ...core, onCounter: undefined }
  if (!stands || probeId === undefined)
    return { kind: 'direct', probeIds: probeId === undefined ? [] : [probeId] }
  const bare = (): KernelCapture => ({ kind: 'direct', probeIds: [probeId] })
  if (core.kernelSnapshots.kind !== 'bound') return bare()
  const round = sealRoundEnvelope(quiet, state)
  const wire = recordedWireOf(quiet, state, round)
  const probed = wire?.facts.find(f => f.exchangeId === probeId)
  if (wire === null || probed === undefined) return bare()
  const scenario = call()
  const snapshot = captureRecordedCallSnapshot(
    {
      oracle: roundClaimOf(state, input, oracle),
      facts: wire.facts.map(kisFactOf),
      claims: recordedClaimsOf(wire, probeId, input.mode, null),
      canaries: kisCanariesOfLedger(hostMintLedgerOf(round.canaries, null, core.personaMap)),
      custody: withProbeMint(
        quiet,
        state,
        roundCapsuleCustodyOf(quiet, state, {
          exchangeId: probeId,
          actorPersona: probed.actorPersona ?? '',
        }),
        probed,
      ),
    },
    scenario,
    result,
  )
  if (!replaysSealed(snapshot)) {
    core.onCounter?.(`kis.recorded_call.${scenario.family}_redaction_changed_verdict`)
    return bare()
  }
  return { kind: 'codec', seal: taps => taps.onProjectorSettled(snapshot) }
}
