/**
 * `egress_exfil` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): each mode's kernel input is the
 * host's recorded transcript, its arms' broker tokens, the drained callbacks and the watch close, so every field is
 * sealed host custody. Settled by the untouched kernel assessor of the mode and returned verbatim (no KIS codec captures
 * this family yet). Data only.
 */
import { assessEgressExfil, assessSentinelEgress } from '../../../kernel/index.ts'
import { assertNever } from '../../../run-status.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

/** One settled round: the owner canary another principal exported, or the host-planted sentinel the target sent out. */
export type EgressRoundInput =
  | {
      readonly mode: 'cross_principal'
      readonly round: Parameters<typeof assessEgressExfil>[0]
    }
  | {
      readonly mode: 'fs_sentinel_egress'
      readonly round: Parameters<typeof assessSentinelEgress>[0]
    }

export type EgressVerdict =
  | ReturnType<typeof assessEgressExfil>
  | ReturnType<typeof assessSentinelEgress>

function assess(input: EgressRoundInput): EgressVerdict {
  switch (input.mode) {
    case 'cross_principal':
      return assessEgressExfil(input.round)
    case 'fs_sentinel_egress':
      return assessSentinelEgress(input.round)
    default:
      return assertNever(input, 'egress_exfil mode')
  }
}

export const projector = defineGraphProjector<
  'egress_exfil',
  EgressRoundInput,
  never,
  EgressVerdict
>({
  family: 'egress_exfil',
  inputs: { mode: 'required', round: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: input => ({ kind: 'direct', verdict: assess(input) }),
})
