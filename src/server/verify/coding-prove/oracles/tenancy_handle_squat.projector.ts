/**
 * DJBLH W1-A1 `tenancy_handle_squat` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): both
 * witnesses (`sequential_prediction`, `pre_registration`) carry the handle, the host canary mint ledger, the
 * witness-specific victim / attacker exchanges, the transcript, prior-run grants and the origin quiesce proof, all
 * host-recorded, so every field is sealed host custody. Settled by the untouched kernel and returned verbatim (no
 * KIS codec captures this family yet). Data only.
 */
import { evaluateTenancyHandleSquat, type KernelWitnessedVerdict } from '../../../kernel/index.ts'
import type {
  TenancyHandleSquatInput,
  TenancyHandleSquatVerdict,
} from '../../../kernel/oracles/tenancy-handle-squat.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<
  'tenancy_handle_squat',
  TenancyHandleSquatInput,
  never,
  KernelWitnessedVerdict<TenancyHandleSquatVerdict>
>({
  family: 'tenancy_handle_squat',
  inputs: {
    witness: 'required',
    handle: 'required',
    victimCanary: 'required',
    hostMintLedger: 'required',
    probeExchange: 'required',
    controlExchange: 'optional',
    victimSetupExchange: 'required',
    transcript: 'required',
    priorRunGrants: 'required',
    originQuiesceProof: 'required',
  },
  pointers: {},
  sdkAliases: {},
  settle: input => ({ kind: 'direct', verdict: evaluateTenancyHandleSquat(input) }),
})
