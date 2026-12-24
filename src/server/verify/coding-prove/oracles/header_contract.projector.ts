/**
 * DJBLH W1-A1 `header_contract` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): both modes
 * (`cors_credentialed_read`, `open_redirect`) judge host-witnessed wire exchanges (`WitnessedWireExchange`, sealed by
 * their host witness, never by a worker-chosen id) and the host's own browser witness, so every field is sealed host
 * custody. Settled by the untouched kernel and captured by the existing header-contract KIS codec. Data only.
 */
import { evaluateHeaderContract, type HeaderContractInput } from '../../../kernel/index.ts'
import { captureHeaderContractSnapshot } from '../../replay/kernel-input-snapshot.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<
  'header_contract',
  HeaderContractInput,
  never,
  ReturnType<typeof evaluateHeaderContract>
>({
  family: 'header_contract',
  inputs: { mode: 'required', canaryOrigin: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: (input, _kernel, meta) => {
    const verdict = evaluateHeaderContract(input)
    return { kind: 'kis', snapshot: captureHeaderContractSnapshot(input, verdict, meta), verdict }
  },
})
