/**
 * DJBLH W1-A1 `economic_conservation` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the
 * kernel's `EconomicConservationInput` is a serial twin and a concurrent burst of host-witnessed wire exchanges (sealed
 * by their host witness) plus the host-read leaf paths, so every field is sealed host custody. Settled by the untouched
 * kernel's universal-impact facade and captured by the existing scenario KIS codec. Data only.
 */
import type { EconomicConservationInput } from '../../../kernel/index.ts'
import { captureScenarioSnapshot } from '../../replay/kis-extended-capsules.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<'economic_conservation', EconomicConservationInput>({
  family: 'economic_conservation',
  inputs: {
    leafPath: 'required',
    committedAmountLeafPath: 'optional',
    zeroInterveningMutations: 'required',
    serialTwin: 'required',
    concurrentBurst: 'required',
    transcript: 'optional',
  },
  pointers: {},
  sdkAliases: {},
  settle: (input, kernel, meta) => {
    const verdict = kernel.evaluateUniversalImpact({ oracle: 'economic_conservation', input })
    const snapshot = captureScenarioSnapshot(
      { family: 'economic_conservation', input, verdict },
      meta,
    )
    return { kind: 'kis', snapshot, verdict }
  },
})
