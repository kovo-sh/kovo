/**
 * DJBLH W1-A1 `timing_dose` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `TimingDoseInput` is the host-timed dose trials of one mechanism and its baseline carrier (no exchange is cited),
 * so every field is sealed host custody. Settled by the untouched kernel and returned verbatim (no KIS codec
 * captures this family yet). Data only.
 */
import { evaluateTimingDose } from '../../../kernel/index.ts'
import type { TimingDoseInput } from '../../../kernel/oracles/timing-dose.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<
  'timing_dose',
  TimingDoseInput,
  never,
  ReturnType<typeof evaluateTimingDose>
>({
  family: 'timing_dose',
  inputs: { mechanism: 'required', baselineCarrier: 'required', trials: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: input => ({ kind: 'direct', verdict: evaluateTimingDose(input) }),
})
