/**
 * DJBLH W1-A1 `same_tenant_refused_then_done` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`):
 * the kernel's `RefusedThenDoneInput` holds the round as one `transcript` and names the refused write and its replay
 * by exchange id; the effect (canaries, readback ids) and the origin quiesce proof are sealed host custody. Settled by
 * the untouched kernel and captured by the existing scenario KIS codec. Data only.
 */
import type { RefusedThenDoneInput } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { captureScenarioSnapshot } from '../../replay/kis-extended-capsules.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineIdSlotProjector<
  'same_tenant_refused_then_done',
  RefusedThenDoneInput,
  RawFactExchangeInput,
  'deniedId' | 'replayId',
  'transcript'
>({
  family: 'same_tenant_refused_then_done',
  ids: {
    deniedId: { kind: 'one', required: true },
    replayId: { kind: 'one', required: true },
  },
  transcript: 'transcript',
  sdkAliases: { before: 'deniedId', probe: 'replayId' },
  settle: (input, kernel, meta) => {
    const verdict = kernel.evaluateSameTenantRefusedThenDone(input)
    const snapshot = captureScenarioSnapshot(
      { family: 'same_tenant_refused_then_done', input, verdict },
      meta,
    )
    return { kind: 'kis', snapshot, verdict }
  },
})
