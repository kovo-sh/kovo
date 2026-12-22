/**
 * DJBLH W1-A1 `app_stated_limits` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `AppStatedLimitsInput` holds the round as one `transcript` and names the denied baseline, the varied allowed retry,
 * the denied recheck and the (nullable) entitled control by exchange id; the minted canaries are sealed host custody.
 * The untouched kernel's verdict is returned verbatim (no KIS codec yet). Data only.
 */
import type { AppStatedLimitsInput } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineIdSlotProjector<
  'app_stated_limits',
  AppStatedLimitsInput,
  RawFactExchangeInput,
  'baselineDeniedId' | 'variedAllowedId' | 'recheckDeniedId' | 'entitledControlId',
  'transcript'
>({
  family: 'app_stated_limits',
  ids: {
    baselineDeniedId: { kind: 'one', required: true },
    variedAllowedId: { kind: 'one', required: true },
    recheckDeniedId: { kind: 'one', required: true },
    entitledControlId: { kind: 'one', required: false, absent: 'null' },
  },
  transcript: 'transcript',
  sdkAliases: {
    before: 'baselineDeniedId',
    probe: 'variedAllowedId',
    after: 'recheckDeniedId',
    control: 'entitledControlId',
  },
  settle: (input, kernel) => ({ kind: 'direct', verdict: kernel.evaluateAppStatedLimits(input) }),
})
