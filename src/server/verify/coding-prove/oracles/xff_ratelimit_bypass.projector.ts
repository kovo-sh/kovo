/**
 * DJBLH W1-A1 `xff_ratelimit_bypass` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the
 * kernel's `XffRateLimitBypassInput` is a baseline burst, the spoofed request, its follow-up and the post-spoof
 * control, each a host-witnessed exchange (sealed by its host witness, never a worker-chosen id), so every field is
 * sealed host custody. Settled by the untouched kernel and returned verbatim (no KIS codec yet). Data only.
 */
import type { XffRateLimitBypassInput } from '../../../kernel/index.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<'xff_ratelimit_bypass', XffRateLimitBypassInput>({
  family: 'xff_ratelimit_bypass',
  inputs: {
    baseline: 'required',
    spoofed: 'required',
    spoofedFollowUp: 'required',
    postSpoofControl: 'required',
  },
  pointers: {},
  sdkAliases: {},
  settle: (input, kernel) => ({
    kind: 'direct',
    verdict: kernel.evaluateXffRateLimitBypass(input),
  }),
})
