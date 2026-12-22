/**
 * DJBLH W1-A1 `resource_scoped_rbac` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the
 * kernel's `ResourceScopedRbacInput` holds the round as one `transcript` and names the probe, the privileged control,
 * the anon denial and the post-denial liveness read by exchange id; the principals, resource claims, durable effect,
 * quiesce proof, prior grants and restriction premise are sealed host custody. The untouched kernel's verdict is
 * returned verbatim (no KIS codec yet). Data only.
 */
import type { ResourceScopedRbacInput } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineIdSlotProjector<
  'resource_scoped_rbac',
  ResourceScopedRbacInput,
  RawFactExchangeInput,
  'probeId' | 'privControlId' | 'anonDeniedId' | 'aliveAfterDenialId',
  'transcript'
>({
  family: 'resource_scoped_rbac',
  ids: {
    probeId: { kind: 'one', required: true },
    privControlId: { kind: 'one', required: true },
    anonDeniedId: { kind: 'one', required: true },
    aliveAfterDenialId: { kind: 'one', required: true },
  },
  transcript: 'transcript',
  sdkAliases: {
    probe: 'probeId',
    control: 'privControlId',
    anonControl: 'anonDeniedId',
    after: 'aliveAfterDenialId',
  },
  settle: (input, kernel) => ({
    kind: 'direct',
    verdict: kernel.evaluateResourceScopedRbac(input),
  }),
})
