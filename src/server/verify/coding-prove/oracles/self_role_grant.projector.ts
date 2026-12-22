/**
 * DJBLH W1-A0 `self_role_grant` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `SelfRoleGrantInput` names the exchanges it reads by string id over one `transcript`, so it settles through the
 * exchange-id builder; the refresh-chain custody, quiesce proof, premise, readback and vault handles are sealed host
 * custody. The untouched kernel's verdict is returned verbatim (no KIS codec captures this family yet). Data only.
 */
import type { SelfRoleGrantInput } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type IdKey =
  | 'superiorControlGId'
  | 'anonGateId'
  | 'deniedBeforeGId'
  | 'aliveBeforeId'
  | 'mutationId'
  | 'sessionBridgeIds'
  | 'grantedAfterGId'
  | 'aliveAfterId'

export const projector = defineIdSlotProjector<
  'self_role_grant',
  SelfRoleGrantInput,
  RawFactExchangeInput,
  IdKey,
  'transcript'
>({
  family: 'self_role_grant',
  ids: {
    superiorControlGId: { kind: 'one', required: true },
    anonGateId: { kind: 'one', required: true },
    deniedBeforeGId: { kind: 'one', required: true },
    aliveBeforeId: { kind: 'one', required: true },
    mutationId: { kind: 'one', required: true },
    sessionBridgeIds: { kind: 'many' },
    grantedAfterGId: { kind: 'one', required: true },
    aliveAfterId: { kind: 'one', required: true },
  },
  transcript: 'transcript',
  sdkAliases: {
    probe: 'mutationId',
    control: 'superiorControlGId',
    anonControl: 'anonGateId',
    before: 'deniedBeforeGId',
    after: 'grantedAfterGId',
  },
  settle: (input, kernel) => ({ kind: 'direct', verdict: kernel.evaluateSelfRoleGrant(input) }),
})
