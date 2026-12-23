/**
 * `economic_conservation` universal candidate (kernel v8 family; auto-discovered, `oracle-module-contract.ts`
 * `UniversalRoleSlots`): a bare `kovo-run --prove` round settles it through its declared terminal path when its ONE
 * `kovo.prove({ twins: 'race' })` call ran a host-attested `kovo.sync` burst twin beside its serial twin and its arms
 * carry no `mutationCanary` effect witness (that canary race is `protocol_state`'s `mixed_op_race`). The terminal
 * settlement hands such a round to the live conservation producer (`prove-conservation-producer.ts`), which reads the
 * host twin custody directly; a twins call marks no single-probe arms, so `roleSlots` never retags it.
 */
import type { RouteCanSettle, UniversalRoleSlots } from '../oracle-module-contract.ts'
import type { ECON_CONTROL_READBACK_ROLES, ECON_READBACK_ROLES } from '../prove-econ-slot-roles.ts'
import { minted, unwitnessed } from '../prove-sealed-round-facts.ts'

type ReadbackRole = (typeof ECON_READBACK_ROLES)[number]
type ControlRole = (typeof ECON_CONTROL_READBACK_ROLES)[number]

/**
 * Marked arm -> the family's kernel readback role fields (the bound-readback window of `ECON_ROLES`), type-checked
 * against the kernel-derived slot roles with no runtime import (a candidate's closure stays the route-row closure).
 */
export const roleSlots: UniversalRoleSlots = {
  setup: 'baselineReadback',
  control: 'controlBaselineReadback',
  probe: 'finalReadback',
} satisfies { setup: ReadbackRole; control: ControlRole; probe: ReadbackRole }

export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) && f.twinKind === 'race' && f.burstReleases > 0 && !minted(f, 'mutationCanary')
