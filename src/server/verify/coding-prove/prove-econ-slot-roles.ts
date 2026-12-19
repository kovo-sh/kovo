/**
 * The `economic_conservation` readback slot roles (`layer: verify`), DERIVED from the kernel's exported `ECON_ROLES`
 * (the role fields `hydrateEconomic` reads) plus the `control<Role>` calibration pair its `quantity_conservation`
 * operand reads (`controlBaselineReadback` / `controlFinalReadback`), so the `kovo.bind` slot names, the v8 registry
 * rows and the kernel role fields never drift apart. A leaf module: the registry rows and the `kovo.bind` vocabulary
 * both import it (no registry <-> slot-vocabulary import cycle).
 */
import { ECON_ROLES } from '../../kernel/support/hydrate-3.ts'

/** A kernel `ECON_ROLES` readback role field (`baselineReadback` / `finalReadback`). */
type EconReadbackRole = (typeof ECON_ROLES)[number][0]
/** The control-window twin of an `ECON_ROLES` readback the kernel reads as `control<Role>` (`hydrate-5.ts`). */
export type EconControlReadbackRole = `control${Capitalize<EconReadbackRole>}`

const econControlRoleOf = (role: EconReadbackRole): EconControlReadbackRole =>
  `control${role.charAt(0).toUpperCase()}${role.slice(1)}` as EconControlReadbackRole

/** The kernel `ECON_ROLES` readback role fields, in kernel declaration order. */
export const ECON_READBACK_ROLES: readonly EconReadbackRole[] = ECON_ROLES.map(([role]) => role)
/** Their control-window calibration twins; settlement forwards them on the kernel's `control` arm. */
export const ECON_CONTROL_READBACK_ROLES: readonly EconControlReadbackRole[] =
  ECON_READBACK_ROLES.map(econControlRoleOf)
