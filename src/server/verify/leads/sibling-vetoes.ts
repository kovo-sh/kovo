/**
 * What a refuted literal says about a SIBLING claim on the same probe exchange. Each family's registry states its own
 * (`TENANCY_SIBLING_VETOES`, `RBAC_SIBLING_VETOES`), typed over its `refuted` table: a code that names an attempt defect
 * is listed nowhere.
 */
import { bareKernelRejectCode } from './reject-lattice.ts'
import { RBAC_SIBLING_VETOES } from './reject-codes/rbac.ts'
import { TENANCY_SIBLING_VETOES } from './reject-codes/tenancy.ts'
import type { SiblingVetoKind } from './reject-codes/types.ts'

const SIBLING_VETOES: ReadonlyMap<string, SiblingVetoKind> = new Map(
  Object.entries({ ...TENANCY_SIBLING_VETOES, ...RBAC_SIBLING_VETOES }),
)

/** The veto a sibling's reject code states (`null`: it speaks for its own claim alone). */
export const siblingVetoKindOf = (code: string | undefined): SiblingVetoKind | null =>
  code === undefined ? null : (SIBLING_VETOES.get(bareKernelRejectCode(code)) ?? null)
