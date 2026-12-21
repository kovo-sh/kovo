/**
 * One `kovo.personas` / `personas.json` entry projection (`layer: verify`): configured metadata, declared role rank,
 * custody, explore sendability, and the non-secret planted-row count (`plantedRowCountOf`: a count only, never a
 * marker plaintext, table or pk). Rendered by `sandboxPersonaViews` and the round's `loginAs` / pool-user views.
 */
import type { CodingProvePersonaInfo, SandboxPersonaView } from './prove-host-core.ts'
import { plantedRowCountOf } from './prove-planted-matrix.ts'
import { declaredPersonaRank } from './prove-persona-privilege.ts'
import { personaCustodyOf } from './support/boot-persona-custody.ts'

/** One persona's view over `roster` (the planted count's owner-exclusivity reads every persona). */
export const sandboxPersonaViewOf = (
  p: CodingProvePersonaInfo,
  exploreSendable: boolean,
  roster: Iterable<CodingProvePersonaInfo>,
): SandboxPersonaView => ({
  ...{ id: p.id, tenant: p.tenant, role: p.role, authenticated: p.authenticated },
  ...{ rank: declaredPersonaRank(p), label: p.label ?? null },
  ...{ custody: personaCustodyOf(p), exploreSendable: !p.authenticated || exploreSendable },
  plantedRowCount: plantedRowCountOf(roster, p),
})
