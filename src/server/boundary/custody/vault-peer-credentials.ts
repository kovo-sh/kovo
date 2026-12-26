/** The session credentials the other personas of a project hold, for telling a personal one from a shared key. */
import { join } from 'node:path'
import { kovoCredentialsDir } from '../../core/config/kovo-paths.ts'
import type { BoundaryStore } from '../../core/ports/boundary-storage.ts'
import { readSessionFileState } from './vault-credential-files.ts'
import { sessionPathOf } from './session-snapshot-store.ts'
import { heldHeaders } from './vault-header-custody.ts'

/**
 * The qualified header values stored for every login persona of `projectId` but `personaId`, read afresh. In memory
 * only: compared with, never sent, logged or written. An unreadable session file fails closed.
 */
export function peerHeaderCredentials(
  storage: BoundaryStore,
  projectId: string,
  personaId: string,
): ReadonlySet<string> {
  const values = new Set<string>()
  for (const row of storage.boundaryRows.listProjectPersonaRows(projectId)) {
    if (row.id === personaId || row.authKind !== 'login') continue
    const path = join(kovoCredentialsDir(storage.directory), row.credentialId)
    const state = readSessionFileState(sessionPathOf(path))
    if (state.kind !== 'held') continue
    for (const [, value] of [...heldHeaders(state.session).values()].flat()) values.add(value)
  }
  return values
}
