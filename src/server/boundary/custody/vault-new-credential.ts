/** A new credential whose files are written before the row that names them. */
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { kovoCredentialsDir } from '../../core/config/kovo-paths.ts'
import type { BoundaryStore } from '../../core/ports/boundary-storage.ts'
import type { FileToRemove } from '../../core/ports/files-to-remove.ts'

interface NewCredential {
  readonly credentialId: string
  readonly path: string
  /** In the transaction that stores the row: from its commit on, the files stay. */
  keep(): void
}

export const credentialFilesAt = (path: string): readonly FileToRemove[] => [
  { kind: 'credential', path },
]

/**
 * Runs `work` with a credential that is on the list of files to remove from before its first byte until `keep()` is committed. So
 * when `work` fails its files go, and when Kovo is killed the next start removes them.
 */
export function withNewCredential<T>(
  { directory, session: { filesToRemove } }: BoundaryStore,
  work: (fresh: NewCredential) => T,
): T {
  const credentialId = 'persona-' + randomUUID()
  const path = join(kovoCredentialsDir(directory), credentialId)
  const files = credentialFilesAt(path)
  filesToRemove.add(files, { durable: true })
  try {
    return work({ credentialId, path, keep: () => filesToRemove.keep(files) })
  } finally {
    filesToRemove.remove(files)
  }
}
