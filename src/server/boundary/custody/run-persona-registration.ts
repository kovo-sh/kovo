/**
 * Registers a run's approved personas in its custody store once per persona state, for the scheduler's sign-in check.
 *
 * Resolving personas reads every credential file and rebuilds every redaction needle, and the scheduler asks on every
 * wake. The answer is kept with the custody store it was registered in, so it ends with that store, and it holds only
 * while everything the resolution reads is unchanged: the approval, the persona rows, the lab gateway and each
 * credential file.
 */
import { statSync } from 'node:fs'
import { join } from 'node:path'
import { kovoCredentialsDir } from '../../core/config/kovo-paths.ts'
import type { BoundaryRunRow, BoundaryStore } from '../../core/ports/boundary-storage.ts'
import { PERSONA_SIDECARS } from '../../core/ports/persona-sidecars.ts'
import { projectLabGateway } from './lab-gateway.ts'
import {
  getOrCreatePrincipalCustodyStore,
  getPrincipalCustodyStore,
  type PrincipalCustodyStore,
} from './principal.ts'
import { resolveRunPersonas } from './vault.ts'

interface Registration {
  readonly stamp: string
  readonly needsSignIn: boolean
}

const registrations = new WeakMap<PrincipalCustodyStore, Registration>()

const CREDENTIAL_FILE_SUFFIXES = ['', ...Object.values(PERSONA_SIDECARS).map(spec => spec.suffix)]

/** Identity, size and change times of one file; `ctime` also moves when only its permissions change. */
function fileStamp(path: string): string {
  const stat = statSync(path, { bigint: true, throwIfNoEntry: false })
  return stat ? [stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs].join(':') : 'absent'
}

/** Changes whenever a fresh {@link resolveRunPersonas} could return something else. Reads no credential content. */
function personaStateStamp(storage: BoundaryStore, run: BoundaryRunRow): string {
  const approved = new Set(run.approvedPersonaIds)
  const dir = kovoCredentialsDir(storage.directory)
  const personas = storage.boundaryRows
    .listProjectPersonaRows(run.projectId)
    .filter(row => approved.has(row.id))
    .map(row => ({
      row,
      files: CREDENTIAL_FILE_SUFFIXES.map(suffix =>
        fileStamp(join(dir, row.credentialId + suffix)),
      ),
    }))
  return JSON.stringify([
    run.scopeRevision,
    run.approvedPersonaIds,
    projectLabGateway(storage, run.projectId),
    personas,
  ])
}

/** Whether any approved persona signs in. Throws when one cannot be resolved; a failure is never kept. */
export function registerRunPersonas(storage: BoundaryStore, run: BoundaryRunRow): boolean {
  // Taken before the credentials are read: a write in between makes the next call resolve again.
  const stamp = personaStateStamp(storage, run)
  const known = getPrincipalCustodyStore(run.id)
  if (known) {
    const registration = registrations.get(known)
    if (registration?.stamp === stamp) return registration.needsSignIn
    registrations.delete(known)
  }
  const resolved = resolveRunPersonas(storage, run.projectId, run.approvedPersonaIds)
  const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: storage.directory })
  custody.registerPersonas(resolved)
  const needsSignIn = [...resolved.values()].some(persona => persona.authKind === 'login')
  registrations.set(custody, { stamp, needsSignIn })
  return needsSignIn
}
