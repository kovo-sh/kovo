/** The secrets of a run's accounts, for a text that leaves the host or is shown. */
import {
  getOrCreatePrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../boundary/custody/principal.ts'
import { personaSecrets, resolveRunPersonas } from '../boundary/custody/vault.ts'
import { tryResult, type Result } from '../core/fx/result.ts'
import type { NamedSecret } from '../redact.ts'
import type { Run, Store } from '../store.ts'

/** Only the kind of the error: its text may quote a credential that nothing here can recognize. */
export interface UnreadableRunSecrets {
  readonly errorName: string
}

/** Every password, cookie and token the run holds now. Ask again for each text: a scan gets new ones as it runs. */
export function currentRunSecrets(
  storage: Store,
  run: Run,
): Result<NamedSecret[], UnreadableRunSecrets> {
  return tryResult(
    () => {
      const personas = resolveRunPersonas(storage, run.projectId, run.approvedPersonaIds)
      const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: storage.directory })
      custody.registerPersonas(personas)
      return mergeRunSecretsWithCustody([], personaSecrets(personas), custody)
    },
    error => ({ errorName: error instanceof Error ? error.name : typeof error }),
  )
}
