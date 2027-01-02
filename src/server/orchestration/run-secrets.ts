/** The secrets of a run's accounts, for a text that leaves the host or is shown. */
import {
  getOrCreatePrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../boundary/custody/principal.ts'
import { personaSecrets, resolveRunPersonas } from '../boundary/custody/vault.ts'
import { isErr, tryResult, unwrapOrThrow, type Result } from '../core/fx/result.ts'
import { clipHidden, hiddenText, hideSecrets, type HiddenText } from '../core/redact/hidden-text.ts'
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

/** Hides what the run holds when a text comes, not when this was made. Throws when the secrets cannot be read. */
export const hideRunSecrets =
  (storage: Store, run: Run) =>
  (text: string): HiddenText =>
    hideSecrets(
      text,
      unwrapOrThrow(
        currentRunSecrets(storage, run),
        ({ errorName }) => new Error(`The secrets of the run could not be read (${errorName}).`),
      ),
    )

/**
 * Why a part of the run failed: the first `max` characters, without the run's secrets. Withheld whole when those cannot be
 * read, as the error may quote one.
 */
export function shownRunError(storage: Store, run: Run, error: unknown, max: number): HiddenText {
  const secrets = currentRunSecrets(storage, run)
  if (isErr(secrets)) {
    const why = hiddenText`because the run's persona credentials could not be read to redact it`
    return hiddenText`the error is withheld, ${why}. Check the personas' saved credentials.`
  }
  const words = error instanceof Error ? error.message : String(error)
  return clipHidden(hideSecrets(words, secrets.value), max)
}
