/**
 * Fail-closed export redaction policy loader shared by Markdown and SARIF report exports.
 *
 * `zdr` is explicit per call; when the caller leaves it unset it resolves from `KOVO_ZDR_MODE` so every export
 * surface (RPC, CLI) agrees. The keyring merges persona vault secrets and private model keys: an EMPTY keyring is
 * legitimate, but one that failed to LOAD (e.g. an unreadable persona credential) throws `RedactionUnavailableError`
 * instead of exporting with fewer secrets.
 */
import { personaSecrets, resolveRunPersonas } from '../../boundary/custody/vault.ts'
import { loadKeyring, requireRedactionKeyring } from '../../core/result/stage-result.ts'
import { isZdrModeEnabled, type NamedSecret, type RedactionPolicy } from '../../redact.ts'
import { privateModelProfiles } from '../../runtime/llm/model-settings.ts'
import type { Store } from '../../store.ts'

export interface ExportRedactionPolicyInput {
  /** Caller-chosen ZDR mode; `undefined` means "use the process `KOVO_ZDR_MODE`". */
  readonly zdr: boolean | undefined
  readonly extraSecrets: readonly NamedSecret[]
  /** Export surface label for `RedactionUnavailableError` messages. */
  readonly context: string
}

export function loadExportRedactionPolicy(
  storage: Store,
  run: { readonly projectId: string; readonly approvedPersonaIds: readonly string[] },
  input: ExportRedactionPolicyInput,
): RedactionPolicy {
  const keyring = requireRedactionKeyring<NamedSecret>(
    [
      loadKeyring('persona_secrets', () =>
        personaSecrets(resolveRunPersonas(storage, run.projectId, run.approvedPersonaIds)),
      ),
      loadKeyring('model_keys', () =>
        privateModelProfiles(storage)
          .filter(profile => Boolean(profile.key))
          .map(profile => ({ value: profile.key, placeholder: '[redacted:model-key]' })),
      ),
    ],
    input.context,
  )
  return {
    zdr: input.zdr ?? isZdrModeEnabled(),
    secrets: [...input.extraSecrets, ...keyring],
  }
}
