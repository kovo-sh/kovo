/**
 * WS redaction secret set: the exact HTTP projection / recording union (`broker-exchange-projection.ts`,
 * `broker-recording.ts`). Persona + grant + request secrets plus run-registered secrets (jar cookie / CSRF
 * slots, adopted or re-minted persona tokens, jwt original/mutated values) bound via `redactedSecretsByRun`.
 */
import type { NamedSecret } from '../../redact.ts'
import { personaSecrets } from '../custody/vault.ts'
import type { Grant } from './broker.ts'

export function wsRedactionSecrets(
  grant: Grant,
  requestSecrets: readonly NamedSecret[] | undefined,
  registered: readonly NamedSecret[],
): NamedSecret[] {
  return [
    ...(grant.personas ? personaSecrets(grant.personas) : []),
    ...(grant.secrets ?? []),
    ...(requestSecrets ?? []),
    ...registered,
  ]
}
