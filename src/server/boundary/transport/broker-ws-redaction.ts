/**
 * WS redaction secret set: the exact HTTP projection / recording union (`broker-exchange-projection.ts`,
 * `broker-load-audit.ts`). Persona + grant + request secrets plus run-registered secrets (jar cookie / CSRF
 * slots, adopted or re-minted persona tokens, jwt original/mutated values) bound via `redactedSecretsByRun`.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import { type NamedSecret, redactHeaders } from '../../redact.ts'
import { personaSecrets } from '../custody/vault.ts'
import type { LowerCaseHeaders } from '../egress/wire-header-value.ts'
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

declare const redactedWsHeadersBrand: unique symbol

/**
 * A recorded upgrade header section: lower-cased, ceiling-bounded and redacted. Minted only by {@link redactWsHeaders} and
 * {@link maskWsHeaders},
 * so the pre-redaction wire section (or a caller's planned headers) cannot be recorded as a WebSocket result.
 */
export type RedactedWsHeaders = NonNullable<HeaderBag> & {
  readonly [redactedWsHeadersBrand]: true
}

export const redactWsHeaders = (
  headers: Readonly<LowerCaseHeaders>,
  secrets: readonly NamedSecret[],
): RedactedWsHeaders => redactHeaders(headers, secrets) as RedactedWsHeaders

/** The same section with `mask` over every value: what was redacted stays so. */
export const maskWsHeaders = (
  headers: RedactedWsHeaders,
  mask: (value: string) => string,
): RedactedWsHeaders =>
  Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, mask(v)])) as RedactedWsHeaders
