/**
 * How a case document writes recorded wire text with the run's secrets left out: a body, a request target, a URL a header
 * names. Pure over the projected facts.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { redact, redactSignedUrlQueryParams, type NamedSecret } from '../../redact.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { redactKeepingCanaries } from '../replay/kis-wire-fidelity.ts'
import type { CaseBody, ReviewerFact } from './blindness.ts'

/**
 * A recorded body with the run's secrets redacted. Host-minted canaries stay verbatim (even under a credential-shaped
 * key), so a canary-bearing probe body is never projected as a bare `[redacted]` beside an empty control.
 */
export function redactedBodyOf(
  body: CaseBody,
  secrets: readonly NamedSecret[],
  canaries: readonly string[],
): CaseBody {
  switch (body.kind) {
    case 'none':
    case 'binary':
      return body
    case 'full':
    case 'cut':
      return { kind: body.kind, text: redactKeepingCanaries(body.text, canaries, secrets) }
    default:
      return assertNever(body, 'CaseBody')
  }
}

/**
 * The fact's request target: its path plus the recorded query (none when the query is empty). Pairs are
 * `encodeURIComponent`-encoded, the exact form `redact` registers as a secret variant, so a secret in a query value
 * redacts on the encoded target.
 */
export const requestTargetOf = (f: Pick<ReviewerFact, 'path' | 'query' | 'queryPairs'>): string => {
  const pairs = kisQueryPairsOf(f).map(
    ([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`,
  )
  return pairs.length === 0 ? f.path : `${f.path}?${pairs.join('&')}`
}

/**
 * A recorded header value, which may be the URL a redirect names: beside the secrets, every secret-named or signing query
 * parameter loses its value, since a redirect is where a sign-in or a signed download hands one over.
 */
export const redactedUrlOf = (value: string, secrets: readonly NamedSecret[]): string =>
  redactSignedUrlQueryParams(redact(value, secrets))
