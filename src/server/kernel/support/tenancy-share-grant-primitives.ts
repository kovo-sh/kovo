/**
 * k2 share / grant primitives (pure, moved verbatim from `oracles/tenancy-control-audience.ts`): the denied-control
 * listing audience witness. Zero imports from `kernel/oracles/**`: the oracle injects its sealed request-body equality
 * and re-exports the original signature until the c111 cutover.
 */
import { isNotFoundOutcome } from '../fact-graph/predicates.ts'
import { stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  credentialHeaderEntries,
  nonCredHeadersMatch,
  repeatsHeaderName,
} from './request-credentials.ts'
import type { TenancyCanaryExchange } from './tenancy-types.ts'
import { normStr } from './tenant-identity.ts'
import { foldStatus } from './typed-outcome.ts'

const credOf = (f: FactExchange): string => stableJson(credentialHeaderEntries(f))
/**
 * B10a collection audience witness: an authenticated stranger (own credential, persona distinct from the prober and the
 * owner) got `403` / not-found on the probe's exact request plane (non-credential headers + body). A 401 only shows a
 * login gate, and a tenant-context header / body drift shows a context denial, never a scoped listing. A raw control,
 * probe or anchor record that repeats a case-folded request header name never scopes (QA 6bade8aad: first-wins servers).
 * `sameBody`: the caller's sealed canonical request-body equality (C60), read last.
 */
export function scopesAudience(
  c: TenancyCanaryExchange,
  cf: FactExchange,
  pf: FactExchange,
  probe: TenancyCanaryExchange,
  anchor: TenancyCanaryExchange,
  af: FactExchange | undefined,
  sameBody: (cf: FactExchange, pf: FactExchange) => boolean,
): boolean {
  const cp = normStr(c.actorPersona),
    cred = credOf(cf)
  return (
    !!af &&
    ![c, probe, anchor].some(repeatsHeaderName) &&
    cred !== '[]' &&
    cred !== credOf(pf) &&
    cred !== credOf(af) &&
    cp !== normStr(probe.actorPersona) &&
    cp !== normStr(anchor.actorPersona) &&
    (foldStatus(cf.status).kind === 'forbidden' || isNotFoundOutcome(cf)) &&
    nonCredHeadersMatch(cf, pf) &&
    sameBody(cf, pf)
  )
}
