/**
 * R305-GRANT-01 prove-host run-wide grant threading (layer `verify`). The run fact log a prove host's recording transport
 * writes into is shared by every worker of the run, so sibling workers' explore + proof exchanges are recorded there too.
 * Every recorded exchange outside the settling round becomes a kernel `priorRunGrants` candidate, attributed through the
 * host's configured persona directory; the untouched kernel alone decides which entries are effective owner-tenant grants
 * (`priorRunGrantVeto`). The whole log at settlement time is passed (fail closed toward 0 FP): a sibling grant recorded
 * after the probe may still have raced ahead of it on the target. A two-round proof's round 1 is prior-run for round 2:
 * round 1 only confirmed because its own transcript held no effective owner grant, so it can never veto round 2.
 * Tenancy canary only: an intra-tenant RBAC proof's privileged role-mutation control IS an owner-tenant grant, so wiring
 * this into RBAC settlement would veto every multi-round RBAC proof (needs proof-scoped exclusion first).
 */
import type { TenancyCanaryExchange } from '../../kernel/index.ts'
import { buildRecordedExchangesFromFactLog } from '../adjudicator/transcript-adjudicator.ts'
import type { RecordedRequestExchange } from '../compiler/trace-proof-compiler-types.ts'
import { priorRunGrantCandidates } from '../inline/live-tenancy-prior-grants.ts'
import { queryRecordOf } from './prove-exchange-views.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'

export interface ProvePriorRunGrantPersonas {
  readonly personaInfoOf: (persona: string) => {
    readonly tenant: string | null
    readonly role: string | null
  }
  readonly credentialFingerprintOf: (persona: string) => string | null
}

function toPriorRunGrant(
  ex: RecordedRequestExchange,
  seq: number,
  dir: ProvePriorRunGrantPersonas,
): TenancyCanaryExchange {
  const url = new URL(ex.pathAndQuery, ex.origin)
  const persona = ex.persona ?? null
  const info = persona ? dir.personaInfoOf(persona) : { tenant: null, role: null }
  const requestBody = ex.requestJson !== undefined ? ex.requestJson : ex.requestBody
  return {
    exchangeId: ex.exchangeId,
    seq,
    origin: ex.origin,
    method: ex.method.toUpperCase(),
    path: url.pathname,
    query: queryRecordOf(url),
    ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
    ...(requestBody !== undefined ? { requestBody } : {}),
    status: ex.status,
    ...(ex.responseHeaders ? { responseHeaders: ex.responseHeaders } : {}),
    ...(ex.responseBody !== undefined ? { responseBody: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { responseJson: ex.responseJson } : {}),
    actorPersona: persona,
    actorTenant: info.tenant,
    actorRole: info.role,
    credentialFingerprint: persona ? dir.credentialFingerprintOf(persona) : null,
  }
}

/**
 * The kernel `priorRunGrants` for one settling prove round: every run fact-log exchange except the round's own (those
 * already ride the kernel transcript). An `unbound` evidence binding has no run log, hence no candidates.
 */
export function provePriorRunGrants(
  evidence: ProveEvidenceBinding,
  round: readonly { readonly exchangeId: string }[],
  dir: ProvePriorRunGrantPersonas,
): { readonly priorRunGrants: readonly TenancyCanaryExchange[] } {
  const factLog = evidenceFactLog(evidence)
  if (!factLog) return { priorRunGrants: [] }
  return priorRunGrantCandidates(buildRecordedExchangesFromFactLog(factLog), round, (ex, seq) =>
    toPriorRunGrant(ex, seq, dir),
  )
}
