/**
 * Prove-host `missing_authentication` settlement (`layer: verify`, CWE-306): routes round-recorded fact-log entries to
 * the untouched `assessMissingAuthenticationDifferential` kernel evaluator. The control arm is the round's
 * role:'control' exchange (else the first authenticated 2xx), the probe its role:'probe' exchange (else the first
 * anonymous one); both are rebuilt solely from the host fact log. The round's host canary ledger (`state.canaries`
 * plaintexts, including `slug` / `uuid` formatted mints) is the kernel's `hostMints` attestation. KU-3: a rejected
 * credential-free accepted write (an opaque upload carries no canary the wire could witness) is re-judged on the host's
 * DB row-insert bracket (`prove-db-insert-bracket.ts`) when the lab DB is bound; an unarmed bracket keeps the
 * differential's own rejection. Never decides a verdict itself.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { causalMissRejection } from './prove-causal-veto.ts'
import { settleDbInsertBracket } from './prove-db-insert-bracket.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
  withObligationUnsat,
} from './prove-terminal-evidence.ts'
import { assessMissingAuthenticationDifferential } from '../../kernel/index.ts'

/** `missing_authentication` (CWE-306) -> `assessMissingAuthenticationDifferential` over round fact-log entries. */
export async function settleMissingAuthentication(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  switch (core.evidence.kind) {
    case 'recorded':
      break
    case 'unbound':
      return rejectedSettlement(
        pathTemplate,
        FACT_LOG_UNBOUND,
        `Oracle "missing_authentication" requires a bound host fact log (${core.evidence.reason}).`,
        FACT_LOG_UNBOUND,
      )
    default:
      return assertNever(core.evidence, 'ProveEvidenceBinding')
  }
  const { factLog, recordedIds } = core.evidence
  const recorded = state.exchanges.filter(e => recordedIds.has(e.exchangeId))
  if (recorded.length === 0) {
    return rejectedSettlement(
      pathTemplate,
      'evidence_not_in_fact_log',
      'Oracle "missing_authentication" requires recorded fact-log evidence.',
      'evidence_not_in_fact_log',
    )
  }
  const control =
    recorded.find(e => e.roleTag === 'control') ??
    recorded.find(e => e.actorPersona !== 'anonymous' && e.status >= 200 && e.status < 300)
  const probe =
    recorded.find(e => e.roleTag === 'probe') ??
    recorded.find(e => e.actorPersona === 'anonymous' && e.exchangeId !== control?.exchangeId)
  const armOverrides = new Map<string, ImpactStep['arm']>()
  if (control) armOverrides.set(control.exchangeId, 'control')
  if (probe) armOverrides.set(probe.exchangeId, 'probe')
  const roundIds = new Set(recorded.map(e => e.exchangeId))
  const entries = (factLog.toReceiptTranscript({ armOverrides }).entries ?? []).filter(e =>
    roundIds.has(e.exchangeId),
  )
  const res = assessMissingAuthenticationDifferential({
    entries,
    ...(control ? { controlId: control.exchangeId } : {}),
    ...(probe ? { probeId: probe.exchangeId } : {}),
    ...(probe ? { target: { method: probe.method, pathAndQuery: probe.pathAndQuery } } : {}),
    hostMints: state.canaries.map(c => c.plaintext),
  })
  const resolvedPath = probe ? normalizePathTemplate(probe.path) : pathTemplate
  if (!res.confirmed && probe !== undefined) {
    const insert = await settleDbInsertBracket(core, state, probe)
    if (insert.kind === 'unarmed')
      core.onCounter?.(`coding_prove.db_row_insert.unarmed.${insert.reason}`)
    if (insert.kind === 'settled') {
      const v = insert.verdict
      if (!v.ok) return causalMissRejection(resolvedPath, v)
      return confirmedSettlement(v.verdict, resolvedPath, v.verdict.reason, {
        oracle: 'missing_authentication',
        vulnClass: 'missing_authentication',
        causalFamily: v.family,
        plane: 'db_row_insert',
        exchangeIds: insert.exchangeIds,
      })
    }
  }
  if (!res.confirmed) {
    // W0C: a missing sibling guard relays the kernel's typed missing control (`sibling_guard`).
    return withObligationUnsat(
      rejectedSettlement(
        resolvedPath,
        machineCode('missing_authentication_rejected', res.rejectedBy),
        res.reason,
        'missing_authentication',
      ),
      res.obligationUnsat,
    )
  }
  return confirmedSettlement(res, resolvedPath, 'confirmed', {
    oracle: 'missing_authentication',
    vulnClass: 'missing_authentication',
    evidence: res.evidence,
    exchangeIds: recorded.map(e => e.exchangeId),
  })
}
