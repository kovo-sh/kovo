/**
 * Prove-host `missing_authentication` settlement (`layer: verify`, CWE-306): routes round-recorded fact-log entries to
 * the untouched `assessMissingAuthenticationDifferential` kernel evaluator. The control arm is the round's
 * role:'control' exchange (else the first authenticated 2xx), the probe its role:'probe' exchange (else the first
 * anonymous one); both are rebuilt solely from the host fact log. The round's host canary ledger (`state.canaries`
 * plaintexts, including `slug` / `uuid` formatted mints) is the kernel's `hostMints` attestation. KU-3: a rejected
 * credential-free accepted write (an opaque upload carries no canary the wire could witness) is re-judged on the host's
 * DB row-insert bracket (`prove-db-insert-bracket.ts`) when the lab DB is bound; an unarmed bracket keeps the
 * differential's own rejection. Never decides a verdict itself.
 *
 * {@link prepareAnonymousCreate} is the host half: it seals the differential's input from the transcript the script
 * left, then arms the bracket, so the bracket's own sends never reach the differential. {@link settleAnonymousCreate}
 * judges both, synchronously.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { assessMissingAuthenticationDifferential } from '../../kernel/index.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import { assertNever } from '../../run-status.ts'
import type { ProjectorSettlementContext } from './oracle-module-contract.ts'
import { causalMissRejection } from './prove-causal-veto.ts'
import {
  armDbInsertBracket,
  judgeDbInsertBracket,
  type DbInsertBracketArming,
} from './prove-db-insert-bracket.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { inferPathTemplate, type RoundExecutionResult } from './prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
  withObligationUnsat,
} from './prove-terminal-evidence.ts'

type DifferentialInput = Parameters<typeof assessMissingAuthenticationDifferential>[0]

/** A round the host could not seal (already settled), or its sealed differential. */
type AnonymousCreateClaim =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | {
      readonly kind: 'sealed'
      readonly differential: DifferentialInput
      readonly probe: RecordedProveExchange | undefined
      readonly resolvedPath: string | undefined
      readonly exchangeIds: readonly string[]
    }

/** An anonymous-create round after host preparation: its claim, and the DB insert bracket of a refused differential. */
export type PreparedAnonymousCreate =
  | Extract<AnonymousCreateClaim, { readonly kind: 'settled' }>
  | (Extract<AnonymousCreateClaim, { readonly kind: 'sealed' }> & {
      readonly bracket: DbInsertBracketArming
    })

/** The round's control / probe arms as the kernel differential's input, over host fact-log entries only. */
function anonymousCreateClaimOf({
  core,
  state,
  input,
}: ProjectorSettlementContext): AnonymousCreateClaim {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const gap = (code: string, hint: string): AnonymousCreateClaim => ({
    kind: 'settled',
    result: rejectedSettlement(pathTemplate, code, hint, code),
  })
  switch (core.evidence.kind) {
    case 'recorded':
      break
    case 'unbound':
      return gap(
        FACT_LOG_UNBOUND,
        `Oracle "missing_authentication" requires a bound host fact log (${core.evidence.reason}).`,
      )
    default:
      return assertNever(core.evidence, 'ProveEvidenceBinding')
  }
  const { factLog, recordedIds } = core.evidence
  const recorded = state.exchanges.filter(e => recordedIds.has(e.exchangeId))
  if (recorded.length === 0)
    return gap(
      'evidence_not_in_fact_log',
      'Oracle "missing_authentication" requires recorded fact-log evidence.',
    )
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
  const differential: DifferentialInput = {
    entries,
    ...(control ? { controlId: control.exchangeId } : {}),
    ...(probe ? { probeId: probe.exchangeId } : {}),
    ...(probe ? { target: { method: probe.method, pathAndQuery: probe.pathAndQuery } } : {}),
    hostMints: state.canaries.map(c => c.plaintext),
  }
  return {
    ...{ kind: 'sealed', differential, probe },
    resolvedPath: probe ? normalizePathTemplate(probe.path) : pathTemplate,
    exchangeIds: recorded.map(e => e.exchangeId),
  }
}

/**
 * Host preparation: the sealed claim, then (only when the pure differential refuses its probe) the DB insert bracket.
 * That evaluation only plans the bracket; {@link settleAnonymousCreate}'s own is the round's verdict.
 */
export async function prepareAnonymousCreate(
  ctx: ProjectorSettlementContext,
): Promise<PreparedAnonymousCreate> {
  const claim = anonymousCreateClaimOf(ctx)
  if (claim.kind === 'settled') return claim
  const { core, state } = ctx
  const { differential, probe } = claim
  if (probe === undefined || assessMissingAuthenticationDifferential(differential).confirmed)
    return { ...claim, bracket: { kind: 'not_applicable', reason: 'db_insert_bracket_not_needed' } }
  const bracket = await armDbInsertBracket(core, state, probe)
  if (bracket.kind === 'unarmed')
    core.onCounter?.(`coding_prove.db_row_insert.unarmed.${bracket.reason}`)
  return { ...claim, bracket }
}

/** `missing_authentication` (CWE-306) -> `assessMissingAuthenticationDifferential`, else the armed insert bracket. */
export function settleAnonymousCreate(
  core: ProveHostCore,
  prepared: PreparedAnonymousCreate,
): RoundExecutionResult {
  if (prepared.kind === 'settled') return prepared.result
  const { differential, resolvedPath, exchangeIds, bracket } = prepared
  const res = assessMissingAuthenticationDifferential(differential)
  if (res.confirmed)
    return confirmedSettlement(res, resolvedPath, 'confirmed', {
      oracle: 'missing_authentication',
      vulnClass: 'missing_authentication',
      evidence: res.evidence,
      exchangeIds: [...exchangeIds],
    })
  if (bracket.kind === 'armed') {
    const v = judgeDbInsertBracket(core, bracket.request)
    if (!v.ok) return causalMissRejection(resolvedPath, v)
    return confirmedSettlement(v.verdict, resolvedPath, v.verdict.reason, {
      oracle: 'missing_authentication',
      vulnClass: 'missing_authentication',
      causalFamily: v.family,
      plane: 'db_row_insert',
      exchangeIds: bracket.exchangeIds,
    })
  }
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
