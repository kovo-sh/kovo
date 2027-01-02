/**
 * Prove-host `missing_authentication` settlement (`layer: verify`, CWE-306): routes round-recorded fact-log entries to
 * the untouched `assessMissingAuthenticationDifferential` kernel evaluator. The arms are the round's role:'control' /
 * role:'probe' exchanges, else {@link armsOf} the served sends; both are rebuilt solely from the host fact log.
 * The round's host canary ledger (`state.canaries` plaintexts, including `slug` / `uuid` formatted mints) is the kernel's `hostMints` attestation. KU-3: a rejected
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
import { pathOf } from '../../kernel/support/missing-authentication-anon-carriers.ts'
import type { ImpactStep } from '../../kernel/ir/oracle-invariants-types.ts'
import { assertNever } from '../../run-status.ts'
import type { ProjectorSettlementContext } from './oracle-module-contract.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { causalMissRejection } from './causal/producer-kit.ts'
import {
  armDbInsertBracket,
  captureUnguardedInsertReads,
  judgeDbInsertBracket,
  type DbInsertBracketArming,
} from './prove-db-insert-bracket.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import { brokerVisitorReads, memberReadsOf } from './prove-missing-auth-witness.ts'
import {
  AMBIGUOUS_PROBE_SLOT_COUNTER,
  ambiguousProbeTagRejection,
  probeSlotOf,
  type ProbeSlot,
} from './prove-probe-tag.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf } from './prove-request-targets.ts'
import { sealRoundEnvelope } from './prove-round-envelope.ts'
import { inferPathTemplate, type RoundExecutionResult } from './prove-round-state.ts'
import { confirmedSettlement, machineCode, withObligationUnsat } from './settlement-result.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { proveOperationKeyOf } from './support/prove-exchange-custody-leaves.ts'
import { isServedOrPrg, mayHaveLandedWrite } from './support/wire-reading.ts'

type DifferentialInput = Parameters<typeof assessMissingAuthenticationDifferential>[0]

/** A round the host could not seal (already settled), or its sealed differential. */
type AnonymousCreateClaim =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | {
      readonly kind: 'sealed'
      readonly differential: DifferentialInput
      readonly control: RecordedProveExchange | undefined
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

const isServedWrite = (e: RecordedProveExchange): boolean =>
  isServedOrPrg(e) && !decodedRequestOf(e).isReadOperation

/** A write the DB insert bracket can still judge: its `2xx` body may read as an error envelope beside a landed row. */
const isPossiblyLandedWrite = (e: RecordedProveExchange): boolean =>
  mayHaveLandedWrite(e) && !decodedRequestOf(e).isReadOperation

/** One origin, exact route and decoded operation (the kernel's `operation_mismatch` rule). */
const sameOperation = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.origin === b.origin &&
  pathOf(a.pathAndQuery) === pathOf(b.pathAndQuery) &&
  proveOperationKeyOf(a) === proveOperationKeyOf(b)

/**
 * The round's arms: a role tag always wins (several `probe` tags already rejected the round). Untagged, the probe is
 * the first anonymous served write (else the first that may have landed, else the first anonymous send, so a denial is
 * judged as one), and the control the authenticated served send of the probe's own operation (else the first
 * authenticated served write, which the kernel names `operation_mismatch`).
 */
function armsOf(
  recorded: readonly RecordedProveExchange[],
  slot: Exclude<ProbeSlot<RecordedProveExchange>, { readonly kind: 'ambiguous' }>,
): {
  readonly control: RecordedProveExchange | undefined
  readonly probe: RecordedProveExchange | undefined
} {
  const tagged = recorded.find(e => e.roleTag === 'control')
  const anon = recorded.filter(e => e.actorPersona === ANONYMOUS_PERSONA && e !== tagged)
  const probe =
    slot.kind === 'one'
      ? slot.probe
      : (anon.find(isServedWrite) ?? anon.find(isPossiblyLandedWrite) ?? anon[0])
  if (tagged !== undefined) return { control: tagged, probe }
  const authed = recorded.filter(
    e => e.actorPersona !== ANONYMOUS_PERSONA && e !== probe && isServedOrPrg(e),
  )
  const twin = probe && authed.find(e => sameOperation(e, probe))
  return { control: twin ?? authed.find(isServedWrite), probe }
}

/**
 * The round's control / probe arms as the kernel differential's input, over host fact-log entries only. `runReads`: reads
 * of the run outside the round that showed a member the control's object.
 */
function anonymousCreateClaimOf(
  { core, state, input }: ProjectorSettlementContext,
  runReads: readonly string[] = [],
): AnonymousCreateClaim {
  const pathTemplate = inferPathTemplate(input, state)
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
  const round = sealRoundEnvelope(core, state)
  const recorded = round.exchanges.filter(e => recordedIds.has(e.exchangeId))
  if (recorded.length === 0)
    return gap(
      'evidence_not_in_fact_log',
      'Oracle "missing_authentication" requires recorded fact-log evidence.',
    )
  const slot = probeSlotOf(recorded)
  if (slot.kind === 'ambiguous') {
    core.onCounter?.(AMBIGUOUS_PROBE_SLOT_COUNTER)
    return { kind: 'settled', result: ambiguousProbeTagRejection(slot.tag, pathTemplate) }
  }
  const { control, probe } = armsOf(recorded, slot)
  const armOverrides = new Map<string, ImpactStep['arm']>()
  if (control) armOverrides.set(control.exchangeId, 'control')
  if (probe) armOverrides.set(probe.exchangeId, 'probe')
  const roundIds = new Set([...recorded.map(e => e.exchangeId), ...runReads])
  const entries = (factLog.toReceiptTranscript({ armOverrides }).entries ?? []).filter(e =>
    roundIds.has(e.exchangeId),
  )
  const differential: DifferentialInput = {
    entries,
    ...(control ? { controlId: control.exchangeId } : {}),
    ...(probe ? { probeId: probe.exchangeId } : {}),
    ...(probe ? { target: { method: probe.method, pathAndQuery: probe.pathAndQuery } } : {}),
    hostMints: round.canaries.map(c => c.plaintext),
  }
  return {
    ...{ kind: 'sealed', differential, control, probe },
    resolvedPath: probe ? normalizePathTemplate(probe.path) : pathTemplate,
    exchangeIds: recorded.map(e => e.exchangeId),
  }
}

/**
 * The sealed claim once the host read the control's object signed out. The kernel names that object only when every other
 * rule holds, so a round it refuses anyway sends nothing.
 */
async function withVisitorReads(
  ctx: ProjectorSettlementContext,
  claim: Extract<AnonymousCreateClaim, { readonly kind: 'sealed' }>,
): Promise<AnonymousCreateClaim> {
  const { control, differential } = claim
  const object = assessMissingAuthenticationDifferential(differential).createdObject
  const { evidence } = ctx.core
  if (object === undefined || control === undefined || evidence.kind !== 'recorded') return claim
  const { factLog } = evidence
  const run = factLog.toReceiptTranscript().entries ?? []
  const shown = memberReadsOf(factLog, run, control.exchangeId, object)
  await brokerVisitorReads(ctx.core, ctx.state, control, object, shown)
  return anonymousCreateClaimOf(
    ctx,
    shown.map(e => e.exchangeId),
  )
}

/**
 * Host preparation: the sealed claim, the control's object read signed out, then (only when the pure differential refuses its probe) the DB insert bracket.
 * That evaluation only plans the bracket; {@link settleAnonymousCreate}'s own is the round's verdict.
 */
export async function prepareAnonymousCreate(
  ctx: ProjectorSettlementContext,
): Promise<PreparedAnonymousCreate> {
  const first = anonymousCreateClaimOf(ctx)
  const claim = first.kind === 'settled' ? first : await withVisitorReads(ctx, first)
  if (claim.kind === 'settled') return claim
  const { core, state } = ctx
  const { differential, probe } = claim
  const judged = assessMissingAuthenticationDifferential(differential)
  // A row shows that the create landed, never that visitors may not read it: no bracket answers these two.
  const isVisitorReadOpen =
    judged.rejectedBy === 'visitor_read_unanswered' ||
    judged.evidence.anonReadEntitledExchangeId !== undefined
  if (probe === undefined || judged.confirmed || isVisitorReadOpen)
    return { ...claim, bracket: { kind: 'not_applicable', reason: 'db_insert_bracket_not_needed' } }
  const bracket = await armDbInsertBracket(core, state, probe)
  if (bracket.kind === 'unarmed' || bracket.kind === 'no_sibling_guard')
    core.onCounter?.(`coding_prove.db_row_insert.unarmed.${bracket.reason}`)
  return { ...claim, bracket }
}

/** `missing_authentication` (CWE-306) -> `assessMissingAuthenticationDifferential`, else the armed insert bracket. */
export function settleAnonymousCreate(
  core: ProveHostCore,
  prepared: PreparedAnonymousCreate,
): RoundExecutionResult {
  if (prepared.kind === 'settled') return prepared.result
  const { differential, probe, resolvedPath, exchangeIds, bracket } = prepared
  const res = assessMissingAuthenticationDifferential(differential)
  if (res.confirmed && probe !== undefined)
    return confirmedSettlement(res, resolvedPath, 'confirmed', {
      oracle: 'missing_authentication',
      vulnClass: 'missing_authentication',
      evidence: res.evidence,
      decidingExchangeId: probe.exchangeId,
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
      // The host's own replay of the anonymous write inside the bracket, never a readback after it.
      decidingExchangeId: bracket.request.probe,
      exchangeIds: bracket.exchangeIds,
    })
  }
  // Sealed for policy review alone: the request cites no guard, so the round keeps the differential's own verdict.
  const isUnguarded = bracket.kind === 'no_sibling_guard'
  if (isUnguarded) captureUnguardedInsertReads(core, bracket.request)
  const hint = isUnguarded
    ? `${res.reason} ${bracket.reason}: the host replayed this write between database reads, but the round holds no ` +
      'same-method write to a direct sibling route that was refused without credentials.'
    : res.reason
  // W0C: a missing sibling guard relays the kernel's typed missing control (`sibling_guard`).
  return withObligationUnsat(
    rejectedSettlement(
      resolvedPath,
      machineCode('missing_authentication_rejected', res.rejectedBy),
      hint,
      'missing_authentication',
    ),
    res.obligationUnsat,
  )
}
