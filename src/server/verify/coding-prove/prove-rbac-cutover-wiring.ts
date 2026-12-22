/**
 * C62-W3 cutover wiring of `intra_tenant_rbac` settlement (`layer: verify`, selection + plumbing only; the untouched
 * kernel re-derives every invariant from the transcript it is handed).
 *
 *   - {@link mergeRbacWitnessTranscript}: ledger witnesses + the round's exchanges as ONE kernel transcript ordered by
 *     the host fact log's monotonic `seq` (`mergeTranscriptByFactLogSeq`); kernel `seq` = merged position. A witness the
 *     fact log recorded before the round's first hop gets its own pre-round span from the ledger's n14 dispatch order
 *     (`preRoundHostOrder`; round stamps shift past them), else it is unstamped (the kernel counts it in-window); an
 *     unsequenced hop or a seq collision fails the merge closed.
 *   - {@link resolveProbeLivePremise}: the live premise resolver over the round as it stands (re-run after an alive read),
 *     fed only the ledger witnesses that precede the probe in the same fact-log order (`witnessesBeforeProbe`).
 *   - {@link resolveRoundWireRoleDominance}: KU-2 `wire_role_dominance` arms of a write probe, proposed from the round's
 *     own complete transcript (`live-wire-role-dominance.ts`) when no ledger tier binds.
 *   - {@link probeMemberAlive}: the host-brokered `memberAlive` read (`ensureMemberAlive`) of the probe persona when the
 *     live premise resolver found no post-denial liveness read.
 *   - {@link controlExchangesFor}: the round's kernel control hops minus an H2 premise's own specificity control.
 *   - {@link markerReadbackFieldOf}: the field / DOM leaf the host-recorded afterRead carries the minted marker in
 *     (JSON key path, else the markup leaf path of the unified response-leaf projection); never script-supplied.
 */
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import type { IntraTenantRbacExchange, IntraTenantRolePremise } from '../../kernel/index.ts'
import { responseLeaves } from '../../kernel/support/response-leaves.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { findMarkerField } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  resolveLiveDynamicRolePremise,
  witnessesBeforeProbe,
  type DynamicPremiseOutcome,
  type LiveDynamicDenialWitness,
} from '../inline/live-dynamic-role-premises.ts'
import {
  resolveLiveWireRoleDominance,
  type WireRoleDominanceOutcome,
} from '../inline/live-wire-role-dominance.ts'
import { queryPairsOfPathAndQuery, toRbacExchange } from './prove-exchange-views.ts'
import type { ProveRoleWitnessPort, SameOriginTranscript } from './prove-host-ports.ts'
import {
  preRoundHostOrder,
  preRoundShift,
  type HostOrderFields,
  type WitnessDispatchOrder,
} from './prove-host-order.ts'
import {
  ensureMemberAlive,
  mergeTranscriptByFactLogSeq,
  type AliveProbeSend,
  type MemberAliveOutcome,
} from './prove-rbac-witness-plumbing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { tryParseJson } from './prove-sandbox-api.ts'

/** Host-brokered `memberAlive` seam (`budgetMs`: the round's remaining operator deadline at send time). */
export type RbacMemberAlivePort =
  | { readonly kind: 'bound'; readonly send: AliveProbeSend; readonly budgetMs: () => number }
  | { readonly kind: 'unavailable'; readonly reason: string }

const UNSTAMPED: HostOrderFields = Object.freeze({ sentOrder: null, doneOrder: null })

/** Configured persona facts an injected witness hop is attributed with (never credentials). */
interface RbacWitnessAttribution {
  readonly personaInfoOf: (persona: string) => {
    readonly tenant: string | null
    readonly role: string | null
  }
  readonly credentialFingerprintOf: (persona: string) => string | null
}

type RbacTranscriptMerge =
  | {
      readonly kind: 'merged'
      /** exchange id -> kernel `seq` (merged fact-log position) for every round + injected exchange. */
      readonly seqOf: ReadonlyMap<string, number>
      /** Injected witnesses the round does not already carry, as kernel exchanges. */
      readonly injected: readonly IntraTenantRbacExchange[]
      /** Witness hops the round already carried under the same fact-log id (kept as the round's own copy). */
      readonly inRound: number
      /** Shift of the round's host stamps past every pre-round witness span (`afterPreRound`). */
      readonly roundShift: number
    }
  | { readonly kind: 'unsequenced' | 'seq_collision'; readonly exchangeId: string }

/**
 * The kernel target of an injected witness in the round's own H0b view (`toRbacExchange`): bare pathname + `query`
 * record, or the lossless raw wire query in `path` (plus the last-value record) when a key repeats.
 */
function kernelTargetOf(pathAndQuery: string): Pick<IntraTenantRbacExchange, 'path' | 'query'> {
  const wire = pathAndQuery.split('#', 1)[0] ?? ''
  const pairs = queryPairsOfPathAndQuery(wire)
  if (pairs.length === 0) return { path: wire.split('?', 1)[0] ?? wire }
  const query = Object.fromEntries(pairs)
  const repeated = new Set(pairs.map(([k]) => k)).size !== pairs.length
  return { path: repeated ? wire : (wire.split('?', 1)[0] ?? wire), query }
}

type MergeItem = { readonly exchangeId: string; readonly inj: RecordedRequestExchange | null }

export function mergeRbacWitnessTranscript(
  injected: readonly RecordedRequestExchange[],
  round: readonly RecordedProveExchange[],
  factLogSeqOf: (exchangeId: string) => number | null,
  dispatchOrderOf: (exchange: RecordedRequestExchange) => WitnessDispatchOrder | null,
  who: RbacWitnessAttribution,
): RbacTranscriptMerge {
  const roundIds = new Set(round.map(e => e.exchangeId))
  const merged = mergeTranscriptByFactLogSeq<MergeItem>(
    injected.map(inj => ({ exchangeId: inj.exchangeId, inj })),
    round.map(e => ({ exchangeId: e.exchangeId, inj: null })),
    factLogSeqOf,
  )
  if (merged.kind === 'unsequenced') return merged
  if (merged.kind === 'seq_collision')
    return { kind: 'seq_collision', exchangeId: merged.exchangeIds.join(',') }
  let roundStart = Number.POSITIVE_INFINITY
  for (const id of roundIds) roundStart = Math.min(roundStart, factLogSeqOf(id) ?? roundStart)
  const seqOf = new Map<string, number>()
  const views: IntraTenantRbacExchange[] = []
  for (const [seq, item] of merged.transcript.entries()) {
    seqOf.set(item.exchangeId, seq)
    if (item.inj === null) continue
    const inj = item.inj
    const info = who.personaInfoOf(inj.persona ?? 'anonymous')
    views.push({
      exchangeId: inj.exchangeId,
      seq,
      origin: inj.origin,
      method: inj.method,
      ...kernelTargetOf(inj.pathAndQuery),
      ...(inj.requestHeaders ? { requestHeaders: inj.requestHeaders } : {}),
      ...(inj.requestBody !== undefined ? { requestBody: inj.requestBody } : {}),
      status: inj.status,
      ...(inj.responseHeaders ? { responseHeaders: inj.responseHeaders } : {}),
      ...(inj.responseBody !== undefined ? { responseBody: inj.responseBody } : {}),
      responseJson: inj.responseJson ?? tryParseJson(inj.responseBody),
      actorPersona: inj.persona ?? null,
      actorTenant: info.tenant,
      actorRole: info.role,
      credentialFingerprint: inj.persona ? who.credentialFingerprintOf(inj.persona) : null,
      // BH83: only a hop the fact log recorded before the round's first hop is stamped pre-round (its own ledger span).
      ...((factLogSeqOf(inj.exchangeId) ?? roundStart) < roundStart
        ? preRoundHostOrder(dispatchOrderOf(inj))
        : UNSTAMPED),
    })
  }
  const inRound = injected.filter(inj => roundIds.has(inj.exchangeId)).length
  return { kind: 'merged', seqOf, injected: views, inRound, roundShift: preRoundShift(views) }
}

/**
 * The kernel `controlExchanges` of a round: an H2 `same_handler_read_framing` premise's specificity control (and a
 * DJ-VIS `visibility_item_collection_parity` premise's specificity control and unfiltered member collection read) is
 * the probe principal's own 2xx (a premise leg), never a lower-role control whose 2xx vetoes the probe as a public
 * operation.
 */
export function controlExchangesFor<E extends { readonly exchangeId: string }>(
  premise: IntraTenantRolePremise | null,
  controls: readonly E[],
): readonly E[] {
  const legs =
    premise?.kind === 'same_handler_read_framing'
      ? [premise.specificityControlId]
      : premise?.kind === 'visibility_item_collection_parity'
        ? [premise.specificityControlId, premise.memberCollectionId]
        : []
  return legs.length === 0 ? controls : controls.filter(e => !legs.includes(e.exchangeId))
}

/**
 * The live dynamic premise of `probe` from the ledger `witnesses` before it in host fact-log order (the kernel
 * transcript's order), ranked relative to the probe persona (rank 0). `ledger` is the bound role-witness port's
 * complete same-origin transcript (DJ-SDR S2: every soft-200 proof vetoes over it).
 */
export function resolveProbeLivePremise(
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  ledger: {
    readonly witnesses: readonly LiveDynamicDenialWitness[]
    readonly sameOriginExchanges: (origin: string) => SameOriginTranscript
  },
  tenant: string,
  host: Pick<RbacWitnessAttribution, 'personaInfoOf'> & {
    readonly factLogSeqOf: (exchangeId: string) => number | null
  },
  outranks: (persona: string, than: string, tenant: string | null) => boolean,
): DynamicPremiseOutcome {
  const { personaInfoOf } = host
  const before = witnessesBeforeProbe(ledger.witnesses, probe.exchangeId, host.factLogSeqOf)
  return resolveLiveDynamicRolePremise({
    probe: toRbacExchange(probe),
    probeReq: decodeProbe(probe),
    allExchanges: exchanges.map(ex => toRbacExchange(ex)),
    witnesses: before,
    // Relative rank against the probe persona: 1 iff the privilege order says this persona outranks it.
    roleOf: p => {
      if (!p) return undefined
      const info = personaInfoOf(p)
      return {
        role: info.role,
        roleRank: outranks(p, probe.actorPersona, tenant) ? 1 : 0,
        tenant: info.tenant,
      }
    },
    probeRank: 0,
    tenant,
    sameOriginExchanges: ledger.sameOriginExchanges,
  })
}

const decodeProbe = (probe: RecordedProveExchange) =>
  decodeProtocolRequest({
    origin: probe.origin,
    method: probe.method,
    path: probe.path,
    query: probe.query,
    headers: probe.requestHeaders,
    body: probe.requestJson ?? probe.requestBody,
  })

/**
 * KU-2: the `wire_role_dominance` arms of `probe` proposed from the round's own exchanges (`not_write`: a read probe,
 * whose separating effect can never sit strictly below its own, so the premise never applies).
 */
export function resolveRoundWireRoleDominance(
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  tenant: string,
): WireRoleDominanceOutcome | { readonly kind: 'not_write' } {
  const probeReq = decodeProbe(probe)
  if (probeReq.isReadOperation) return { kind: 'not_write' }
  return resolveLiveWireRoleDominance({
    probe: toRbacExchange(probe),
    operationKey: probeReq.operationKey,
    round: exchanges.map(ex => toRbacExchange(ex)),
    tenant,
  })
}

/** One host-brokered `memberAlive` read of `credKey` on `origin` (nothing is sent without a bound seam + ledger). */
export async function probeMemberAlive(
  port: RbacMemberAlivePort,
  roleWitnessPort: ProveRoleWitnessPort,
  credKey: string,
  origin: string,
): Promise<MemberAliveOutcome | { readonly kind: 'seam_unavailable'; readonly reason: string }> {
  if (port.kind === 'unavailable') return { kind: 'seam_unavailable', reason: port.reason }
  return ensureMemberAlive({
    roleWitnessPort,
    credKey,
    origin,
    budget: { timeoutMs: port.budgetMs() },
    send: port.send,
  })
}

/** The afterRead field (JSON key) or DOM leaf path (markup) newly carrying `marker` vs beforeRead; null when none. */
export function markerReadbackFieldOf(
  afterRead: RecordedProveExchange,
  beforeRead: RecordedProveExchange | undefined,
  marker: string,
): string | null {
  const json = findMarkerField(afterRead.responseJson, beforeRead?.responseJson, marker)
  if (json) return json
  if (afterRead.responseJson !== undefined && afterRead.responseJson !== null) return null
  // Binary custody lets a marker exported inside a ZIP / XLSX / PDF download project as a text leaf.
  const leavesOf = (r: RecordedProveExchange) =>
    responseLeaves({ body: r.responseBody, json: undefined, binary: r.binaryCustody }, 'exact')
  const after = leavesOf(afterRead)
  if (after.kind !== 'markup') return null
  const before = beforeRead ? leavesOf(beforeRead) : null
  const prior = before?.kind === 'markup' ? before.leaves : null
  for (const [path, value] of after.leaves)
    if (value.includes(marker) && !(prior?.get(path) ?? '').includes(marker)) return path
  return null
}
