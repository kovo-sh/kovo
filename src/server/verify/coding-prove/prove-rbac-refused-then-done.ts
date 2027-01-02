/**
 * SAME-TENANT-R2 "refused, then done anyway" settlement of an `intra_tenant_rbac` round (`layer: verify`, selection
 * only; the untouched `same_tenant_refused_then_done` kernel judges every condition).
 *
 * Two entries share one settlement:
 *  - the round's tagged probe is itself refused by the target (`settleRefusedThenDone(probe)`);
 *  - DET-REPLAYS a: the tenant-wide RBAC kernel found no role restriction premise for a tagged probe that the target
 *    allowed, yet the SAME persona's canary-bearing write was host-witnessed refused in the round
 *    (`refusedBesideProbe`). That wire refusal is itself the restriction premise, so the round routes through the
 *    refused-then-done kernel instead of ending as `missing_role_restriction_premise`.
 * A bodyless refused `DELETE` carries no canary: its effect is the object it addressed gone (`removal_readback`), read by
 * the tenant peer that created it and an older sibling before the refusal (`removalArmsOf`).
 * The host only selects ids (the refusal, its first identical re-send, the tagged `afterRead`), stamps host order and
 * attests the transcript complete once broker origin quiescence holds over the window (no bound run log, or a sibling
 * write, fails closed before the kernel).
 */
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import type { FactExchange } from '../../kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../../kernel/support/shared-authz-bedrock.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import type { BoundKernel, RefusedThenDoneEffect } from '../../kernel/index.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import { quiesceWindowReject, type ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { authzRoundFacts, type ProofRoundEnvelope } from './prove-round-envelope.ts'
import { machineCode } from './prove-terminal-evidence.ts'
import type { ConfirmedRoundReceipt } from './settlement-result.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

/** The settlement deps a refused-then-done verdict needs (the RBAC settlement deps satisfy it structurally). */
export interface RbacRefusedThenDoneDeps {
  readonly kernel: BoundKernel
  readonly onCounter: (name: string, delta?: number) => void
  readonly originQuiesce: (
    window: readonly RecordedProveExchange[],
    mode: 'read' | 'write',
  ) => ProveQuiesceWindow
  /**
   * Seals the round afresh for one judgment (never kept: the run log may refute a hop's custody at any time).
   */
  readonly sealEnvelope: (onCounter: (name: string, delta?: number) => void) => ProofRoundEnvelope
  /** The persona each round persona is a session of (`selfGrantLineageOf`): a second vault login is its own persona. */
  readonly lineageOf: (persona: string) => string
}

/**
 * The host exchanges a rejected attempt was judged over: `kernel_verdict` = the untouched kernel rejected it,
 * `origin_quiesce` = the run fact log could not attest the window complete (never filed with the kernel).
 */
interface RefusedThenDoneWitness {
  readonly kind: 'kernel_verdict' | 'origin_quiesce'
  readonly deniedId: string
  readonly replayId: string
  readonly readbackId: string
}

/** One refused-then-done attempt: no choreography in the round, a host / kernel reject code, or the kernel's confirm. */
export type RbacRefusedThenDone =
  | { readonly kind: 'no_choreography' }
  | {
      readonly kind: 'rejected'
      readonly code: string
      /** The refusal, replay and readback the attempt was judged over (the reroute hint cites them). */
      readonly witness: RefusedThenDoneWitness
    }
  | {
      readonly kind: 'confirmed'
      /** The kernel verdict's own `confirmed` (never a host-minted literal). */
      readonly confirmed: true
      /** The judged refusal's own route (the kernel evidence's operation), never the probe that routed here. */
      readonly pathTemplate: string
      readonly reasonCode: string
      readonly receipt: ConfirmedRoundReceipt
    }

const NO_CHOREOGRAPHY: RbacRefusedThenDone = Object.freeze({ kind: 'no_choreography' })
const COUNTER = 'coding_prove.rbac.refused_then_done'

/**
 * The kernel's own fact view of `e` when it reads as a refusal (HTTP 401 / 403 or a typed structured denial, never a
 * semantic success), else null.
 */
export function refusalFactOf(e: RecordedProveExchange): FactExchange | null {
  const view = toRbacExchange(e)
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  if (!fact || !isAuthDenied(fact) || (fact.semanticOutcome === 'ok' && !fact.hasTypedDenialError))
    return null
  return fact
}

/** Hint suffix of a non-confirming attempt (`''` when the round held no choreography). */
export const refusedThenDoneNote = (r: RbacRefusedThenDone): string =>
  r.kind === 'rejected' ? ` refused_then_done=${r.code}` : ''

/** A premise-gap reroute's hint suffix: the reject code plus the refusal / replay / readback it was judged over. */
export const refusedRerouteNote = (r: RbacRefusedThenDone): string =>
  r.kind === 'rejected'
    ? `${refusedThenDoneNote(r)} refused_then_done_arms=${r.witness.deniedId},${r.witness.replayId},${r.witness.readbackId}`
    : ''

/** Host shortlist of an identical re-send of `d` by its own persona (the kernel re-judges full identity). */
const resends = (d: RecordedProveExchange, e: RecordedProveExchange): boolean =>
  e.exchangeId !== d.exchangeId &&
  e.seq > d.seq &&
  e.actorPersona === d.actorPersona &&
  e.origin === d.origin &&
  e.method.toUpperCase() === d.method.toUpperCase() &&
  e.pathAndQuery === d.pathAndQuery &&
  e.requestBody === d.requestBody

type RemovalEffect = Extract<RefusedThenDoneEffect, { readonly kind: 'removal_readback' }>

/** One refusal's effect and the exchanges it cites, in send order (the kernel re-judges every one of them). */
interface EffectArms {
  readonly effect: RefusedThenDoneEffect
  readonly end: RecordedProveExchange
  /** Every hop from the first the effect rests on to its last: the span the run log must attest as quiet. */
  readonly window: readonly RecordedProveExchange[]
}

const isRead = (e: RecordedProveExchange): boolean => e.method.toUpperCase() === 'GET'
const served = (e: RecordedProveExchange): boolean => e.status >= 200 && e.status < 300

/**
 * Host shortlist of a read of another object in `a`'s collection: one path segment replaced, same query. A listing or a
 * page elsewhere that happens to show the sibling is none (the kernel re-judges the address).
 */
function readsSiblingOf(a: RecordedProveExchange, b: RecordedProveExchange): boolean {
  const [x, y] = [a, b].map(e => e.path.split('/').filter(Boolean)) as [string[], string[]]
  const query = (e: RecordedProveExchange): string => e.pathAndQuery.slice(e.path.length)
  return (
    x.length === y.length && x.filter((s, n) => s !== y[n]).length === 1 && query(a) === query(b)
  )
}

/**
 * The removal choreography around a refused `DELETE` `d` and its re-send `replay`: a peer's last two served reads of `d`'s
 * own address before it, that peer's next read of it after the replay, the creations of the object and of an older sibling
 * (each naming its own round-minted canary), and the peer's last read of the sibling at its own address
 * (`readsSiblingOf`). `null`: the round holds none.
 */
function removalArmsOf(
  exchanges: readonly RecordedProveExchange[],
  d: RecordedProveExchange,
  replay: RecordedProveExchange,
  canaries: readonly string[],
): EffectArms | null {
  if (d.method.toUpperCase() !== 'DELETE') return null
  const sent = [...exchanges].sort((a, b) => a.seq - b.seq)
  const peerRead = (e: RecordedProveExchange): boolean =>
    isRead(e) && e.actorPersona !== d.actorPersona && e.origin === d.origin
  const second = sent.findLast(e => e.seq < d.seq && peerRead(e) && e.path === d.path && served(e))
  if (second === undefined) return null
  const again = (e: RecordedProveExchange): boolean =>
    peerRead(e) && e.actorPersona === second.actorPersona && e.pathAndQuery === second.pathAndQuery
  const first = sent.findLast(e => e.seq < second.seq && again(e) && served(e))
  const end = sent.find(e => e.seq > replay.seq && again(e))
  if (first === undefined || end === undefined) return null
  const createdWith = (canary: string, before: number) =>
    sent.findLast(
      e =>
        e.seq < before &&
        isStateChangingMethod(e.method) &&
        e.actorPersona !== d.actorPersona &&
        e.requestBody?.includes(canary) === true,
    )
  for (const canary of canaries) {
    if (!second.responseBody.includes(canary)) continue
    const target = createdWith(canary, first.seq)
    if (target === undefined) continue
    for (const siblingCanary of canaries) {
      if (siblingCanary === canary) continue
      const sibling = createdWith(siblingCanary, target.seq)
      const siblingAfter = sent.findLast(
        e =>
          e.seq > end.seq &&
          peerRead(e) &&
          e.actorPersona === second.actorPersona &&
          served(e) &&
          readsSiblingOf(second, e) &&
          e.responseBody.includes(siblingCanary),
      )
      if (sibling === undefined || siblingAfter === undefined) continue
      const effect: RemovalEffect = {
        kind: 'removal_readback',
        canary,
        siblingCanary,
        siblingCreateId: sibling.exchangeId,
        targetCreateId: target.exchangeId,
        firstPreReadId: first.exchangeId,
        secondPreReadId: second.exchangeId,
        readbackId: end.exchangeId,
        siblingAfterReadId: siblingAfter.exchangeId,
      }
      return { effect, end, window: [target, first, second, d, replay, end] }
    }
  }
  return null
}

/** The effect a refused write's round can witness: its own canary read back, or the object it addressed gone. */
function effectArmsOf(
  exchanges: readonly RecordedProveExchange[],
  d: RecordedProveExchange,
  replay: RecordedProveExchange,
  mutationMarker: string | undefined,
  canaries: readonly string[],
): EffectArms | null {
  const removal = removalArmsOf(exchanges, d, replay, canaries)
  if (removal !== null) return removal
  const end = exchanges.find(e => e.roleTag === 'afterRead')
  if (!mutationMarker || !end) return null
  return {
    effect: { kind: 'canary_readback', canary: mutationMarker, readbackId: end.exchangeId },
    end,
    window: [d, replay, end],
  }
}

/**
 * Settle refusal `d` (an authenticated persona's refused write) through the kernel: its first later identical re-send is
 * the replay, and `effectArmsOf` names what shows the write landed. `canaries`: every canary the round minted.
 */
export function settleRefusedThenDone(
  deps: RbacRefusedThenDoneDeps,
  exchanges: readonly RecordedProveExchange[],
  d: RecordedProveExchange,
  mutationMarker: string | undefined,
  canaries: readonly string[],
): RbacRefusedThenDone {
  if (!isStateChangingMethod(d.method)) return NO_CHOREOGRAPHY
  const replay = exchanges.find(e => resends(d, e))
  const arms = replay && effectArmsOf(exchanges, d, replay, mutationMarker, canaries)
  if (!replay || !arms) return NO_CHOREOGRAPHY
  const { effect, end } = arms
  // Sealed before the run log is asked anything else: custody as it attests it now, over exactly this judgment's hops. A
  // persona label the broker bound to another vault principal is that principal, never a tenant peer of it. A hop whose
  // custody went unbound (a rotated cookie no renewal proof covers) falls back to its label, so that label is read as the
  // persona whose vault login the host registered it under.
  const round = deps.sealEnvelope(deps.onCounter)
  const rejected = (kind: RefusedThenDoneWitness['kind'], code: string): RbacRefusedThenDone => {
    deps.onCounter(`${COUNTER}.${code}`)
    const ids = { deniedId: d.exchangeId, replayId: replay.exchangeId, readbackId: end.exchangeId }
    return { kind: 'rejected', code, witness: { kind, ...ids } }
  }
  const window = deps.originQuiesce(arms.window, 'write')
  const unquiesced =
    window.kind === 'run_window' ? quiesceWindowReject(window, 'write') : 'origin_quiesce_unproven'
  if (unquiesced) return rejected('origin_quiesce', unquiesced)
  const transcript = authzRoundFacts(round, exchanges).map(fact => ({
    ...fact,
    actorPersona: fact.actorPersona ? deps.lineageOf(fact.actorPersona) : null,
  }))
  const seqs = exchanges.map(e => e.seq)
  const verdict = deps.kernel.evaluateSameTenantRefusedThenDone({
    transcript,
    deniedId: d.exchangeId,
    replayId: replay.exchangeId,
    effect,
    quiesce: {
      hostVerified: attestHostVerifiedPremise('quiesce'),
      transcriptComplete: true,
      fromSeq: Math.min(...seqs),
      toSeq: Math.max(...seqs),
    },
  })
  if (!verdict.confirmed) return rejected('kernel_verdict', verdict.rejectedBy ?? verdict.reason)
  deps.onCounter(`${COUNTER}.confirmed`)
  if (effect.kind === 'removal_readback') deps.onCounter(`${COUNTER}.removal_confirmed`)
  return {
    kind: 'confirmed',
    confirmed: verdict.confirmed,
    pathTemplate: normalizePathTemplate(d.path),
    reasonCode: machineCode('kernel_confirmed', verdict.reason),
    receipt: {
      oracle: verdict.oracleId,
      operationKey: verdict.operationKey,
      evidence:
        effect.kind === 'removal_readback'
          ? [
              effect.targetCreateId,
              effect.secondPreReadId,
              d.exchangeId,
              replay.exchangeId,
              end.exchangeId,
              effect.siblingAfterReadId,
            ]
          : [d.exchangeId, replay.exchangeId, end.exchangeId],
      decidingExchangeId: d.exchangeId,
      exchangeIds: exchanges.map(e => e.exchangeId),
    },
  }
}

/**
 * DET-REPLAYS a: a tenant-wide premise gap of an ALLOWED probe re-routes through the refused-then-done kernel when the
 * probe's own persona (same tenant, host-attested credential) sent a refused write carrying the round's canary, or a
 * refused `DELETE` inside a removal choreography. Every such refusal is judged in send order until the kernel confirms one,
 * so a correctly enforced refusal never shadows a later one that landed. None confirmed: the earliest judged reject, or
 * `no_choreography` when the round holds none (the premise gap stands unchanged).
 */
export function refusedBesideProbe(
  deps: RbacRefusedThenDoneDeps,
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  mutationMarker: string | undefined,
  canaries: readonly string[],
): RbacRefusedThenDone {
  const witnessed = (e: RecordedProveExchange): boolean => {
    if (mutationMarker && e.requestBody?.includes(mutationMarker) === true) return true
    const replay = exchanges.find(x => resends(e, x))
    return replay !== undefined && removalArmsOf(exchanges, e, replay, canaries) !== null
  }
  const refusals = [...exchanges]
    .sort((a, b) => a.seq - b.seq)
    .filter(
      e =>
        e.exchangeId !== probe.exchangeId &&
        e.actorPersona === probe.actorPersona &&
        e.actorTenant === probe.actorTenant &&
        e.credentialFingerprint !== null &&
        isStateChangingMethod(e.method) &&
        witnessed(e) &&
        refusalFactOf(e) !== null,
    )
  if (refusals.length === 0) return NO_CHOREOGRAPHY
  deps.onCounter(`${COUNTER}.premise_gap_reroute`)
  let unconfirmed = NO_CHOREOGRAPHY
  for (const d of refusals) {
    const settled = settleRefusedThenDone(deps, exchanges, d, mutationMarker, canaries)
    if (settled.kind === 'confirmed') return settled
    if (unconfirmed.kind === 'no_choreography') unconfirmed = settled
  }
  return unconfirmed
}
