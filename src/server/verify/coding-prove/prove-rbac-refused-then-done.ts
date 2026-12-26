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
   * Seals the round afresh for one judgment (never kept: the run log may refute a hop's custody at any time), with the
   * planes of the run-ledger hops `witnessIds` that judgment injects.
   */
  readonly sealEnvelope: (
    onCounter: (name: string, delta?: number) => void,
    witnessIds: readonly string[],
  ) => ProofRoundEnvelope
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
      readonly receipt: Readonly<Record<string, unknown>>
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

/**
 * Settle refusal `d` (an authenticated persona's refused write carrying the round's host-minted canary) through the
 * kernel: its first later identical re-send is the replay, the round's tagged `afterRead` the readback.
 */
export function settleRefusedThenDone(
  deps: RbacRefusedThenDoneDeps,
  exchanges: readonly RecordedProveExchange[],
  d: RecordedProveExchange,
  mutationMarker: string | undefined,
): RbacRefusedThenDone {
  if (!isStateChangingMethod(d.method) || !mutationMarker) return NO_CHOREOGRAPHY
  const replay = exchanges.find(e => resends(d, e))
  const end = exchanges.find(e => e.roleTag === 'afterRead')
  if (!replay || !end) return NO_CHOREOGRAPHY
  // Sealed before the run log is asked anything else: custody as it attests it now, over exactly this judgment's hops. A
  // persona label the broker bound to another vault principal is that principal, never a tenant peer of it.
  const round = deps.sealEnvelope(deps.onCounter, [])
  const effect: RefusedThenDoneEffect = {
    kind: 'canary_readback',
    canary: mutationMarker,
    readbackId: end.exchangeId,
  }
  const rejected = (kind: RefusedThenDoneWitness['kind'], code: string): RbacRefusedThenDone => {
    deps.onCounter(`${COUNTER}.${code}`)
    const ids = { deniedId: d.exchangeId, replayId: replay.exchangeId, readbackId: end.exchangeId }
    return { kind: 'rejected', code, witness: { kind, ...ids } }
  }
  const window = deps.originQuiesce([d, replay, end], 'write')
  const unquiesced =
    window.kind === 'run_window' ? quiesceWindowReject(window, 'write') : 'origin_quiesce_unproven'
  if (unquiesced) return rejected('origin_quiesce', unquiesced)
  const seqs = exchanges.map(e => e.seq)
  const verdict = deps.kernel.evaluateSameTenantRefusedThenDone({
    transcript: authzRoundFacts(round, exchanges),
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
  return {
    kind: 'confirmed',
    confirmed: verdict.confirmed,
    pathTemplate: normalizePathTemplate(d.path),
    reasonCode: machineCode('kernel_confirmed', verdict.reason),
    receipt: {
      oracle: verdict.oracleId,
      operationKey: verdict.operationKey,
      evidence: [d.exchangeId, replay.exchangeId, end.exchangeId],
      exchangeIds: exchanges.map(e => e.exchangeId),
    },
  }
}

/**
 * DET-REPLAYS a: a tenant-wide premise gap of an ALLOWED probe re-routes through the refused-then-done kernel when the
 * probe's own persona (same tenant, host-attested credential) sent a refused write carrying the round's canary: the
 * earliest such refusal is `d`. `no_choreography` when the round holds none (the premise gap stands unchanged).
 */
export function refusedBesideProbe(
  deps: RbacRefusedThenDoneDeps,
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  mutationMarker: string | undefined,
): RbacRefusedThenDone {
  if (!mutationMarker) return NO_CHOREOGRAPHY
  const d = [...exchanges]
    .sort((a, b) => a.seq - b.seq)
    .find(
      e =>
        e.exchangeId !== probe.exchangeId &&
        e.actorPersona === probe.actorPersona &&
        e.actorTenant === probe.actorTenant &&
        e.credentialFingerprint !== null &&
        isStateChangingMethod(e.method) &&
        e.requestBody?.includes(mutationMarker) === true &&
        refusalFactOf(e) !== null,
    )
  if (d === undefined) return NO_CHOREOGRAPHY
  deps.onCounter(`${COUNTER}.premise_gap_reroute`)
  return settleRefusedThenDone(deps, exchanges, d, mutationMarker)
}
