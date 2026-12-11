/**
 * Late async OOB callback promotion for inline verification (split from `exec-verify.ts`): run-scoped
 * request-side carrier records and ProofReceipt verification of durable `pending_oob` promotions
 * (persistence of the resulting finding lives in `exec-verify-finding-store.ts`).
 */
import { eq } from 'drizzle-orm'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import {
  oobReceiptBoundaryCode,
  type OobReceiptCustodyBoundary,
} from '../../kernel/oracles/oob-custody.ts'
import { buildOobReceipt, verifyReceipt, type ReceiptOobEvent } from '../../proof-receipt.ts'
import { canaries } from '../../storage/schema.ts'
import type { Run, Store } from '../../store.ts'
import { probeCanaryClass } from './exec-verify-finding-identity.ts'
import type { OobReceiptFindingInput } from './exec-verify-finding-store.ts'
import type { OobPromotion, OobPromotionOutbox } from './exec-verify-oob-outbox.ts'
import { isDeletedRunRaceError } from '../../core/ports/oob-drain.ts'

/** H-20: Run-scoped request-side carrier recorded for late async OOB callback promotion. */
export interface OobCarrierRecord {
  exchangeId: string
  origin: string
  method: string
  pathAndQuery: string
  status: number
  personaHandle: string | null
  assignmentId: string | null
  reqHeaders: Record<string, string>
  respHeaders: Record<string, string>
  requestBody: string
  responseBody: string
}

/**
 * SL2-01: typed `oob.receipt_rejected` `rejectedBy` codes — why a durable OOB promotion did not become a finding.
 * The boundary code is the kernel's own (`oobReceiptBoundaryCode`): a blind callback without a K4 boundary tier
 * bound to the unique carrier exchange is a by-design webhook shape and never promotes.
 */
export type OobPromotionRejectCode =
  | Exclude<ReturnType<typeof oobReceiptBoundaryCode>, 'ok'>
  | 'oob_promotion_canary_unresolved'
  | 'oob_promotion_origin_unapproved'
  | 'oob_promotion_carrier_missing'
  | 'oob_promotion_receipt_unverified'

/**
 * SL2-01: a K4-confirmed OOB custody boundary forwarded by a verify-RPC session (`oobCustodySink`), carrying the exact
 * request-side exchange the kernel witnessed so `carrier.exchangeId === boundary.probeExchangeId` by construction.
 */
export interface OobCustodyAttestation {
  readonly token: string
  readonly boundary: OobReceiptCustodyBoundary
  readonly carrier: OobCarrierRecord
}

/** Host seams `convertOobPromotionsToFindings` needs from the owning `ExecVerifier`. */
export interface OobPromotionDeps {
  storage: Store
  approvedOriginsSet: (run: Run) => Set<string>
  getOobCarrier: (runId: string, token: string) => OobCarrierRecord | undefined
  /** SL2-01: K4 boundary tier attested for `token` from a confirmed `evaluateOobCustody` verdict (host memory only). */
  getOobCustodyBoundary: (runId: string, token: string) => OobReceiptCustodyBoundary | undefined
  persistReceiptFinding: (run: Run, input: OobReceiptFindingInput) => boolean
  /** DA2-L08 P0-1: claimed promotions whose conversion hit a transient write error (retried, never dropped). */
  outbox: OobPromotionOutbox
}

function emitOobPromotionRejected(
  storage: Store,
  runId: string,
  subscription: { readonly id: string; readonly canaryId: string },
  rejectedBy: OobPromotionRejectCode,
  reason: string,
): void {
  try {
    storage.event(
      runId,
      'oob.receipt_rejected',
      `OOB promotion for canary ${subscription.canaryId} rejected (${rejectedBy}): ${reason}`,
      {
        canaryId: subscription.canaryId,
        subscriptionId: subscription.id,
        rejectedBy,
        reason,
      },
    )
  } catch (error) {
    // Store closed mid-drain: the rejection is already terminal for this claim-once promotion; surface on stderr.
    console.warn(
      `[oob] rejection event for ${subscription.id} not recorded: ${error instanceof Error ? error.message : 'unknown'}`,
    )
  }
}

export function convertOobPromotionsToFindings(
  deps: OobPromotionDeps,
  runId: string,
  promotions: ReturnType<CanaryBroker['promoteLate']>,
): number {
  // DA2-L08 P0-1: claimed promotions never re-surface from the relay, so earlier unacked ones retry first.
  const batch = [...deps.outbox.unackedPromotions(runId), ...promotions]
  if (batch.length === 0) return 0
  let run: Run
  try {
    run = deps.storage.run(runId)
  } catch (error) {
    if (isDeletedRunRaceError(error)) return 0
    deps.outbox.defer(deps.storage, runId, batch, 'run_lookup', error)
    return 0
  }
  if (run.status !== 'running') {
    // The fresh promotions are already claimed (claim-once): park them unacked so they convert once the run is running
    // again, or surface as drain-end residue; earlier unacked ones are already parked (one deferral per claim).
    if (promotions.length > 0)
      deps.outbox.defer(
        deps.storage,
        runId,
        promotions,
        'run_lookup',
        `run status is ${run.status}`,
      )
    return 0
  }
  const approved = deps.approvedOriginsSet(run)
  let converted = 0
  for (const promotion of batch) {
    try {
      if (convertOnePromotion(deps, run, approved, promotion)) converted += 1
      deps.outbox.ack(runId, promotion.subscription.id)
    } catch (error) {
      deps.outbox.defer(deps.storage, runId, [promotion], 'convert', error)
    }
  }
  return converted
}

/** Settle one claimed promotion: `true` = finding written; `false` = terminal rejection/dedup; throws on transient I/O. */
function convertOnePromotion(
  deps: OobPromotionDeps,
  run: Run,
  approved: Set<string>,
  promotion: OobPromotion,
): boolean {
  const runId = run.id
  const subscription = promotion.subscription
  const rejectPromotion = (code: OobPromotionRejectCode, reason: string): void =>
    emitOobPromotionRejected(deps.storage, runId, subscription, code, reason)
  const canary = deps.storage.db
    .select()
    .from(canaries)
    .where(eq(canaries.id, subscription.canaryId))
    .get()
  const classified = canary ? probeCanaryClass(canary.purpose) : null
  if (!classified) {
    rejectPromotion(
      'oob_promotion_canary_unresolved',
      'canary row missing or purpose carries no probe class/origin',
    )
    return false
  }
  if (!approved.has(classified.origin)) {
    rejectPromotion(
      'oob_promotion_origin_unapproved',
      'canary origin is not an approved run origin',
    )
    return false
  }
  // H-20: The exact request that carried the canary is the causal binding; consult the
  // run-scoped request-side carrier map first (captures `prove.oob` / `kovo_verify` injections
  // that bypass `broker_exchanges`), then fall back to stored exchanges using request-side
  // fields ONLY (never echo-only response bodies).
  const recordedCarrier = deps.getOobCarrier(runId, subscription.token)
  let carrier:
    | {
        id: string
        origin: string
        method: string
        pathAndQuery: string
        status: number
        personaHandle: string | null
        assignmentId: string | null
        reqHeaders: Record<string, string>
        respHeaders: Record<string, string>
        bodyPreview: string
        requestBody?: string
      }
    | undefined
  if (recordedCarrier && approved.has(recordedCarrier.origin)) {
    const reqSide = `${recordedCarrier.pathAndQuery}\n${JSON.stringify(recordedCarrier.reqHeaders ?? {})}\n${recordedCarrier.requestBody ?? ''}`
    if (reqSide.includes(subscription.token)) {
      carrier = {
        id: recordedCarrier.exchangeId,
        origin: recordedCarrier.origin,
        method: recordedCarrier.method,
        pathAndQuery: recordedCarrier.pathAndQuery,
        status: recordedCarrier.status,
        personaHandle: recordedCarrier.personaHandle,
        assignmentId: recordedCarrier.assignmentId,
        reqHeaders: recordedCarrier.reqHeaders,
        respHeaders: recordedCarrier.respHeaders,
        bodyPreview: recordedCarrier.responseBody.slice(0, 4_096),
        requestBody: recordedCarrier.requestBody,
      }
    }
  }
  if (!carrier) {
    // C7: SQL-pushed request-side carrier lookup over the whole run (no 100-row FTS/LIKE window).
    const [found] = deps.storage.findingsRepo.findExchangesWithRequestCarrier(
      runId,
      subscription.token,
      { approvedOrigins: approved, limit: 1 },
    )
    if (found) {
      carrier = {
        id: found.id,
        origin: found.origin,
        method: found.method,
        pathAndQuery: found.pathAndQuery,
        status: found.status,
        personaHandle: found.personaHandle,
        assignmentId: found.assignmentId,
        reqHeaders: found.reqHeaders ?? {},
        respHeaders: found.respHeaders ?? {},
        bodyPreview: found.bodyPreview,
      }
    }
  }
  if (!carrier) {
    rejectPromotion(
      'oob_promotion_carrier_missing',
      'no request-side exchange carried the canary token',
    )
    return false
  }
  const receipt = buildOobReceipt({
    vulnClass: classified.vulnClass,
    origin: classified.origin,
    method: carrier.method,
    pathAndQuery: carrier.pathAndQuery,
    ...(classified.param ? { param: classified.param } : {}),
    exchangeIds: [carrier.id],
    oobEventId: subscription.id,
    claimedDelta: `The target fetched the injected ${classified.vulnClass.toUpperCase()} canary after its HTTP response (durable ${promotion.stage} callback).`,
  })
  const oobEvent: ReceiptOobEvent = {
    id: subscription.id,
    callbackId: promotion.callback.callbackId,
    canaryId: subscription.canaryId,
    token: subscription.token,
    targetOrigin: classified.origin,
    delivered: true,
    stage: promotion.stage,
    receivedAtMs: promotion.callback.receivedAt,
    latencyMs: promotion.latencyMs,
  }
  // SL2-01: stamp the host-attested K4 boundary (confirmed `evaluateOobCustody` only); a blind-only callback, or a
  // boundary witnessed on a different exchange than this carrier, fails closed with the kernel's typed code.
  const custodyBoundary = deps.getOobCustodyBoundary(runId, subscription.token)
  if (custodyBoundary)
    oobEvent.custodyBoundary = {
      tier: custodyBoundary.tier,
      probeExchangeId: custodyBoundary.probeExchangeId,
    }
  const boundaryCode = oobReceiptBoundaryCode([oobEvent], carrier.id)
  if (boundaryCode !== 'ok') {
    rejectPromotion(
      boundaryCode,
      custodyBoundary
        ? 'K4 boundary tier is bound to a different exchange than the carrier'
        : 'no K4 boundary tier attested',
    )
    return false
  }
  let body = carrier.bodyPreview
  if (carrier.requestBody === undefined) {
    try {
      body = deps.storage.getExchange(runId, carrier.id).body
    } catch {
      /* preview is enough */
    }
  }
  const carrierText = [
    carrier.pathAndQuery,
    JSON.stringify(carrier.reqHeaders ?? {}),
    carrier.requestBody ?? '',
  ]
    .filter(Boolean)
    .join('\n')
  const verification = verifyReceipt(receipt, {
    entries: [
      {
        exchangeId: carrier.id,
        step: {
          id: carrier.id,
          arm: 'probe',
          method: carrier.method,
          route: carrier.pathAndQuery.split('?')[0] ?? carrier.pathAndQuery,
          pathAndQuery: carrier.pathAndQuery,
          status: carrier.status,
          actor: {
            handle: carrier.personaHandle,
            role: null,
            tenant: null,
            auth: 'unknown',
            sameSite: null,
          },
          body,
          requestHeaders: carrier.reqHeaders ?? null,
          responseHeaders: carrier.respHeaders ?? null,
        },
        carrierText,
      },
    ],
    oobEvents: [oobEvent],
  })
  if (!verification.confirmed) {
    rejectPromotion('oob_promotion_receipt_unverified', verification.reason)
    return false
  }
  return deps.persistReceiptFinding(run, {
    vulnClass: classified.vulnClass,
    origin: classified.origin,
    param: classified.param,
    carrier,
    receipt,
    verification,
    subscriptionId: subscription.id,
  })
}
