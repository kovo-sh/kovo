/**
 * The `auth_bypass` receipt rule (`layer: kernel`; pure, sync): the cited entries as one round ledger, judged by the one
 * kernel of the class (`auth-bypass-causal-adapter.ts`). An uncited entry is the rest of the run, sealed on the same host
 * order, which only rejects. A receipt transcript carries no host canary ledger, so its content witness is an owner-seeded read or a readback change.
 *
 * Imports no receipt module (value or type): the receipt files form one import cycle this leaf stays out of.
 */
import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'
import type { ReceiptVerification } from '../../core/receipts/receipt-records.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import { normalizeRoutePath } from '../../proof-kernel/control-route-template.ts'
import {
  settleAuthBypassLedger,
  UNSEALED_RUN,
} from '../causal/adapters/auth-bypass-causal-adapter.ts'
import type { RawFactExchangeInput } from '../fact-graph/types.ts'
import type { ReceiptTranscriptEntry as ReceiptEntryCore } from '../ir/proof-receipt-types.ts'
import { bindEvidence } from '../support/evidence-binding.ts'

/** The fields of a host-recorded receipt entry the ledger reads. */
interface ReceiptEntry extends ReceiptEntryCore {
  readonly carrierText?: string
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance>
}

/** The fields of a host-sanitized receipt the rule reads. */
interface CitedReceipt {
  readonly vulnClass: string
  readonly claimedDelta: string
  readonly exchangeIds: readonly string[]
  readonly target: {
    readonly origin: string
    readonly method?: string | undefined
    readonly pathAndQuery?: string | undefined
  }
}

/** The recorded request body (`null`: unread, as an empty wire text beside a filled record is). */
function sentBodyOf(e: ReceiptEntry): string | null {
  const sent = stepRequestBody(e)
  const folded = stepRequestBody({ ...e, step: { ...e.step, requestBody: null } })
  return sent === '' && folded !== '' ? null : sent
}

/** An entry on the run's one host order: its own `seq`, and the rank it may share with an entry concurrent to it. */
interface PlacedEntry {
  readonly e: ReceiptEntry
  readonly seq: number
  readonly rank: number
}

/**
 * One entry as a raw run fact; a body the record cannot show whole stays `null`, which the seal never reads. A rank is
 * one span of the host clock, so entries of one rank overlap (concurrent) and a lower rank ends before a higher begins.
 */
function factOf({ e, seq, rank }: PlacedEntry, targetOrigin: string): RawFactExchangeInput {
  const { step } = e
  const { body, json } = step
  return {
    exchangeId: e.exchangeId,
    ...{ seq, sentOrder: rank * 2, doneOrder: rank * 2 + 1 },
    origin: e.origin ?? targetOrigin,
    method: step.method,
    pathAndQuery: step.pathAndQuery ?? step.route ?? null,
    status: step.status,
    actorPersona: step.actor.handle,
    tenant: step.actor.tenant,
    attestedAuthHeaders: e.wireCredentialProvenance?.headerNames ?? null,
    requestHeaders: step.requestHeaders ?? {},
    requestBody: sentBodyOf(e),
    responseHeaders: step.responseHeaders ?? {},
    responseBody: body ?? (json === undefined ? null : JSON.stringify(json)),
  }
}

/** An uncited entry only rejects, so a body kept in no other form is searched as the host carrier spells it. */
function uncitedFactOf(at: PlacedEntry, targetOrigin: string): RawFactExchangeInput {
  const fact = factOf(at, targetOrigin)
  return { ...fact, requestBody: fact.requestBody ?? at.e.carrierText ?? null }
}

/** A shared control stage already names the refusal; every other reason of the kernel is a bare clause. */
const refusal = (reason: string): string =>
  reason.startsWith('Auth bypass rejected') ? reason : `Auth bypass rejected: ${reason}.`

/**
 * Judges an `auth_bypass` receipt (`CWE-287` / `CWE-347`) on the causal kernel. `ranks` is the host order of the entries;
 * unless it places every one, each keeps its transcript place. Two cited entries of one rank have no order, so the
 * ledger is refused; an uncited entry of an arm's rank is concurrent with it.
 */
export function verifyAuthBypassReceipt(
  receipt: CitedReceipt,
  entries: readonly ReceiptEntry[],
  ranks: ReadonlyMap<ReceiptEntry, number>,
): ReceiptVerification {
  const { target, vulnClass, claimedDelta: observed } = receipt
  const citedIds = new Set(receipt.exchangeIds)
  const isRanked = entries.every(e => ranks.has(e))
  const placed = entries
    .map((e, i) => ({ e, rank: (isRanked ? ranks.get(e) : undefined) ?? i + 1 }))
    .sort((a, b) => a.rank - b.rank)
    .map((at, i): PlacedEntry => ({ ...at, seq: i + 1 }))
  const ledger = placed.filter(({ e }) => citedIds.has(e.exchangeId))
  const isOrdered = new Set(ledger.map(({ rank }) => rank)).size === ledger.length
  const cited = ledger.map(({ e }) => e)
  /** The probe sits on the receipt target: its method and route where the receipt names them, and its origin always. */
  const isTarget = ({ step, origin }: ReceiptEntry): boolean =>
    (!target.method || step.method.toUpperCase() === target.method) &&
    (!target.pathAndQuery ||
      normalizeRoutePath(step.pathAndQuery ?? step.route) ===
        normalizeRoutePath(target.pathAndQuery)) &&
    bindEvidence([{ dimension: 'origin', claim: target.origin, citation: origin ?? target.origin }])
      .bound
  const idsOf = (of: readonly ReceiptEntry[]): readonly string[] => of.map(e => e.exchangeId)
  const verdict = isOrdered
    ? settleAuthBypassLedger({
        targetOrigin: target.origin,
        ledger: ledger.map(at => factOf(at, target.origin)),
        controls: idsOf(cited.filter(e => e.step.arm === 'control')),
        probes: idsOf(cited.filter(e => e.step.arm === 'probe' && isTarget(e))),
        priorRun: placed
          .filter(({ e }) => !citedIds.has(e.exchangeId))
          .map(at => uncitedFactOf(at, target.origin)),
        canaries: [],
      })
    : UNSEALED_RUN
  const rule = 'auth_bypass'
  if (!verdict.confirmed)
    return {
      ...{ confirmed: false, vulnClass, rule, failureCode: 'oracle_disagreement' },
      ...{ reason: refusal(verdict.reason), observed },
      expected: 'host-recorded evidence that substantiates the claimed delta',
      evidence: { rejectedBy: verdict.stageCode ?? verdict.rejectedBy },
    }
  const { controlExchangeId, probeExchangeId, differential } = verdict
  const statusOf = (id: string): string =>
    String(cited.find(e => e.exchangeId === id)?.step.status ?? 'no status')
  return {
    ...{ confirmed: true, vulnClass, rule },
    reason:
      `Authentication bypass confirmed: control denied (${statusOf(controlExchangeId)}) while the probe with distinct ` +
      `${differential} bypass returned ${statusOf(probeExchangeId)} and reached data or state the wire ties to an owner.`,
    observed,
    expected:
      'forged tokens, bypass headers, or unauthenticated bypass parameters are rejected like the denied control',
    evidence: { controlExchangeId, probeExchangeId, differentialKind: differential },
  }
}
