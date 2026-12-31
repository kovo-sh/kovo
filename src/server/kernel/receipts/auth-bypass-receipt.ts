/**
 * The `auth_bypass` receipt rule (`layer: kernel`; pure, sync): the cited entries as one round ledger, judged by the one
 * kernel of the class (`auth-bypass-causal-adapter.ts`). An uncited entry is the rest of the run, sealed on the same host
 * order, which only rejects. A receipt transcript carries no host canary ledger, so its content witness is an owner-seeded read or a readback change.
 *
 * Imports no receipt module (value or type): the receipt files form one import cycle this leaf stays out of.
 */
import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'
import type { ReceiptVerification } from '../../core/receipts/receipt-records.ts'
import { recordedBodyField, stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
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

/** The recorded response body (`null`: the record holds none). */
const keptAnswerOf = ({ step: { body, json } }: ReceiptEntry): string | null =>
  body ?? (json === undefined ? null : JSON.stringify(json))

/** An entry on the run's one host order: its own place, and the span it takes there. */
interface PlacedEntry<E extends ReceiptEntry = ReceiptEntry> {
  readonly e: E
  readonly place: number
  readonly sent: number
  readonly done: number
}

/**
 * The host order of the run around the cited ledger (`null`: two cited entries have none). The cited entries are ranked
 * alone, so an uncited one that overlaps two of them never joins them; each uncited entry is then placed against that
 * chain, over every cited entry the host order does not put before or after it. Unless the host order places every cited
 * entry, all keep their transcript places. An uncited entry it does not place overlaps the whole ledger.
 */
function placeRun<E extends ReceiptEntry>(
  entries: readonly E[],
  isCited: (e: E) => boolean,
  ranksOf: (of: readonly E[]) => ReadonlyMap<E, number>,
): readonly PlacedEntry<E>[] | null {
  const cited = entries.filter(isCited)
  const own = ranksOf(cited)
  const isRanked = cited.every(e => own.has(e))
  const byTranscript = new Map(entries.map((e, i) => [e, i] as const))
  const chain = isRanked ? own : byTranscript
  if (new Set(cited.map(e => chain.get(e))).size !== cited.length) return null
  const ordered = [...cited].sort((a, b) => chain.get(a)! - chain.get(b)!)
  const spanOf = (e: E): { readonly sent: number; readonly done: number } => {
    if (isCited(e)) {
      const at = ordered.indexOf(e) * 4
      return { sent: at + 2, done: at + 3 }
    }
    const ranks = isRanked ? ranksOf([...ordered, e]) : byTranscript
    const at = ranks.get(e)
    if (at === undefined) return { sent: 0, done: ordered.length * 4 + 1 }
    const before = ordered.filter(c => ranks.get(c)! < at).length
    const after = ordered.filter(c => ranks.get(c)! > at).length
    return { sent: before * 4, done: (ordered.length - after) * 4 + 1 }
  }
  return entries
    .map(e => ({ e, ...spanOf(e) }))
    .sort((a, b) => a.done - b.done)
    .map((at, i) => ({ ...at, place: i + 1 }))
}

/**
 * One entry as a raw run fact; a body the record cannot show whole stays `null`, which the seal never reads.
 */
function factOf(
  { e, place, sent, done }: PlacedEntry,
  targetOrigin: string,
  sentBody = sentBodyOf(e),
): RawFactExchangeInput {
  const { step } = e
  return {
    exchangeId: e.exchangeId,
    ...{ seq: place, sentOrder: sent, doneOrder: done },
    origin: e.origin ?? targetOrigin,
    method: step.method,
    pathAndQuery: step.pathAndQuery ?? step.route ?? null,
    status: step.status,
    actorPersona: step.actor.handle,
    tenant: step.actor.tenant,
    attestedAuthHeaders: e.wireCredentialProvenance?.headerNames ?? null,
    requestHeaders: step.requestHeaders ?? {},
    requestBody: sentBody,
    responseHeaders: step.responseHeaders ?? {},
    responseBody: keptAnswerOf(e),
  }
}

/** An uncited entry only rejects, so a body kept in no other form is searched as the host carrier spells it. */
const uncitedTextOf = (e: ReceiptEntry): string | null => sentBodyOf(e) ?? e.carrierText ?? null

/** An uncited record without that text rides pre-parsed, which the seal reads as a body it cannot show, never as none. */
const uncitedFactOf = (at: PlacedEntry, targetOrigin: string): RawFactExchangeInput => ({
  ...factOf(at, targetOrigin, uncitedTextOf(at.e)),
  requestJson: recordedBodyField(at.e),
})

/** A shared control stage already names the refusal; every other reason of the kernel is a bare clause. */
const refusal = (reason: string): string =>
  reason.startsWith('Auth bypass rejected') ? reason : `Auth bypass rejected: ${reason}.`

/**
 * Judges an `auth_bypass` receipt (`CWE-287` / `CWE-347`) on the causal kernel. `ranksOf` is the host order of a list of
 * entries. Two cited entries of one rank have no order, so the ledger is refused; an uncited entry only stays concurrent
 * with the cited ones it overlaps.
 */
export function verifyAuthBypassReceipt<E extends ReceiptEntry>(
  receipt: CitedReceipt,
  entries: readonly E[],
  ranksOf: (of: readonly E[]) => ReadonlyMap<E, number>,
): ReceiptVerification {
  const { target, vulnClass, claimedDelta: observed } = receipt
  const citedIds = new Set(receipt.exchangeIds)
  const placed = placeRun(entries, e => citedIds.has(e.exchangeId), ranksOf)
  const uncited = (placed ?? []).filter(({ e }) => !citedIds.has(e.exchangeId))
  const ledger = (placed ?? []).filter(({ e }) => citedIds.has(e.exchangeId))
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
  const verdict =
    placed !== null
      ? settleAuthBypassLedger({
          targetOrigin: target.origin,
          ledger: ledger.map(at => factOf(at, target.origin)),
          controls: idsOf(cited.filter(e => e.step.arm === 'control')),
          probes: idsOf(cited.filter(e => e.step.arm === 'probe' && isTarget(e))),
          priorRun: uncited.map(at => uncitedFactOf(at, target.origin)),
          keptAnswers: new Map(uncited.map(({ e }) => [e.exchangeId, keptAnswerOf(e)])),
          keptRequests: new Map(
            uncited.flatMap(({ e }) => {
              const text = uncitedTextOf(e)
              return text === null ? [] : [[e.exchangeId, text]]
            }),
          ),
          // A receipt entry records no state universe, so every write of the transcript counts.
          universes: new Map(),
          canaries: [],
          // Nor does it record the host's word that a minted token is new, so a transcript alone never re-proves that reach.
          mintedReach: [],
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
