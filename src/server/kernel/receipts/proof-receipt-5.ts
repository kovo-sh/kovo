import { isHttp2xx as is2xxStatus } from '../fact-graph/predicates.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../support/bounded-json-walk.ts'
import { asJson, readStepJson, repeatsJsonKey } from '../support/json-leaves.ts'
import { stepHostOrder, type ClockedStep } from '../support/host-order.ts'
import { exactReadKey } from '../support/resource-identity.ts'
import * as CW from '../support/conserved-balance-window.ts'
import { namesIdempotency } from '../support/request-idempotency-keys.ts'
import { isUnsettledWriteStatus } from '../support/unsettled-write.ts'
import * as SC from '../invariants/impact-step-custody.ts'
import { classifyErrorEnvelope } from '../../protocol/operation-ir.ts'
import { envelopeCarriesErrors } from '../../protocol/wire-outcome-control.ts'
import type { HostSanitizedReceipt } from '../../evidence-provenance.ts'
import { parseBodyFromCarrierText } from '../../host-fact-log.ts'
import { stepMayMutate, stepMutatesState, stepReadsState } from '../../oracle-invariants.ts'
import { verifyStampedBooleanPairRound as verifyStampedBooleanPairRoundKernel } from '../../proof-kernel/boolean-differential.ts'
import { evaluateOriginParity } from '../../v8-oracle-families.ts'
import { HostMintedOracle, type HostMintedBooleanPairChallenge } from './proof-receipt-1.ts'
import {
  type ReceiptTranscriptEntry,
  type ReceiptVerification,
  reject,
  rejectOffOrigin,
  BURST_ROLE_RE,
  routeOf,
  normalizePath,
  entryWindow,
  BASELINE_READ_ROLES,
  POST_READ_ROLES,
  SERIAL_PRE_ROLES,
  SERIAL_POST_ROLES,
  SERIAL_MUTATION_ROLE_RE,
  sharedConservedField,
  findCapValue,
  isConservationConflictStatus,
  numericFieldFrom,
  hostRequestDebitOf,
} from './proof-receipt-2.ts'
import {
  type TimingArmIdentity,
  extractRequestParamMap,
  exactPathnameOf,
  requestBodyOfEntry,
} from './proof-receipt-3.ts'
import { normalizeOrigin, extractRequestParamValue, hostOrderRanks } from './proof-receipt-4.ts'
import {
  observedFiniteNonNeg,
  observedNumericDelta,
  observedReadbackObservation,
} from '../support/typed-baseline.ts'

// R3-05: tri-state host order (sealed rank + host clock spans): an unsealed sibling never discards sequenced pair
// order, and equal ranks or overlapping/reversed/malformed spans veto strict precedence as 'concurrent'.
function conservedBalanceHostPrecedes(
  allEntries: readonly ReceiptTranscriptEntry[],
): (a: ReceiptTranscriptEntry, b: ReceiptTranscriptEntry) => boolean {
  const orderStep = (e: ReceiptTranscriptEntry) => {
    const hasClock = e.startedAt !== undefined || e.endedAt !== undefined
    const step = {
      ...e.step,
      ...e,
      id: e.exchangeId,
      startedAt: hasClock ? e.startedAt : e.step.startedAt,
      endedAt: hasClock ? e.endedAt : e.step.endedAt,
    }
    return step as Omit<typeof step, 'startedAt' | 'endedAt'> & ClockedStep
  }
  const allOrderSteps = allEntries.map(orderStep)
  const orderStepByEntry = new Map(allEntries.map((e, i) => [e, allOrderSteps[i]!]))
  const hostOrder = stepHostOrder(SC.orderDomains(allOrderSteps, []), allOrderSteps)
  return (a, b) => hostOrder(orderStepByEntry.get(a)!, orderStepByEntry.get(b)!) === 'before'
}

// C60: one sealed host-order view when every cited entry seals, else transcript order: never `seq ?? index` mixed
// across domains (a fractional or lone `seq` must not reorder a serial 409 after its 2xx).
function sortCitedByHostOrder(
  allEntries: readonly ReceiptTranscriptEntry[],
  cited: ReceiptTranscriptEntry[],
  transcriptOrder: ReadonlyMap<string, number>,
): void {
  const ranks = hostOrderRanks(allEntries)
  const sealedCited = cited.every(e => ranks.has(e))
  const ord = (e: ReceiptTranscriptEntry): number =>
    sealedCited ? ranks.get(e)! : transcriptOrder.get(e.exchangeId)!
  const startOf = (e: ReceiptTranscriptEntry): number =>
    typeof e.startedAt === 'number' && Number.isFinite(e.startedAt) ? e.startedAt : 0
  cited.sort((a, b) => ord(a) - ord(b) || startOf(a) - startOf(b))
}

const isConservedWriter = (entry: ReceiptTranscriptEntry): boolean =>
  entry.op !== 'oob' && stepMayMutate(entry.step)

// R3-05: hostPrecedes vetoes any non-allowed writer not provably outside [open, close] in sealed rank + clock spans.
function conservedHostWindowWriter(
  allEntries: readonly ReceiptTranscriptEntry[],
  hostPrecedes: (a: ReceiptTranscriptEntry, b: ReceiptTranscriptEntry) => boolean,
): (
  open: ReceiptTranscriptEntry,
  close: ReceiptTranscriptEntry,
  allowed: readonly ReceiptTranscriptEntry[],
) => string | null {
  return (open, close, allowed) => {
    const hit = allEntries.find(
      entry =>
        !allowed.includes(entry) &&
        isConservedWriter(entry) &&
        !hostPrecedes(entry, open) &&
        !hostPrecedes(close, entry),
    )
    return hit ? hit.exchangeId : null
  }
}

// R3-05: every distinct pair of cited serial control mutations must be strictly ordered apart in host order.
function areSerialMutationsStrictlyOrdered(
  serialMutations: readonly ReceiptTranscriptEntry[],
  hostPrecedes: (a: ReceiptTranscriptEntry, b: ReceiptTranscriptEntry) => boolean,
): boolean {
  for (let i = 0; i < serialMutations.length; i += 1) {
    for (let j = i + 1; j < serialMutations.length; j += 1) {
      if (
        !hostPrecedes(serialMutations[i]!, serialMutations[j]!) &&
        !hostPrecedes(serialMutations[j]!, serialMutations[i]!)
      ) {
        return false
      }
    }
  }
  return true
}

// QA-55351BC6B-N14: a conserved_balance readback must be a host-classified read (a mutating "readback" would also be
// exempt from the uncited-writer window veto) bound to the burst origin; any doubt rejects.
function unboundReadback(
  readbacks: readonly (ReceiptTranscriptEntry | undefined)[],
  burstAnchor: ReceiptTranscriptEntry,
): ReceiptTranscriptEntry | undefined {
  return readbacks.find(
    entry =>
      entry !== undefined &&
      (!stepReadsState(entry.step) || !evaluateOriginParity(entry, burstAnchor).ok),
  )
}

/**
 * QA-55351BC6B n4: a measured readback observes the conserved balance only as a state-read operation on the burst
 * origin carrying a readable numeric conserved field; a cited readback failing any obligation fails closed (an
 * uncited optional serial readback stays absent and the window falls back as before).
 */
function unobservedConservedReadback(
  burst: ReceiptTranscriptEntry,
  field: string,
  readbacks: ReadonlyArray<readonly [label: string, entry: ReceiptTranscriptEntry | undefined]>,
): string | null {
  for (const [label, entry] of readbacks) {
    if (entry === undefined) continue
    const observed = observedReadbackObservation(
      entry,
      e => stepReadsState(e.step),
      e => evaluateOriginParity(e, burst).ok,
      e => numericFieldFrom(e.step, field),
      {
        missing: `${label} readback is missing.`,
        notRead:
          `Readback ${entry.exchangeId} is not a host-classified read: ${label} readback must be a state-read ` +
          'operation (a mutation response observes no balance).',
        unbound:
          `Readback ${entry.exchangeId} is not a host-classified read on the burst origin: ${label} readback ` +
          'does not target the burst origin.',
        unreadable: `${label} readback is missing numeric field "${field}".`,
      },
    )
    if (observed.kind === 'absent') return observed.reason
  }
  return null
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/**
 * A response answer states a failure: it is an error envelope, or a root under its `data` is one or is `null` beside a
 * non-empty `errors` list.
 */
function statesFailure(json: unknown): boolean {
  if (classifyErrorEnvelope(json) !== null) return true
  if (!isRecord(json) || !isRecord(json.data)) return false
  const errors = envelopeCarriesErrors('graphql', json)
  return Object.values(json.data).some(root =>
    root === null ? errors : classifyErrorEnvelope(root) !== null,
  )
}

/**
 * c60-caffd14c34: a `2xx` writer owes a debit when its body states no failure. An app may refuse in the body
 * (`{ "ok": false }`, a failed GraphQL root), and a refused write owes none. A JSON body with no single reading states no
 * failure here: the caller rejects it on its own (`readStepJson` `unread`).
 */
function owesDebit(entry: ReceiptTranscriptEntry): boolean {
  const reading = readStepJson(entry.step)
  if (reading.kind !== 'parsed') return true
  const answers: readonly unknown[] = Array.isArray(reading.value) ? reading.value : [reading.value]
  return !answers.some(statesFailure)
}

/**
 * The request may carry an idempotency key: a header, the target or the raw body text names one (a JSON member, a form
 * field, a GraphQL argument or variable alike). A lost body may hide one, so it reads as keyed.
 */
function mayCarryIdempotencyKey(step: ReceiptTranscriptEntry['step']): boolean {
  const body = SC.stepBodyText(step)
  const planes = [...Object.keys(step.requestHeaders ?? {}), step.pathAndQuery ?? step.route ?? '']
  return body === null || [...planes, body].some(namesIdempotency)
}

/**
 * Why a debit missing after the burst is no race loss yet; `null` when every acknowledged writer owed it by then.
 * c60-64858300c4: a serial write before the burst may itself use up a one-shot operation. When the burst then moves
 * nothing, no readback shows that the operation still debited, so `earlySerial` leaves the missing debit unproven.
 * "Nothing" is exact: a metered unit may itself be as small as 0.000001, and such a debit shows the operation still ran.
 */
function missingDebitUnproven(
  acked: readonly ReceiptTranscriptEntry[],
  burstDebit: number,
  earlySerial: ReceiptTranscriptEntry | undefined,
): string | null {
  const queued = acked.find(e => isUnsettledWriteStatus(e.step.status))
  if (queued)
    return `Burst exchange ${queued.exchangeId} was accepted (${queued.step.status}) but not settled by the post-burst readback; its debit may still be queued, so an under-debit is unproven.`
  const keyed = acked.find(e => mayCarryIdempotencyKey(e.step))
  if (keyed)
    return `Burst exchange ${keyed.exchangeId} may carry an idempotency key every cited write shares, so its 2xx may be a replayed answer that owes no debit; an under-debit is unproven. Repeat the round without the key.`
  if (earlySerial && burstDebit <= 0)
    return `Serial control ${earlySerial.exchangeId} did not run after the post-burst readback, and the burst moved nothing; the serial write may have used up a one-shot operation, so an under-debit is unproven. Repeat the round with the serial control after the post-burst readback.`
  return null
}

type ConservedViolationKind = 'under_debit' | 'negative_balance' | 'cap_overshoot' | 'over_credit'

/**
 * Classify the burst delta. QA-55351BC6B n14: a post-burst serial 2xx then 409/410/422 only shows the cap sits at or
 * above the post-burst balance plus the serial credits (an honest cap-3 server accepting 2 burst + 1 serial credit,
 * then refusing, emits exactly that), so `over_credit` is never inferred from it alone: it needs the cap observed on
 * both readbacks and the observed burst delta crossing that cap, which the serial rejection then corroborates.
 */
function conservedViolationKind(v: {
  readonly conserved: { readonly pre: number; readonly post: number }
  readonly cap: { readonly field: string; readonly value: number } | null
  readonly serialControlKind: 'serial_debit_exact' | 'serial_rejection' | null
  readonly hostUnitDelta: number | null
  readonly minOverCreditUnits: number
  readonly expectedBurstDebit: number
  readonly hasHostDerivedDebit: boolean
  readonly serialDebitObserved: number | null
}): ConservedViolationKind | null {
  const { pre, post } = v.conserved
  const capBound = observedFiniteNonNeg(v.cap?.value, 'conserved_cap_unobserved')
  const burstDelta = observedNumericDelta(
    observedFiniteNonNeg(pre, 'conserved_baseline_unobserved'),
    observedFiniteNonNeg(post, 'conserved_post_unobserved'),
  )
  const isOverCredit =
    v.serialControlKind === 'serial_rejection' &&
    capBound.kind === 'observed' &&
    burstDelta.kind === 'observed' &&
    burstDelta.before <= capBound.value &&
    burstDelta.after > capBound.value &&
    v.hostUnitDelta !== null &&
    v.hostUnitDelta > 1e-6 &&
    burstDelta.delta >= v.minOverCreditUnits * v.hostUnitDelta - 1e-6
  const actualBurstDebit = pre - post
  if (pre >= 0 && post < 0) return 'negative_balance'
  if (isOverCredit) return 'over_credit'
  if (v.cap && pre <= v.cap.value && post > v.cap.value) return 'cap_overshoot'
  if (
    pre >= 0 &&
    post >= 0 &&
    actualBurstDebit < v.expectedBurstDebit - 1e-6 &&
    v.hasHostDerivedDebit &&
    (actualBurstDebit > 1e-6 || (v.serialDebitObserved !== null && v.serialDebitObserved > 1e-6)) &&
    post - pre <= 1e-6
  )
    return 'under_debit'
  return null
}

/**
 * Fail-closed `conserved_balance` rule (race / double-spend / oversell), all host-recorded, in host order:
 * 1. 2xx baseline numeric readback before the burst; 2. >=2 acknowledged 2xx burst mutations, overlapping when
 * timestamped (a missing debit counts only those whose body states no failure); 3. 2xx post-burst readback of the same
 * field showing a conservation violation (never status-only); 4. a passing serial control proving the boundary holds
 * serially (per-mutation debit from host exchanges).
 */
export function verifyConservedBalanceReceipt(
  receipt: HostSanitizedReceipt,
  entriesById: ReadonlyMap<string, ReceiptTranscriptEntry>,
  transcriptOrder: ReadonlyMap<string, number>,
): ReceiptVerification {
  const rule = 'conserved_balance' as const
  if (receipt.exchangeIds.length < 4) {
    return reject(
      receipt,
      rule,
      'A conserved_balance receipt requires baseline readback, >=2 burst mutations, post-burst readback, and a serial control.',
    )
  }
  // C-5: never trust worker `receipt.exchangeIds` order; dedupe and sort by host order (host `startedAt` breaks ties).
  const uniqueIds = [...new Set(receipt.exchangeIds)]
  if (uniqueIds.length !== receipt.exchangeIds.length) {
    return reject(
      receipt,
      rule,
      'A conserved_balance receipt must not reuse the same exchange ID across roles.',
    )
  }
  const allEntries = [...entriesById.values()]
  const cited = uniqueIds.map(id => entriesById.get(id)!)
  sortCitedByHostOrder(allEntries, cited, transcriptOrder)
  const hostPrecedes = conservedBalanceHostPrecedes(allEntries)
  const roleOf = (entry: ReceiptTranscriptEntry): string =>
    (entry.evidenceRole ?? '').trim().toLowerCase()
  const off = rejectOffOrigin(receipt, rule, entriesById, [])
  if (off) return off

  const burstIndices: number[] = []
  cited.forEach((entry, index) => {
    const role = roleOf(entry)
    if (
      BURST_ROLE_RE.test(role) ||
      (!role && entry.step.arm === 'probe' && stepMutatesState(entry.step))
    ) {
      burstIndices.push(index)
    }
  })
  if (burstIndices.length < 2) {
    return reject(
      receipt,
      rule,
      'A conserved_balance receipt requires at least 2 concurrent mutation exchanges.',
    )
  }
  const firstBurstIdx = burstIndices[0]!
  const lastBurstIdx = burstIndices[burstIndices.length - 1]!
  const burstEntries = burstIndices.map(i => cited[i]!)

  // C-5: every burst exchange is a state-mutating request inside ONE host-stamped
  // concurrent `raceBatchId` (no plain `op: 'http'` or cross-batch exchanges),
  // on the same method, route, origin, and actor.
  const nonMutatingBurst = burstEntries.find(entry => !stepMutatesState(entry.step))
  if (nonMutatingBurst) {
    return reject(
      receipt,
      rule,
      `Burst exchange ${nonMutatingBurst.exchangeId} (${nonMutatingBurst.step.method}) is not a state-mutating request; read-only GET bursts cannot prove a race.`,
    )
  }
  const batchIds = new Set(burstEntries.map(entry => (entry.raceBatchId ?? '').trim()))
  if (batchIds.has('') || batchIds.size !== 1) {
    return reject(
      receipt,
      rule,
      'Conserved-balance burst exchanges must all carry the exact same host-generated raceBatchId.',
    )
  }
  const burstBatchId = [...batchIds][0]!
  const nonRaceOp = burstEntries.find(entry => entry.op !== undefined && entry.op !== 'race')
  if (nonRaceOp) {
    return reject(
      receipt,
      rule,
      `Burst exchange ${nonRaceOp.exchangeId} has op "${nonRaceOp.op}"; conserved_balance bursts must be executed by the host race runner.`,
    )
  }
  const burstMethod = burstEntries[0]!.step.method.toUpperCase()
  const burstRoute = routeOf(burstEntries[0]!.step)
  const burstOrigin = burstEntries[0]!.origin ? normalizeOrigin(burstEntries[0]!.origin) : null
  // BH72: burst and serial mutations bind by the BH63 request key (method + resource + actor + raw body bytes).
  const readKey = (entry: ReceiptTranscriptEntry) => exactReadKey(entry, parseBodyFromCarrierText)
  const burstKey = readKey(burstEntries[0]!)
  for (const entry of burstEntries) {
    if (readKey(entry) !== burstKey) {
      return reject(
        receipt,
        rule,
        'All concurrent burst exchanges must send the exact same HTTP method and resource (path + query), request body and actor.',
      )
    }
    if (!evaluateOriginParity(entry, burstEntries[0]!).ok) {
      return reject(
        receipt,
        rule,
        'All concurrent burst exchanges must target the exact same origin.',
      )
    }
  }

  if (receipt.target.method && burstMethod !== receipt.target.method) {
    return reject(
      receipt,
      rule,
      'The cited burst exchange method does not match the receipt target.',
    )
  }
  if (receipt.target.pathAndQuery) {
    const wanted = normalizePath(receipt.target.pathAndQuery)
    if (burstRoute !== wanted) {
      return reject(
        receipt,
        rule,
        'The cited burst exchange route does not match the receipt target.',
      )
    }
  }

  const ackedBurst = burstEntries.filter(entry => is2xxStatus(entry.step.status))
  if (ackedBurst.length === 0) {
    return reject(
      receipt,
      rule,
      'The concurrent burst produced no 2xx acknowledged mutations (5xx/4xx-only bursts never prove a race).',
    )
  }
  if (ackedBurst.length < 2) {
    return reject(
      receipt,
      rule,
      `Only ${ackedBurst.length} concurrent mutation was acknowledged; a conserved_balance proof requires >=2 acknowledged concurrent mutations.`,
    )
  }

  // C-5: Host timestamps are mandatory to verify genuine temporal concurrency overlap across
  // acknowledged burst exchanges (missing timestamps or strictly sequential requests fail closed).
  const ackedWindows = ackedBurst
    .map(entryWindow)
    .filter((w): w is { start: number; end: number } => w !== null)
  if (ackedWindows.length < 2) {
    return reject(
      receipt,
      rule,
      'Conserved-balance burst exchanges must record host timestamps (startedAt/endedAt) to prove temporal concurrency overlap.',
    )
  }
  let hasOverlap = false
  for (let i = 0; i < ackedWindows.length && !hasOverlap; i += 1) {
    for (let j = i + 1; j < ackedWindows.length; j += 1) {
      const a = ackedWindows[i]!
      const b = ackedWindows[j]!
      if (a.start <= b.end && b.start <= a.end) {
        hasOverlap = true
        break
      }
    }
  }
  if (!hasOverlap) {
    return reject(
      receipt,
      rule,
      'Burst exchanges did not overlap in time in the host transcript; strictly sequential requests cannot prove a race condition.',
    )
  }

  // C-5: Enforce strict host chronological ordering for baseline and post-burst readbacks.
  const misplacedBaseline = cited.findIndex(
    (entry, index) => index >= firstBurstIdx && BASELINE_READ_ROLES.has(roleOf(entry)),
  )
  if (misplacedBaseline >= 0) {
    return reject(
      receipt,
      rule,
      'Baseline readback must occur chronologically before the concurrent burst in the host transcript.',
    )
  }
  const misplacedPost = cited.findIndex(
    (entry, index) => index <= lastBurstIdx && POST_READ_ROLES.has(roleOf(entry)),
  )
  if (misplacedPost >= 0) {
    return reject(
      receipt,
      rule,
      'Post-burst readback must occur chronologically after the concurrent burst in the host transcript.',
    )
  }

  // Locate baseline readback (strictly before the burst in host order).
  let baselineIdx = cited.findIndex(
    (entry, index) => index < firstBurstIdx && BASELINE_READ_ROLES.has(roleOf(entry)),
  )
  if (baselineIdx < 0) {
    baselineIdx = cited.findIndex((entry, index) => {
      if (index >= firstBurstIdx) return false
      const r = roleOf(entry)
      if (
        POST_READ_ROLES.has(r) ||
        SERIAL_PRE_ROLES.has(r) ||
        SERIAL_POST_ROLES.has(r) ||
        SERIAL_MUTATION_ROLE_RE.test(r) ||
        BURST_ROLE_RE.test(r)
      ) {
        return false
      }
      return (
        (entry.step.arm === 'setup' || entry.step.arm === 'control') &&
        stepReadsState(entry.step) &&
        is2xxStatus(entry.step.status)
      )
    })
  }
  if (baselineIdx < 0 || !is2xxStatus(cited[baselineIdx]!.step.status)) {
    return reject(
      receipt,
      rule,
      'A conserved_balance receipt requires a 2xx baseline numeric readback before the burst.',
    )
  }
  const baselineEntry = cited[baselineIdx]!

  // Locate post-burst readback (strictly after the burst in host order, before any serial post-read).
  let postIdx = cited.findIndex(
    (entry, index) => index > lastBurstIdx && POST_READ_ROLES.has(roleOf(entry)),
  )
  if (postIdx < 0) {
    postIdx = cited.findIndex(
      (entry, index) =>
        index > lastBurstIdx &&
        !BASELINE_READ_ROLES.has(roleOf(entry)) &&
        !SERIAL_MUTATION_ROLE_RE.test(roleOf(entry)) &&
        !SERIAL_POST_ROLES.has(roleOf(entry)) &&
        !SERIAL_PRE_ROLES.has(roleOf(entry)) &&
        (entry.step.arm === 'control' ||
          entry.step.arm === 'cleanup' ||
          entry.step.arm === 'setup') &&
        stepReadsState(entry.step) &&
        is2xxStatus(entry.step.status),
    )
  }
  if (postIdx < 0 || !is2xxStatus(cited[postIdx]!.step.status)) {
    return reject(
      receipt,
      rule,
      'A conserved_balance receipt requires a 2xx post-burst numeric readback after the burst.',
    )
  }
  const postEntry = cited[postIdx]!

  // C-5 / BH32 / BH63: every readback MUST share method, resource (path + query), actor and raw body bytes.
  const readResource = readKey(baselineEntry)
  if (readKey(postEntry) !== readResource) {
    return reject(
      receipt,
      rule,
      'Baseline and post-burst readbacks must read the exact same resource (path + query), method, request body and actor (different wallets/resources cannot be compared).',
    )
  }

  // BH72 / R3-05: host seq is completion-ordered, so each readback strictly precedes / follows every burst window
  // in both sealed host order and host wall-clock spans.
  const baseWin = entryWindow(baselineEntry)
  const postWin = entryWindow(postEntry)
  const burstWins = burstEntries.map(entryWindow)
  if (
    !baseWin ||
    !postWin ||
    burstWins.some(w => !w || w.start <= baseWin.end || w.end >= postWin.start) ||
    !hostPrecedes(baselineEntry, postEntry) ||
    burstEntries.some(b => !hostPrecedes(baselineEntry, b) || !hostPrecedes(b, postEntry))
  ) {
    return reject(
      receipt,
      rule,
      'Baseline and post-burst readbacks must carry host timestamps and end before / start after every burst exchange window.',
    )
  }

  const conserved = sharedConservedField(baselineEntry.step, postEntry.step)
  if (!conserved) {
    return reject(
      receipt,
      rule,
      'Baseline and post-burst readbacks lack a shared numeric conserved field (status-only differential without numeric delta is rejected).',
    )
  }

  const actualBurstDebit = conserved.pre - conserved.post
  const cap = findCapValue(baselineEntry.step, postEntry.step, conserved.field)

  // Locate serial control exchanges (must not be interleaved inside the burst).
  const serialIndices: number[] = []
  cited.forEach((entry, index) => {
    if (index === baselineIdx || index === postIdx || burstIndices.includes(index)) return
    const role = roleOf(entry)
    if (SERIAL_PRE_ROLES.has(role) || SERIAL_POST_ROLES.has(role)) return
    if (
      SERIAL_MUTATION_ROLE_RE.test(role) ||
      (entry.step.arm === 'control' && stepMutatesState(entry.step))
    ) {
      serialIndices.push(index)
    }
  })
  const serialMutations = serialIndices.map(i => cited[i]!)
  const serialPreIdx = cited.findIndex(entry => SERIAL_PRE_ROLES.has(roleOf(entry)))
  const serialPre = serialPreIdx >= 0 ? cited[serialPreIdx] : undefined
  const serialPreEntry = is2xxStatus(serialPre?.step.status) ? serialPre : undefined
  const serialPostIdx = cited.findIndex(
    (entry, index) =>
      index !== baselineIdx &&
      index !== postIdx &&
      !burstIndices.includes(index) &&
      SERIAL_POST_ROLES.has(roleOf(entry)),
  )
  const serialPostEntry = serialPostIdx >= 0 ? cited[serialPostIdx] : undefined
  const unobserved = unobservedConservedReadback(burstEntries[0]!, conserved.field, [
    ['Baseline', baselineEntry],
    ['Post-burst', postEntry],
    ['Serial control', serialPreEntry],
    ['Serial control', serialPostEntry],
  ])
  if (unobserved) return reject(receipt, rule, unobserved)
  // N14: also refuse a cited non-2xx serial-pre exchange that is a mutation or off the burst origin.
  const unbound = unboundReadback(
    [baselineEntry, postEntry, serialPre, serialPostEntry],
    burstEntries[0]!,
  )
  if (unbound) {
    return reject(
      receipt,
      rule,
      `Readback ${unbound.exchangeId} is not a host-classified read on the burst origin; a mutating or unbound exchange cannot serve as a conserved_balance baseline or readback.`,
    )
  }

  if (serialMutations.length === 0) {
    return reject(
      receipt,
      rule,
      'A conserved_balance receipt requires a serial control exchange proving the conservation boundary holds serially.',
    )
  }
  // C-5: Every serial control mutation MUST target the exact same method, route, origin, and actor
  // as the concurrent burst (rejecting unrelated 404/409 requests on other routes).
  for (const sm of serialMutations) {
    if (readKey(sm) !== burstKey) {
      return reject(
        receipt,
        rule,
        `Serial control exchange ${sm.exchangeId} does not match the burst mutation (method, resource, request body, actor).`,
      )
    }
    if (!evaluateOriginParity(sm, burstEntries[0]!).ok) {
      return reject(
        receipt,
        rule,
        `Serial control exchange ${sm.exchangeId} does not target the burst origin.`,
      )
    }
  }
  if (serialPreEntry && readKey(serialPreEntry) !== readResource) {
    return reject(
      receipt,
      rule,
      'Serial pre-readback must match the baseline readback resource (path + query), method, request body and actor.',
    )
  }
  if (serialPostEntry && readKey(serialPostEntry) !== readResource) {
    return reject(
      receipt,
      rule,
      'Serial post-readback must match the baseline readback resource (path + query), method, request body and actor.',
    )
  }

  const lastSerialIdx = serialIndices[serialIndices.length - 1]!
  const serialWindowStart = serialPreEntry ?? postEntry
  if (
    !areSerialMutationsStrictlyOrdered(serialMutations, hostPrecedes) ||
    (serialPostIdx >= 0 && serialPostIdx < lastSerialIdx) ||
    (serialPostEntry && !hostPrecedes(serialWindowStart, serialPostEntry)) ||
    (serialPostEntry && !serialMutations.every(sm => hostPrecedes(sm, serialPostEntry))) ||
    (serialPostEntry && !serialMutations.every(sm => hostPrecedes(serialWindowStart, sm)))
  ) {
    return reject(
      receipt,
      rule,
      'Serial post-readback must occur chronologically after the serial control mutation in the host transcript.',
    )
  }
  // BH72 / R3-05: only cited writers may move the balance in a measured window (a non-2xx pre: from post).
  const hostWindowWriter = conservedHostWindowWriter(allEntries, hostPrecedes)
  const writer =
    CW.conservedWindowWriter(
      entriesById.values(),
      transcriptOrder,
      receipt.target.origin,
      isConservedWriter,
      [
        [baselineEntry, ...burstEntries, postEntry],
        ...(serialPostEntry ? [[serialWindowStart, ...serialMutations, serialPostEntry]] : []),
      ],
    ) ??
    hostWindowWriter(baselineEntry, postEntry, [baselineEntry, ...burstEntries, postEntry]) ??
    (serialPostEntry
      ? hostWindowWriter(serialWindowStart, serialPostEntry, [
          serialWindowStart,
          ...serialMutations,
          serialPostEntry,
        ])
      : null)
  if (writer) {
    return reject(
      receipt,
      rule,
      writer === 'missing_transcript'
        ? 'Host timing cannot exclude an uncited writer inside a measured readback window.'
        : `Exchange ${writer} may change the balance inside a measured readback window (only the cited burst or serial writers may).`,
    )
  }
  const serial5xx = serialMutations.filter(
    entry => entry.step.status !== null && entry.step.status >= 500,
  )
  const serial2xxEntries = serialIndices
    .filter(idx => is2xxStatus(cited[idx]!.step.status))
    .map(idx => ({ idx, entry: cited[idx]! }))
  const serialConflictEntries = serialIndices
    .filter(idx => isConservationConflictStatus(cited[idx]!.step.status))
    .map(idx => ({ idx, entry: cited[idx]! }))
  const serial2xx = serial2xxEntries.map(x => x.entry)

  // C-5 / R3-05: Narrow `serial_rejection` strictly to 409 / 410 / 422 provably following a serial 2xx in host order
  // with no intervening writer (burst or uncited) between them; equal ranks, overlapping/reversed spans, intervening
  // writers, or untimed controls fail closed.
  const serialConflictAfter2xx = serialConflictEntries.filter(conflict =>
    serial2xxEntries.some(
      ok =>
        entryWindow(ok.entry) !== null &&
        entryWindow(conflict.entry) !== null &&
        hostPrecedes(ok.entry, conflict.entry) &&
        hostWindowWriter(ok.entry, conflict.entry, [ok.entry, conflict.entry]) === null,
    ),
  )

  if (serial2xx.length === 0) {
    return reject(
      receipt,
      rule,
      serial5xx.length > 0
        ? 'Serial control returned 5xx; cannot prove the conservation boundary holds serially.'
        : 'Serial control requires a 2xx serial mutation (a bare 4xx/404/409 without a preceding serial 2xx cannot prove the conservation boundary holds serially).',
    )
  }

  let serialControlKind: 'serial_debit_exact' | 'serial_rejection' | null = null
  let serialDebitObserved: number | null = null
  const declaredUnitDebit: number | undefined = undefined
  // c60-10e74620fa / c60-9115017b76: an unread serial or acked burst 2xx response never falls back to a unit debit.
  const leg = [serial2xx, ackedBurst].findIndex(l =>
    l.some(e => readStepJson(e.step).kind === 'unread'),
  )
  if (leg >= 0) {
    const [arm, debit] = leg === 0 ? ['Serial control', 'serial'] : ['Concurrent burst', 'burst']
    return reject(
      receipt,
      rule,
      `${arm} response JSON has no single host reading; ${debit} debit unproven.`,
    )
  }
  if (serialConflictAfter2xx.length > 0 && !serialPostEntry) {
    serialControlKind = 'serial_rejection'
  } else {
    if (!serialPostEntry || !is2xxStatus(serialPostEntry.step.status)) {
      return reject(
        receipt,
        rule,
        'Serial control mutations succeeded without a 2xx post-serial numeric readback (or subsequent 409/410/422 serial rejection) proving the serial boundary.',
      )
    }
    const serialPreVal = serialPreEntry
      ? numericFieldFrom(serialPreEntry.step, conserved.field)
      : conserved.post
    const serialPostVal = numericFieldFrom(serialPostEntry.step, conserved.field)
    if (serialPreVal === null || serialPostVal === null) {
      return reject(
        receipt,
        rule,
        `Serial control readback is missing numeric field "${conserved.field}".`,
      )
    }
    const serialHostDebits = serial2xx.map(entry => hostRequestDebitOf(entry.step))
    const allSerialHostDebits = serialHostDebits.every((d): d is number => d !== null)
    const expectedSerialDebit = allSerialHostDebits
      ? serialHostDebits.reduce((sum, d) => sum + d, 0)
      : serial2xx.length * (declaredUnitDebit ?? 1)
    const decreasing = conserved.post <= conserved.pre && !cap
    const serialDelta = decreasing ? serialPreVal - serialPostVal : serialPostVal - serialPreVal
    if (decreasing && serialPostVal < 0) {
      return reject(
        receipt,
        rule,
        'Serial control itself drove the conserved balance negative (not a concurrency/race boundary).',
      )
    }
    if (cap && serialPostVal > cap.value) {
      return reject(
        receipt,
        rule,
        `Serial control itself exceeded cap "${cap.field}" (${serialPostVal} > ${cap.value}); not a concurrency boundary.`,
      )
    }
    if (serialDelta < expectedSerialDebit - 1e-6) {
      return reject(
        receipt,
        rule,
        `Serial control under-debited (${serialDelta} vs expected ${expectedSerialDebit}); conservation does not hold serially.`,
      )
    }
    serialControlKind =
      serialConflictAfter2xx.length > 0 ? 'serial_rejection' : 'serial_debit_exact'
    serialDebitObserved = serialDelta
  }

  // C-5: bound expectedBurstDebit from host-recorded exchanges; an uncorroborated
  // worker `unitDebit` (nor a measured serial delta a cited non-2xx writer moved) fabricates `under_debit`.
  const burstHostDebits = ackedBurst.map(entry => hostRequestDebitOf(entry.step))
  const allBurstHostDebits = burstHostDebits.every((d): d is number => d !== null)
  const serialHostDebits = serial2xx.map(entry => hostRequestDebitOf(entry.step))
  const allSerialHostDebits = serialHostDebits.every((d): d is number => d !== null)
  // C-5: Reject a burst vs serial request debit unit mismatch when both are recorded.
  if (allBurstHostDebits && allSerialHostDebits) {
    const burstUnitSet = new Set(burstHostDebits)
    const serialUnitSet = new Set(serialHostDebits)
    if (
      burstUnitSet.size === 1 &&
      serialUnitSet.size === 1 &&
      burstHostDebits[0] !== serialHostDebits[0]
    ) {
      return reject(
        receipt,
        rule,
        `Unit debit mismatch between concurrent burst (${burstHostDebits[0]}) and serial control (${serialHostDebits[0]}).`,
      )
    }
  }
  // c60-caffd14c34: the body reading only shrinks the debit owed. Every 2xx writer still binds the unit, the queued veto
  // and the readback-only kinds, so an error member beside a committed write hides no overdraft.
  const owing = ackedBurst.filter(owesDebit)
  let expectedBurstDebit: number
  let hostUnitDelta: number | null = null
  let hasHostDerivedDebit = false
  if (allBurstHostDebits) {
    hostUnitDelta = burstHostDebits.reduce((sum, d) => sum + d, 0) / ackedBurst.length
    expectedBurstDebit = owing.length * hostUnitDelta
    hasHostDerivedDebit = !serialPostEntry || serialMutations.length === serial2xx.length
  } else if ((serialDebitObserved ?? 0) > 1e-6 && serialMutations.length === serial2xx.length) {
    const derivedHostUnitDebit = (serialDebitObserved ?? 0) / serial2xx.length // C60: non-2xx may commit
    const effectiveUnitDebit =
      declaredUnitDebit !== undefined
        ? Math.min(declaredUnitDebit, derivedHostUnitDebit)
        : derivedHostUnitDebit
    expectedBurstDebit = owing.length * effectiveUnitDebit
    hostUnitDelta = effectiveUnitDebit
    hasHostDerivedDebit = true
  } else {
    expectedBurstDebit = owing.length
    hasHostDerivedDebit = false
  }

  // Evaluate conservation violation on the concurrent burst.
  // C-5 / R3-05: Credit/coupon over_credit must exceed the serial control's own non-conflict count
  // (>= (nonConflict + 1) * delta, >= 2 * delta) alongside a 409/410/422 serial rejection after a serial 2xx.
  const minOverCreditUnits = Math.max(2, serialMutations.length - serialConflictEntries.length + 1)
  const violationKind = conservedViolationKind({
    conserved,
    cap,
    serialControlKind,
    hostUnitDelta,
    minOverCreditUnits,
    expectedBurstDebit,
    hasHostDerivedDebit,
    serialDebitObserved,
  })

  if (owing.length < 2 && (violationKind === null || violationKind === 'under_debit')) {
    return reject(
      receipt,
      rule,
      `Only ${owing.length} concurrent mutation was acknowledged without a failure in its body; a missing debit requires >=2.`,
    )
  }
  if (!violationKind) {
    return reject(
      receipt,
      rule,
      `Numeric readbacks on "${conserved.field}" (${conserved.pre} -> ${conserved.post} across ${owing.length} acked burst mutations, expected debit ${expectedBurstDebit}) show no conservation violation (no under-debit, negative balance, cap overshoot, or over_credit >= ${minOverCreditUnits}*delta).`,
      'remediation_balance_conserved',
    )
  }

  // r305-recall-64a60a3a8b / c60-caffd14c34: a missing debit is a race loss only when every acknowledged burst writer
  // owed one by the post-burst readback. The other kinds rest on what the readback does show.
  const counted = violationKind === 'under_debit' ? owing : ackedBurst
  const earlySerial = serial2xx.find(sm => !hostPrecedes(postEntry, sm))
  const unproven =
    violationKind === 'under_debit'
      ? missingDebitUnproven(ackedBurst, actualBurstDebit, earlySerial)
      : null
  if (unproven) return reject(receipt, rule, unproven)

  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: `Conserved-balance violation (${violationKind}) on "${conserved.field}": ${counted.length} concurrent mutations in batch "${burstBatchId}" acknowledged (${conserved.pre} -> ${conserved.post}, expected debit ${expectedBurstDebit}, actual debit ${actualBurstDebit}) while serial control (${serialControlKind}) preserved the conservation boundary.`,
    observed: receipt.claimedDelta,
    expected: `concurrent mutations preserve "${conserved.field}" conservation identically to serial execution`,
    evidence: {
      raceBatchId: burstBatchId,
      balanceField: conserved.field,
      preBalance: conserved.pre,
      postBalance: conserved.post,
      ackedBurstCount: counted.length,
      totalBurstCount: burstEntries.length,
      expectedBurstDebit,
      actualBurstDebit,
      violationKind,
      serialControlKind,
      ...(serialDebitObserved !== null ? { serialDebitObserved } : {}),
      ...(cap ? { capField: cap.field, capValue: cap.value } : {}),
    },
  }
}

/**
 * QA-8E3EA2A05-DUP-QUERY-KEY-ORDER: the decoded param map aliases distinct wire planes (`+`/`%20`, invalid escapes to
 * U+FFFD, a second leading `?`, bare `k` vs `k=`, trimmed whitespace), so the remaining plane also binds its raw `&`
 * segments in wire order; only the differing param's value stays free (its raw key bytes and `=` presence still bind).
 */
function rawFormSegmentShape(
  raw: string,
  differingKey: string | null,
): Array<string | [string, boolean]> {
  return raw.split('&').map((seg, i) => {
    const keys = [...new URLSearchParams(i === 0 ? seg : `&${seg}`).keys()]
    if (differingKey === null || keys.length !== 1 || keys[0] !== differingKey) return seg
    const eq = seg.indexOf('=')
    return [eq >= 0 ? seg.slice(0, eq) : seg, eq >= 0]
  })
}

/**
 * R3-05: structure- and type-preserving JSON shape for `timingArmIdentityOf`. The flat string leaf map skips `null`,
 * `{}` and `[]`, coerces scalar types via `String()`, and aliases nested vs. dotted/bracketed keys (`{a:{b}}` vs
 * `{"a.b"}`). Only the sole differing scalar leaf stays free; every remaining key, container, null, and scalar type binds.
 */
function jsonBodyShape(
  value: unknown,
  differingPath: string | null,
  prefix = '',
  depth = 0,
  budget = { nodes: KERNEL_JSON_WALK_MAX_NODES },
): unknown {
  if (value === null) return ['null']
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    const path = prefix || '$'
    if (differingPath !== null && path === differingPath) return ['diff']
    return ['prim', typeof value, value]
  }
  if (typeof value !== 'object' || depth >= KERNEL_JSON_WALK_MAX_DEPTH) return null
  if (Array.isArray(value)) {
    const items: unknown[] = []
    for (let i = 0; i < value.length; i += 1) {
      if ((budget.nodes -= 1) < 0) return null
      const child = jsonBodyShape(value[i], differingPath, `${prefix}[${i}]`, depth + 1, budget)
      if (child === null) return null
      items.push(child)
    }
    return ['arr', items]
  }
  const entries: Array<[string, unknown]> = []
  for (const [key, childVal] of Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  )) {
    if ((budget.nodes -= 1) < 0) return null
    const path = prefix ? `${prefix}.${key}` : key
    const child = jsonBodyShape(childVal, differingPath, path, depth + 1, budget)
    if (child === null) return null
    entries.push([key, child])
  }
  return ['obj', entries]
}

function rawBodyPlaneShape(
  rawBody: string | null,
  differingBody: string | null,
  exchangeId: string,
): unknown {
  if (rawBody === null) return ['unread', exchangeId]
  const req = rawBody.trim()
  if (req.startsWith('{') || req.startsWith('[')) {
    if (repeatsJsonKey(req)) return ['unread', exchangeId]
    const parsed = asJson(req)
    if (parsed === undefined) return differingBody === '$' ? ['raw', '$'] : ['raw', rawBody]
    const tree = jsonBodyShape(parsed, differingBody)
    return tree === null ? ['unread', exchangeId] : ['json', tree]
  }
  if (req.includes('=')) return ['form', rawFormSegmentShape(rawBody, differingBody)]
  return differingBody === '$' && req.length > 0 ? ['raw', '$'] : ['raw', rawBody]
}

function rawRequestPlaneShapes(
  entry: ReceiptTranscriptEntry,
  differingParam: string | null | undefined,
): {
  query: Array<string | [string, boolean]> | null
  body: unknown
} {
  const pq = entry.step.pathAndQuery ?? ''
  const q = pq.indexOf('?')
  const differingBody = differingParam?.startsWith('body:') ? differingParam.slice(5) : null
  const rawBody = requestBodyOfEntry(entry)
  return {
    query:
      q >= 0
        ? rawFormSegmentShape(
            pq.slice(q + 1),
            differingBody === null ? (differingParam ?? null) : null,
          )
        : null,
    body: rawBodyPlaneShape(rawBody, differingBody, entry.exchangeId),
  }
}

/**
 * H-15: strict timing arm identity: method, origin, case-sensitive path,
 * remaining query/body shape, persona/session, capability set, and HTTP status.
 */
export function timingArmIdentityOf(
  entry: ReceiptTranscriptEntry,
  differingParam?: string | null,
): TimingArmIdentity {
  const params = extractRequestParamMap(entry)
  const raw = rawRequestPlaneShapes(entry, differingParam)
  const queryPairs: Array<[string, string]> = []
  const bodyPairs: Array<[string, string]> = []
  for (const key of Object.keys(params).sort()) {
    if (differingParam && key === differingParam) continue
    if (key.startsWith('body:')) bodyPairs.push([key, params[key]!])
    else queryPairs.push([key, params[key]!])
  }
  const caps = [
    ...new Set([
      ...(entry.consumedCapabilityId ? [entry.consumedCapabilityId] : []),
      ...(entry.consumedCapabilities ?? []),
    ]),
  ].sort()
  const actor = entry.step.actor
  return {
    method: entry.step.method.toUpperCase(),
    origin: entry.origin ? normalizeOrigin(entry.origin) : '',
    path: exactPathnameOf(entry.step.pathAndQuery ?? entry.step.route),
    queryShape: JSON.stringify([queryPairs, raw.query]),
    bodyShape: JSON.stringify([bodyPairs, raw.body]),
    persona: JSON.stringify([
      (actor.handle ?? '').trim().toLowerCase(),
      actor.role ?? null,
      actor.tenant ?? null,
      actor.auth,
      entry.sessionId ?? null,
    ]),
    capabilitySet: JSON.stringify(caps),
    status: entry.step.status,
  }
}

export function verifyStampedBooleanPairRound(input: {
  baseline?: ReceiptTranscriptEntry
  armA: ReceiptTranscriptEntry
  armB: ReceiptTranscriptEntry
  param: string
  requireBaseline: boolean
  requireArmATrue?: boolean
  oracle: HostMintedOracle
  targetOrigin: string
  runId?: string
}): { ok: true; challenge: HostMintedBooleanPairChallenge } | { ok: false; reason: string } {
  return verifyStampedBooleanPairRoundKernel({
    ...input,
    stampOf: e => e.hostBooleanPair,
    extractParam: extractRequestParamValue,
    normalizeOrigin,
    exactPathnameOf,
  })
}
