/**
 * `query_differential` arm resolution for `CodingProveHost.settleQueryDifferential` (`layer: verify`).
 *
 * Matches host-minted `booleanOperands` records (or `booleanPair` records, via `resolveBooleanPairArms`) to the
 * round's recorded exchanges and enforces strict byte-envelope + same-actor parity before any kernel dispatch:
 *   - order: a record's baseline was sent strictly BEFORE both of its arms (`baseline.seq < true.seq / false.seq`);
 *   - record isolation: an exchange matched by one record (arm or baseline) is never re-matched by another record;
 *   - role-tag fallback: a `trueArm` / `falseArm` tag only matches a request carrying one of THAT record's handles;
 *   - same actor: every compared arm (both pairs + baseline) shares one persona + credential fingerprint. The host's
 *     replayed second pair re-sends each arm as its own recorded persona, so it inherits the checked actor.
 */
import {
  armActorParityFailure,
  byteParityRequestOf,
  resolveBooleanPairArms,
  verifyByteEnvelopeArmParity,
  type BooleanOperandsMintRecord,
  type BooleanPairRecordView,
} from './prove-byte-parity.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

interface MatchedBooleanOperandsRow {
  readonly rec: BooleanOperandsMintRecord
  readonly baselineEx: RecordedProveExchange
  readonly trueEx: RecordedProveExchange
  readonly falseEx: RecordedProveExchange
}

interface CandidateRow {
  readonly rec: BooleanOperandsMintRecord
  readonly trueEx: RecordedProveExchange | undefined
  readonly falseEx: RecordedProveExchange | undefined
  readonly baselineEx: RecordedProveExchange | undefined
}

interface ArmsRejection {
  readonly ok: false
  readonly failedStage: string
  readonly reasonCode: string
  readonly hint: string
  readonly path?: string | undefined
}

type ResolveBooleanOperandsResult =
  | {
      readonly ok: true
      readonly first: MatchedBooleanOperandsRow
      readonly second?: MatchedBooleanOperandsRow | undefined
      readonly inUrlOrBody: boolean
    }
  | ArmsRejection

const TRUE_ARM_TAGS: ReadonlySet<string> = new Set(['trueArm', 'true'])
const FALSE_ARM_TAGS: ReadonlySet<string> = new Set(['falseArm', 'false'])

/** True when `baseline` was sent strictly before every present arm. */
const precedesArms = (
  baseline: RecordedProveExchange,
  ...arms: readonly (RecordedProveExchange | undefined)[]
): boolean => arms.every(arm => !arm || baseline.seq < arm.seq)

/**
 * Match ONE record against the exchanges no earlier record claimed. Handle-carrying arms win; a role-tag fallback
 * requires the tagged request to carry one of this record's own handles. The baseline (tagged first, else an
 * untagged same-path request carrying neither arm handle) must precede both arms.
 */
function matchOperandRow(
  rec: BooleanOperandsMintRecord,
  exchanges: readonly RecordedProveExchange[],
  claimed: ReadonlySet<RecordedProveExchange>,
): CandidateRow {
  const carries = (e: RecordedProveExchange, h: string) => e.usedHandles.includes(h)
  const carriesRecord = (e: RecordedProveExchange) =>
    [rec.aHandle, rec.bEqualHandle, rec.bUnequalHandle].some(h => carries(e, h))
  const free = exchanges.filter(e => !claimed.has(e))
  const trueEx =
    free.find(e => carries(e, rec.bEqualHandle) && !carries(e, rec.bUnequalHandle)) ??
    free.find(e => e.roleTag !== undefined && TRUE_ARM_TAGS.has(e.roleTag) && carriesRecord(e))
  const falseEx =
    free.find(
      e => e !== trueEx && carries(e, rec.bUnequalHandle) && !carries(e, rec.bEqualHandle),
    ) ??
    free.find(
      e =>
        e !== trueEx &&
        e.roleTag !== undefined &&
        FALSE_ARM_TAGS.has(e.roleTag) &&
        carriesRecord(e),
    )
  const baselineSlot = (e: RecordedProveExchange) =>
    e !== trueEx &&
    e !== falseEx &&
    (!trueEx || e.path === trueEx.path) &&
    precedesArms(e, trueEx, falseEx)
  // Untagged, only the LATEST earlier request of the true arm's own method + actor (persona and credential) stands
  // in for the baseline: an earlier setup write on the same path is never the clean baseline.
  const sameRequestShape = (e: RecordedProveExchange) =>
    !trueEx ||
    (e.method === trueEx.method &&
      e.actorPersona === trueEx.actorPersona &&
      e.credentialFingerprint === trueEx.credentialFingerprint)
  const baselineEx =
    free.find(e => e.roleTag === 'baseline' && baselineSlot(e)) ??
    free.findLast(
      e =>
        baselineSlot(e) &&
        sameRequestShape(e) &&
        !carries(e, rec.bEqualHandle) &&
        !carries(e, rec.bUnequalHandle) &&
        !(
          e.roleTag !== undefined &&
          (TRUE_ARM_TAGS.has(e.roleTag) || FALSE_ARM_TAGS.has(e.roleTag))
        ),
    )
  return { rec, trueEx, falseEx, baselineEx }
}

/** Match records in mint order; every exchange a matched record used is claimed away from later records. */
function matchOperandRows(
  records: readonly BooleanOperandsMintRecord[],
  exchanges: readonly RecordedProveExchange[],
): CandidateRow[] {
  const claimed = new Set<RecordedProveExchange>()
  return records.map(rec => {
    const row = matchOperandRow(rec, exchanges, claimed)
    if (row.trueEx && row.falseEx) {
      claimed.add(row.trueEx)
      claimed.add(row.falseEx)
      if (row.baselineEx) claimed.add(row.baselineEx)
    }
    return row
  })
}

/** Match minted `booleanOperands` records to round exchanges and enforce `verifyByteEnvelopeArmParity`. */
function resolveBooleanOperandArms(
  records: readonly BooleanOperandsMintRecord[],
  exchanges: readonly RecordedProveExchange[],
  targetOrigin: string,
  onCounter?: (name: string, delta?: number) => void,
): ResolveBooleanOperandsResult {
  const rows = matchOperandRows(records, exchanges)
  const first = rows.find(r => r.trueEx && r.falseEx) ?? rows[0]!
  if (!first.trueEx || !first.falseEx) {
    onCounter?.('coding_prove.byte_envelope_parity_checked')
    const missingArms = [first.trueEx ? null : 'trueArm', first.falseEx ? null : 'falseArm']
    return {
      ok: false,
      failedStage: 'missing_minted_operand_handle',
      reasonCode: 'missing_minted_operand_handle',
      hint:
        `Missing minted operand arm(s): ${missingArms.filter(Boolean).join(', ')} — no request carried that ` +
        'arm. trueArm needs ops.a and ops.bEqual; falseArm needs ops.a and ops.bUnequal. Place the minted ' +
        'handles directly in the target query/JSON value slot.',
    }
  }
  const missingBaseline = (path: string): ArmsRejection => ({
    ok: false,
    path,
    failedStage: 'missing_baseline_exchange',
    reasonCode: 'missing_baseline_exchange',
    hint:
      'Missing arm: base — send the clean baseline request (role: "baseline", same method and persona as ' +
      'trueArm) before sending trueArm and falseArm.',
  })
  if (!first.baselineEx) return missingBaseline(first.trueEx.path)

  const checkRow = (row: MatchedBooleanOperandsRow): ArmsRejection | null => {
    const parity = verifyByteEnvelopeArmParity({
      baselineReq: byteParityRequestOf(row.baselineEx),
      trueReq: byteParityRequestOf(row.trueEx),
      falseReq: byteParityRequestOf(row.falseEx),
      handleSpans: {
        trueHandles: [
          { slot: 'ops.a', handle: row.rec.aHandle },
          { slot: 'ops.bEqual', handle: row.rec.bEqualHandle },
        ],
        falseHandles: [
          { slot: 'ops.a', handle: row.rec.aHandle },
          { slot: 'ops.bUnequal', handle: row.rec.bUnequalHandle },
        ],
      },
      targetOrigin,
      onCounter,
    })
    return parity.ok
      ? null
      : {
          ok: false,
          path: row.trueEx.path,
          failedStage: parity.reasonCode,
          reasonCode: parity.reasonCode,
          hint: parity.detail,
        }
  }

  const matchedFirst: MatchedBooleanOperandsRow = {
    rec: first.rec,
    baselineEx: first.baselineEx,
    trueEx: first.trueEx,
    falseEx: first.falseEx,
  }
  const p1 = checkRow(matchedFirst)
  if (p1) return p1

  const second = rows.find(r => r !== first && r.trueEx && r.falseEx)
  let matchedSecond: MatchedBooleanOperandsRow | undefined
  if (second?.trueEx && second.falseEx) {
    // A shared clean baseline still has to precede the second pair's arms.
    const base2 =
      second.baselineEx ??
      (precedesArms(first.baselineEx, second.trueEx, second.falseEx) ? first.baselineEx : undefined)
    if (!base2) return missingBaseline(second.trueEx.path)
    matchedSecond = {
      rec: second.rec,
      baselineEx: base2,
      trueEx: second.trueEx,
      falseEx: second.falseEx,
    }
    const p2 = checkRow(matchedSecond)
    if (p2) return p2
    // Both pairs the kernel compares come from ONE actor (each pair alone passed same-actor parity above).
    const cross = armActorParityFailure([first.trueEx, second.trueEx])
    if (cross) {
      return {
        ok: false,
        path: second.trueEx.path,
        failedStage: cross.reasonCode,
        reasonCode: cross.reasonCode,
        hint: cross.detail,
      }
    }
  }

  const inUrlOrBody = [first.rec.aHandle, first.rec.bEqualHandle].some(
    h =>
      first.trueEx!.rawRequestUrl.includes(h) ||
      (first.trueEx!.rawRequestBody?.includes(h) ?? false),
  )
  return {
    ok: true,
    first: matchedFirst,
    ...(matchedSecond ? { second: matchedSecond } : {}),
    inUrlOrBody,
  }
}

export type ResolveQueryDiffArmsResult =
  | {
      readonly ok: true
      readonly baselineEx: RecordedProveExchange
      readonly trueEx: RecordedProveExchange
      readonly falseEx: RecordedProveExchange
      readonly pair2TrueEx?: RecordedProveExchange | undefined
      readonly pair2FalseEx?: RecordedProveExchange | undefined
      readonly freshOperandReplay?: BooleanOperandsMintRecord | undefined
    }
  | ArmsRejection

/** Single entry for `CodingProveHost.settleQueryDifferential`: routes `booleanPair` or `booleanOperands` through byte parity. */
export function resolveQueryDifferentialArms(
  booleanPairs: readonly BooleanPairRecordView[],
  booleanOperands: readonly BooleanOperandsMintRecord[],
  exchanges: readonly RecordedProveExchange[],
  targetOrigin: string,
  onCounter?: (name: string, delta?: number) => void,
): ResolveQueryDiffArmsResult {
  const hasUsedPair = booleanPairs.some(
    bp =>
      exchanges.some(e => e.usedHandles.includes(bp.trueHandle)) &&
      exchanges.some(e => e.usedHandles.includes(bp.falseHandle)),
  )
  if (!hasUsedPair && booleanOperands.length > 0) {
    const resolved = resolveBooleanOperandArms(booleanOperands, exchanges, targetOrigin, onCounter)
    if (!resolved.ok) return resolved
    return {
      ok: true,
      baselineEx: resolved.first.baselineEx,
      trueEx: resolved.first.trueEx,
      falseEx: resolved.first.falseEx,
      ...(resolved.second
        ? { pair2TrueEx: resolved.second.trueEx, pair2FalseEx: resolved.second.falseEx }
        : resolved.inUrlOrBody
          ? { freshOperandReplay: resolved.first.rec }
          : {}),
    }
  }
  return resolveBooleanPairArms(booleanPairs, exchanges, targetOrigin, onCounter)
}
