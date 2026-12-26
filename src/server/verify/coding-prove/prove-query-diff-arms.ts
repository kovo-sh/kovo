/**
 * `query_differential` arm resolution for `preparations/query-differential.ts` (`layer: verify`).
 *
 * Matches host-minted `booleanOperands` records (or `booleanPair` records, via `resolveBooleanPairArms`) to the
 * round's recorded exchanges and enforces strict byte-envelope + same-actor parity before any kernel dispatch:
 *   - order: a record's baseline was sent strictly BEFORE both of its arms (`baseline.seq < true.seq / false.seq`);
 *   - record isolation: an exchange a VALIDATED record used (arm or baseline) is never re-matched by another record,
 *     and a record that fails validation never shadows a valid later record;
 *   - role-tag fallback: a `trueArm` / `falseArm` tag only matches a request carrying one of THAT record's handles;
 *   - same actor: every compared arm (both pairs + baseline) shares one persona + credential fingerprint. The host's
 *     replayed second pair re-sends each arm as its own recorded persona, so it inherits the checked actor.
 */
import {
  armActorParityFailure,
  byteParityRequestOf,
  resolveBooleanPairArms,
  sharesArmPath,
  verifyByteEnvelopeArmParity,
  type BooleanOperandsMintRecord,
  type BooleanPairBaselineGap,
  type BooleanPairRecordView,
} from './prove-byte-parity.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

declare const actorRequestKey: unique symbol
/** One request as one actor sent it. Two exchanges are repeats of each other only when their keys are equal. */
type ActorRequestKey = string & { readonly [actorRequestKey]: true }

/** The {@link ActorRequestKey} of an exchange: origin, method, target and body, plus the persona and credential. */
export const actorRequestKeyOf = (
  e: Pick<
    RecordedProveExchange,
    | 'origin'
    | 'method'
    | 'pathAndQuery'
    | 'requestBody'
    | 'actorPersona'
    | 'credentialFingerprint'
  >,
): ActorRequestKey =>
  JSON.stringify([
    e.origin,
    e.method.toUpperCase(),
    e.pathAndQuery,
    e.requestBody ?? null,
    e.actorPersona,
    e.credentialFingerprint,
  ]) as ActorRequestKey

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

type BooleanArm = 'true' | 'false'
type ArmRoleTag = 'trueArm' | 'true' | 'falseArm' | 'false'
/** Script role tags naming a boolean arm (the `kovo.http` role vocabulary) -> the arm each one names. */
const ARM_OF_ROLE_TAG: Readonly<Record<ArmRoleTag, BooleanArm>> = {
  trueArm: 'true',
  true: 'true',
  falseArm: 'false',
  false: 'false',
}
const isArmRoleTag = (tag: string | undefined): tag is ArmRoleTag =>
  tag !== undefined && Object.hasOwn(ARM_OF_ROLE_TAG, tag)
/** The boolean arm a role tag names, or null for any other (or absent) tag. */
const armOfRoleTag = (tag: string | undefined): BooleanArm | null =>
  isArmRoleTag(tag) ? ARM_OF_ROLE_TAG[tag] : null

/** True when `baseline` was sent strictly before every present arm. */
const precedesArms = (
  baseline: RecordedProveExchange,
  ...arms: readonly (RecordedProveExchange | undefined)[]
): boolean => arms.every(arm => !arm || baseline.seq < arm.seq)

/**
 * Match ONE record against the exchanges no earlier record claimed. Handle-carrying arms win; a role-tag fallback
 * requires the tagged request to carry one of this record's own handles. The baseline (tagged first, else an
 * untagged request carrying neither arm handle, on the true arm's path outside its handle segments) must precede both arms.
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
    free.find(e => armOfRoleTag(e.roleTag) === 'true' && carriesRecord(e))
  const falseEx =
    free.find(
      e => e !== trueEx && carries(e, rec.bUnequalHandle) && !carries(e, rec.bEqualHandle),
    ) ?? free.find(e => e !== trueEx && armOfRoleTag(e.roleTag) === 'false' && carriesRecord(e))
  const baselineSlot = (e: RecordedProveExchange) =>
    e !== trueEx &&
    e !== falseEx &&
    (!trueEx || sharesArmPath(e, trueEx, [rec.aHandle, rec.bEqualHandle])) &&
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
        armOfRoleTag(e.roleTag) === null,
    )
  return { rec, trueEx, falseEx, baselineEx }
}

const armsRejection = (
  path: string | undefined,
  reasonCode: string,
  hint: string,
): ArmsRejection => ({ ok: false, path, failedStage: reasonCode, reasonCode, hint })

const missingOperandArms = (row: CandidateRow | undefined): ArmsRejection => {
  const missingArms = [row?.trueEx ? null : 'trueArm', row?.falseEx ? null : 'falseArm']
  return armsRejection(
    undefined,
    'missing_minted_operand_handle',
    `Missing minted operand arm(s): ${missingArms.filter(Boolean).join(', ')} — no request carried that ` +
      'arm. trueArm needs ops.a and ops.bEqual; falseArm needs ops.a and ops.bUnequal. Place the minted ' +
      'handles directly in the target query/JSON value slot.',
  )
}

const missingBaseline = (path: string): ArmsRejection =>
  armsRejection(
    path,
    'missing_baseline_exchange',
    'Missing arm: base — send the clean baseline request (kovo.bind({ baseline: res }), same method and persona as ' +
      'trueArm) before sending trueArm and falseArm.',
  )

/**
 * Validate one armed row: its own baseline (else the first validated row's shared clean baseline, when that precedes
 * both arms), byte-envelope parity, and, for a second pair, the same actor as the first pair.
 */
function validateRow(
  row: CandidateRow & {
    readonly trueEx: RecordedProveExchange
    readonly falseEx: RecordedProveExchange
  },
  first: MatchedBooleanOperandsRow | undefined,
  targetOrigin: string,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): { readonly ok: true; readonly row: MatchedBooleanOperandsRow } | ArmsRejection {
  const { rec, trueEx, falseEx } = row
  const sharedBaseline =
    first && precedesArms(first.baselineEx, trueEx, falseEx) ? first.baselineEx : undefined
  const baselineEx = row.baselineEx ?? sharedBaseline
  if (!baselineEx) return missingBaseline(trueEx.path)
  const parity = verifyByteEnvelopeArmParity({
    baselineReq: byteParityRequestOf(baselineEx),
    trueReq: byteParityRequestOf(trueEx),
    falseReq: byteParityRequestOf(falseEx),
    handleSpans: {
      trueHandles: [
        { slot: 'ops.a', handle: rec.aHandle },
        { slot: 'ops.bEqual', handle: rec.bEqualHandle },
      ],
      falseHandles: [
        { slot: 'ops.a', handle: rec.aHandle },
        { slot: 'ops.bUnequal', handle: rec.bUnequalHandle },
      ],
    },
    targetOrigin,
    onCounter,
  })
  // Both pairs the kernel compares come from ONE actor (each pair alone passed same-actor parity).
  const failure = parity.ok ? first && armActorParityFailure([first.trueEx, trueEx]) : parity
  if (failure) return armsRejection(trueEx.path, failure.reasonCode, failure.detail)
  return { ok: true, row: { rec, baselineEx, trueEx, falseEx } }
}

/**
 * Match minted `booleanOperands` records (mint order) to round exchanges and enforce `verifyByteEnvelopeArmParity`.
 * A record claims its exchanges only once it fully validates, and the kernel pairs are the first one or two VALID
 * records: a record matched only by the role-tag fallback that lacks a baseline or fails parity never claims the
 * tagged baseline nor shadows a valid later record. With no valid record, the first armed record's rejection
 * (else the first record's missing arms) is reported.
 */
function resolveBooleanOperandArms(
  records: readonly BooleanOperandsMintRecord[],
  exchanges: readonly RecordedProveExchange[],
  targetOrigin: string,
  onCounter?: (name: string, delta?: number) => void,
): ResolveBooleanOperandsResult {
  const claimed = new Set<RecordedProveExchange>()
  const valid: MatchedBooleanOperandsRow[] = []
  let rejection: ArmsRejection | undefined
  let unarmed: CandidateRow | undefined
  for (const rec of records) {
    if (valid.length === 2) break
    const row = matchOperandRow(rec, exchanges, claimed)
    const { trueEx, falseEx } = row
    if (!trueEx || !falseEx) {
      unarmed ??= row
      continue
    }
    const checked = validateRow({ ...row, trueEx, falseEx }, valid[0], targetOrigin, onCounter)
    if (!checked.ok) {
      rejection ??= checked
      continue
    }
    valid.push(checked.row)
    for (const e of [trueEx, falseEx, checked.row.baselineEx]) claimed.add(e)
  }
  const [first, second] = valid
  if (!first) {
    if (rejection) return rejection
    onCounter?.('coding_prove.byte_envelope_parity_checked')
    return missingOperandArms(unarmed)
  }
  const inUrlOrBody = [first.rec.aHandle, first.rec.bEqualHandle].some(
    h =>
      first.trueEx.rawRequestUrl.includes(h) || (first.trueEx.rawRequestBody?.includes(h) ?? false),
  )
  return { ok: true, first, ...(second ? { second } : {}), inUrlOrBody }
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
  | BooleanPairBaselineGap

/** Single entry for `preparations/query-differential.ts`: routes `booleanPair` or `booleanOperands` through byte parity. */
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
