/**
 * The `causal_authz` KIS capsule upcaster (`upcastKisCausalCapsule`, applied by the single production reader
 * `readKernelInputSnapshot`) and the JSON leaf guards it shares with the structural gate (`kis-causal-capsule.ts`).
 *
 * Lossless steps, each a verdict-preserving re-encoding of a recorded capsule:
 *  - CC-W1A `v2 -> v3`: the envelope is carried byte-identical under `schemaVersion: 3` (see `upcastKisCausalCapsule`);
 *  - DJ-DB-OWNERSHIP-PLANE M6 (`upcastDbBracket`): a recorded cross-tenant DB bracket is re-encoded into the tagged
 *    bracket ADT (`db-row-diff-types.ts`). An untagged bracket is the legacy write encoding (the kernel judged every
 *    bracket not tagged `db_row_read` as a write), so it gains `kind: 'db_row_diff'`; the retired `probeMarkerRef`
 *    (never read) is dropped; a flat origin quiescence that does not attest a certain, unintruded window (its kind
 *    `unquiesced`, an uncertain epoch or a foreign mutation in the window: every one rejected by the stages as
 *    `db_row_diff_origin_not_quiesced`) becomes the bare `{ kind: 'unquiesced' }`. A bracket already in canonical form is
 *    returned as the same object, so a current capsule replays byte-for-byte; an unknown bracket kind is left untouched
 *    and refused whole by the gate (never coerced);
 *  - FN6-K5: a `secret_mint` disclosure's `lowBefore` read becomes its `observed` viewer baseline (`upcastDisclosure`)
 *    and an untagged race its `forked_equal` state custody (`upcastRace`): the one reading each had when recorded;
 *  - CC0405-D3: a forged write naming no genuine baseline cites its effect's own baseline read, unless the
 *    kernel refused it for that very gap (`upcastJwtBaseline`);
 *  - an `exported_artifact_read` round's top-level other-tenant refusals move into its probe custody
 *    (`upcastExportedArtifactRead`), where a single-tenant scope cites none.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { custodyTaggedRace } from '../../kernel/causal/effects/event-plane-race-effect.ts'
import { baselineTaggedMint } from '../../kernel/causal/effects/read-disclosure-effect.ts'
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'
import { upcastExportedArtifactRead } from './kis-causal-exported-artifact.ts'
import { upcastJwtBaseline } from './kis-causal-jwt.ts'
import { closedTagOf, DB_BRACKETS, STATE_MINTS } from './kis-closed-tags.ts'

/** The `causal_authz` capsule version (the only causal one written; every other KIS family stays `1`). */
export const KIS_CAUSAL_SCHEMA_VERSION = 3 as const
const KIS_CAUSAL_V2 = 2

export const isTenancy = (v: unknown): boolean => v === 'same_tenant' || v === 'cross_tenant'
const isCount = (v: unknown): boolean => typeof v === 'number' && Number.isFinite(v)

const isPathSegment = (v: unknown): boolean =>
  isRec(v) &&
  ((v.kind === 'key' && isStr(v.key)) ||
    (v.kind === 'index' && typeof v.index === 'number' && Number.isSafeInteger(v.index)))
export const isCodecPath = (v: unknown): boolean => Array.isArray(v) && v.every(isPathSegment)

export function isMint(v: unknown): boolean {
  if (!isRec(v) || !isStr(v.mintId)) return false
  const tag = closedTagOf(STATE_MINTS, v.kind)
  switch (tag) {
    case 'integer':
      return isStr(v.min) && isStr(v.max) && isStr(v.value)
    case 'date':
      return (
        typeof v.minDay === 'number' && typeof v.maxDay === 'number' && typeof v.value === 'number'
      )
    case 'string':
      return isStr(v.alphabet) && typeof v.length === 'number' && isStr(v.value)
    case 'boolean':
      return typeof v.value === 'boolean'
    case 'enum':
      return isStrList(v.members) && isStr(v.value)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'HostStateMint')
  }
}

export const isLedgerFact = (v: unknown): boolean =>
  isRec(v) && isStr(v.exchangeId) && typeof v.seq === 'number' && isStr(v.method)
export const isRound = (v: unknown): boolean =>
  isRec(v) && isStr(v.mintId) && isStr(v.baseline) && isStr(v.write) && isStr(v.readback)
export const isAnchor = (v: unknown): boolean =>
  isRec(v) &&
  (v.kind === 'owner_readback' ||
    (v.kind === 'planted_row' && isRec(v.row) && isStr(v.row.plaintext) && isStr(v.row.table)))

/** Gap 2A Blocker 2: the REQUIRED host canary custody (a capsule naming neither kind is refused whole). */
export const isCanaryCustody = (v: unknown): boolean =>
  isRec(v) && (v.kind === 'owner_canary_veto' || v.kind === 'standalone')

/** The bracket's origin quiescence in its discriminated form (only the quiesced arm carries a window). */
const isOriginQuiesce = (v: unknown): boolean =>
  isRec(v) &&
  ((v.kind === 'unquiesced' && Object.keys(v).length === 1) ||
    (v.kind === 'broker_origin_quiesced' &&
      v.uncertainEpoch === false &&
      v.foreignMutationsInWindow === 0 &&
      [v.ownMutatingExchanges, v.epochDelta, v.windowStartOrder, v.windowEndOrder].every(isCount)))

/**
 * Structural gate of a persisted (upcast) DB bracket: its tag, cited ids and quiescence. The snapshot facts and the
 * canary's entropy are the stages' own to judge (`verifyDbRowOwnership`, `uniformCanaryBits`), never pre-filtered here.
 */
export function isDbBracket(v: unknown): boolean {
  if (!isRec(v) || !isStr(v.probeExchangeId) || !isStrList(v.controlsInPreWindow)) return false
  if (!isOriginQuiesce(v.originQuiesce) || !isRec(v.grantPremise)) return false
  const tag = closedTagOf(DB_BRACKETS, v.kind)
  switch (tag) {
    case 'db_row_read':
      return isStr(v.canary) && isRec(v.sPre) && isRec(v.sPost)
    case 'db_row_diff':
      return (
        isStr(v.targetTable) &&
        isStr(v.targetPk) &&
        [v.s0PreControl, v.s1PreProbe, v.s2PostProbe, v.s3Persist].every(isRec)
      )
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'DbBracket')
  }
}

/** A recorded flat quiescence re-encoded to the discriminated form (`v` itself when already canonical). */
function upcastOriginQuiesce(v: unknown): unknown {
  if (!isRec(v) || isOriginQuiesce(v)) return v
  const unattested =
    v.kind === 'unquiesced' ||
    (v.kind === 'broker_origin_quiesced' &&
      (v.uncertainEpoch !== false || v.foreignMutationsInWindow !== 0))
  return unattested ? { kind: 'unquiesced' } : v
}

/** One recorded DB bracket re-encoded to the tagged ADT (`v` itself when already canonical). */
function upcastDbBracket(v: unknown): unknown {
  if (!isRec(v)) return v
  const kind = v.kind === undefined ? 'db_row_diff' : v.kind
  const originQuiesce = upcastOriginQuiesce(v.originQuiesce)
  if (kind === v.kind && originQuiesce === v.originQuiesce && !('probeMarkerRef' in v)) return v
  const { probeMarkerRef: _retired, ...rest } = v
  return { kind, ...rest, originQuiesce }
}

/** A recorded `secret_mint` disclosure's bare `lowBefore` read re-encoded as the `observed` viewer baseline (C-26). */
function upcastDisclosure(v: unknown): unknown {
  return isRec(v) && v.kind === 'secret_mint' ? baselineTaggedMint(v) : v
}

/** A recorded race with no state custody claimed equal fresh baselines, the only reading there was (C-23). */
const upcastRace = (v: unknown): unknown => (isRec(v) ? custodyTaggedRace(v) : v)

/** `rec` with member `key` re-encoded (`rec` itself when that member is absent or already canonical). */
function upcastMember(
  rec: Record<string, unknown>,
  key: string,
  upcast: (v: unknown) => unknown,
): Record<string, unknown> {
  if (rec[key] === undefined) return rec
  const next = upcast(rec[key])
  return next === rec[key] ? rec : { ...rec, [key]: next }
}

/** The capsule's request with every retired member re-encoded (`causal` itself when there is none). */
function upcastCausalRequest(request: unknown, failedStage: unknown): unknown {
  if (!isRec(request)) return request
  const onEffect = (e: unknown) => (isRec(e) ? upcastMember(e, 'disclosure', upcastDisclosure) : e)
  const artifact = upcastJwtBaseline(upcastExportedArtifactRead(request), failedStage)
  const disclosed = upcastMember(artifact, 'disclosure', upcastDisclosure)
  const causal = upcastMember(upcastMember(disclosed, 'effect', onEffect), 'race', upcastRace)
  if (causal.dbRowDiff === undefined) return causal
  const dbRowDiff = upcastDbBracket(causal.dbRowDiff)
  return dbRowDiff === causal.dbRowDiff ? causal : { ...causal, dbRowDiff }
}

/**
 * CC-W1A: the explicit `v2 -> v3` causal capsule upcaster. v3 renamed, re-encoded and dropped no field: it widens the
 * small-domain target gate with the CC-W1C `rehome` move (a v2 gate refused it), checks an existence `link` and a
 * `rehome` move arm by arm, and seals the run-wide fresh-tenant premise to `unattested` (no live producer attests it,
 * so a persisted `attested` is never honoured on replay). A v2 envelope is therefore carried byte-identical under
 * `schemaVersion: 3`; any other version is refused (`null`). Both versions then re-encode a recorded DB bracket
 * (`upcastDbBracket`), and the result is re-gated by `isKisCausalCapsule`.
 */
export function upcastKisCausalCapsule(v: Record<string, unknown>): Record<string, unknown> | null {
  if (v.schemaVersion !== KIS_CAUSAL_SCHEMA_VERSION && v.schemaVersion !== KIS_CAUSAL_V2)
    return null
  const causal = upcastCausalRequest(v.causal, v.failedStage)
  if (v.schemaVersion === KIS_CAUSAL_SCHEMA_VERSION && causal === v.causal) return v
  return { ...v, schemaVersion: KIS_CAUSAL_SCHEMA_VERSION, causal }
}
