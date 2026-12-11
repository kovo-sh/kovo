/**
 * Host-replayed `query_differential` rounds for `CodingProveHost.settleQueryDifferential` (`layer: verify`).
 *
 * Every replayed true / false pair carries freshly minted operands: the kernel rejects `same_request_repeats` when an
 * operand separating the arms recurs across `t1 f1 t2 f2` (a response frozen per distinct request replays identical
 * bytes and reads as a stable delta). Replays re-send the recorded arms verbatim with only the minted handles swapped.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import {
  booleanPairBaseValueRejection,
  type BooleanPairStyle,
} from '../../kernel/support/boolean-pair.ts'
import type { BooleanOperandsMintRecord } from './prove-byte-parity.ts'
import { ALLOWED_BOOLEAN_STYLES } from './prove-dialects-catalog.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { mintBooleanOperandsRecord, roundMintApi } from './prove-host-mints.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { BooleanMintRecord, RoundState } from './prove-round-state.ts'

type HandleSwaps = readonly (readonly [string, string])[]

export interface QueryDiffReplayContext {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly input: ProofScriptInput
  readonly usedPlaintexts: Set<string>
  readonly trueEx: RecordedRoundExchange
  readonly falseEx: RecordedRoundExchange
  /** Re-send `src` verbatim (persona, method, headers, wire body) with each `[from, to]` handle swapped. */
  readonly replay: (
    src: RecordedRoundExchange,
    swaps: HandleSwaps,
  ) => Promise<RecordedRoundExchange>
}

/** The host `booleanPair` record whose true / false handles the recorded arms carry. */
function recordedBooleanPair(ctx: QueryDiffReplayContext): BooleanMintRecord | undefined {
  return ctx.state.booleanPairs.find(
    bp =>
      ctx.trueEx.usedHandles.includes(bp.trueHandle) &&
      ctx.falseEx.usedHandles.includes(bp.falseHandle),
  )
}

/** Mint a fresh host pair (`rec`'s baseValue / param / sqlBreakout, `style`) and map `rec`'s arm handles onto it. */
function freshPairSwaps(
  ctx: QueryDiffReplayContext,
  mint: ReturnType<typeof roundMintApi>,
  rec: BooleanMintRecord,
  style: BooleanPairStyle,
): HandleSwaps {
  const { baseValue, param, sqlBreakout } = rec.pair
  mint('booleanPair', {
    baseValue,
    style,
    ...(param != null ? { param } : {}),
    ...(sqlBreakout !== undefined ? { sqlBreakout } : {}),
  })
  const fresh = ctx.state.booleanPairs.at(-1)!
  return [
    [rec.trueHandle, fresh.trueHandle],
    [rec.falseHandle, fresh.falseHandle],
  ]
}

/**
 * Pair 2 for a round that recorded only pair 1, sent nested (ABBA, mirroring pair 1's order) with fresh operands:
 * a new `booleanOperands` record (in-URL / body handles) or a new `booleanPair` (same baseValue / style / param /
 * sqlBreakout). Arms carrying no host handle replay verbatim, which the kernel rejects (fail closed).
 */
export async function replayFreshSecondPair(
  ctx: QueryDiffReplayContext,
  prevOperands: BooleanOperandsMintRecord | undefined,
): Promise<{ readonly trueEx: RecordedRoundExchange; readonly falseEx: RecordedRoundExchange }> {
  const { state, usedPlaintexts, trueEx, falseEx } = ctx
  const rec = prevOperands ? undefined : recordedBooleanPair(ctx)
  let swapsT: HandleSwaps = []
  let swapsF: HandleSwaps = []
  if (prevOperands) {
    const fresh = mintBooleanOperandsRecord(state, usedPlaintexts, prevOperands.format)
    const map = (key: 'bEqualHandle' | 'bUnequalHandle'): HandleSwaps =>
      (['aHandle', key] as const).map(k => [prevOperands[k], fresh[k]] as const)
    ;[swapsT, swapsF] = [map('bEqualHandle'), map('bUnequalHandle')]
  } else if (rec) {
    const mint = roundMintApi(ctx.core, state, usedPlaintexts, ctx.input.mode)
    swapsT = swapsF = freshPairSwaps(ctx, mint, rec, rec.pair.style)
  }
  const t = () => ctx.replay(trueEx, swapsT)
  const f = () => ctx.replay(falseEx, swapsF)
  if (trueEx.seq < falseEx.seq) {
    const f2 = await f()
    return { falseEx: f2, trueEx: await t() }
  }
  const t2 = await t()
  return { trueEx: t2, falseEx: await f() }
}

/**
 * `identical_error_envelopes` on a 2xx baseline: the minted boolean style broke the statement for both arms (a
 * quote style on a numeric slot). For each `ALLOWED_BOOLEAN_STYLES` style the round never sent and the pair's
 * `baseValue` admits, mint TWO fresh host pairs (same baseValue / param / sqlBreakout, one per replayed pair) and
 * replay both recorded arms nested (`tA fA fB tB`) with only the arm handles swapped; the caller settles each style
 * through the same untouched kernel. `booleanOperands` arms (no style) yield nothing.
 */
export async function* untriedBooleanStyleReplays(
  ctx: QueryDiffReplayContext,
): AsyncGenerator<{ readonly style: string; readonly arms: RecordedRoundExchange[] }> {
  const { state, trueEx, falseEx } = ctx
  const sent = (h: string): boolean => state.exchanges.some(e => e.usedHandles.includes(h))
  const rec = recordedBooleanPair(ctx)
  if (rec === undefined) return
  const tried = new Set(
    state.booleanPairs.filter(bp => sent(bp.trueHandle)).map(bp => bp.pair.style),
  )
  const mint = roundMintApi(ctx.core, state, ctx.usedPlaintexts, ctx.input.mode)
  for (const style of ALLOWED_BOOLEAN_STYLES as ReadonlySet<BooleanPairStyle>) {
    if (tried.has(style) || booleanPairBaseValueRejection(rec.pair.baseValue, style) !== null)
      continue
    ctx.core.onCounter?.('coding_prove.query_diff.style_replay')
    const [a, b] = [freshPairSwaps(ctx, mint, rec, style), freshPairSwaps(ctx, mint, rec, style)]
    const tA = await ctx.replay(trueEx, a)
    const fA = await ctx.replay(falseEx, a)
    const fB = await ctx.replay(falseEx, b)
    const tB = await ctx.replay(trueEx, b)
    yield { style, arms: [tA, fA, tB, fB] }
  }
}
