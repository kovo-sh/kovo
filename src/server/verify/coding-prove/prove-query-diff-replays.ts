/**
 * Host-replayed `query_differential` rounds for `CodingProveHost.settleQueryDifferential` (`layer: verify`).
 *
 * Every replayed true / false pair carries freshly minted operands: the kernel rejects `same_request_repeats` when an
 * operand separating the arms recurs across `t1 f1 t2 f2` (a response frozen per distinct request replays identical
 * bytes and reads as a stable delta). Replays re-send the recorded arms verbatim with only the minted handles swapped.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { unicodeTokens } from '../../core/text/unicode-tokens.ts'
import {
  booleanPairBaseValueRejection,
  type BooleanPairStyle,
  type SqlBooleanBreakout,
} from '../../kernel/support/boolean-pair.ts'
import type { BooleanOperandsMintRecord } from './prove-byte-parity.ts'
import { ALLOWED_BOOLEAN_STYLES } from './prove-dialects-catalog.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { mintBooleanOperandsRecord, roundMintApi } from './prove-host-mints.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { BooleanMintRecord, RoundState } from './prove-round-state.ts'

type HandleSwaps = readonly (readonly [string, string])[]

/** One host `booleanPair` frame a replay mints: the style plus its `sqlBreakout` (absent = the style's default frame). */
interface PairFrame {
  readonly style: BooleanPairStyle
  readonly sqlBreakout: SqlBooleanBreakout | undefined
}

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

/** The frame `rec` was minted with. */
const recordedFrame = (rec: BooleanMintRecord): PairFrame => ({
  style: rec.pair.style,
  sqlBreakout: rec.pair.sqlBreakout,
})

/** The host `booleanPair` record whose true / false handles the recorded arms carry. */
function recordedBooleanPair(ctx: QueryDiffReplayContext): BooleanMintRecord | undefined {
  return ctx.state.booleanPairs.find(
    bp =>
      ctx.trueEx.usedHandles.includes(bp.trueHandle) &&
      ctx.falseEx.usedHandles.includes(bp.falseHandle),
  )
}

/** The words whose position differs between a minted true / false operand (`a a b b` / `a b b a` -> `a b`). */
export function pairCanaryWords(trueText: string, falseText: string): readonly string[] {
  const [t, f] = [unicodeTokens(trueText), unicodeTokens(falseText)]
  return t.length === f.length ? [...new Set(t.filter((w, i) => w !== f[i]))] : []
}

/** Mint a fresh host pair (`rec`'s baseValue / param, `frame`) and map `rec`'s arm handles onto it. */
function freshPairSwaps(
  ctx: QueryDiffReplayContext,
  mint: ReturnType<typeof roundMintApi>,
  rec: BooleanMintRecord,
  { style, sqlBreakout }: PairFrame,
): HandleSwaps {
  const { baseValue, param } = rec.pair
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

/** One replayed pair's handle swaps (the true arm's and the false arm's) plus its fresh canary words. */
export interface ArmSwaps {
  readonly t: HandleSwaps
  readonly f: HandleSwaps
  readonly words: readonly string[]
}

/** Mint a fresh `booleanOperands` record (`rec`'s format) and map `rec`'s true / false arm handles onto it. */
function freshOperandSwaps(ctx: QueryDiffReplayContext, rec: BooleanOperandsMintRecord): ArmSwaps {
  const fresh = mintBooleanOperandsRecord(ctx.state, ctx.usedPlaintexts, rec.format)
  const map = (key: 'bEqualHandle' | 'bUnequalHandle'): HandleSwaps =>
    (['aHandle', key] as const).map(k => [rec[k], fresh[k]] as const)
  return {
    t: map('bEqualHandle'),
    f: map('bUnequalHandle'),
    words: pairCanaryWords(fresh.bEqualValue, fresh.bUnequalValue),
  }
}

/** The fresh-pair minter of the host record the settled arms `t` / `f` carry, with the words its pairs must avoid. */
interface FreshPairMinter {
  readonly next: () => ArmSwaps
  /** Words a pair's canary may never reuse (the booleanPair baseValue's own tokens ride the baseline slot). */
  readonly taken: readonly string[]
}

/**
 * The latest `booleanPair` the arms carry (same baseValue / style / param / sqlBreakout), else a `booleanOperands`
 * record of the same format; `null`: the arms carry no host record (a model-supplied operand never controls).
 */
function freshPairMinter(
  ctx: QueryDiffReplayContext,
  t: RecordedRoundExchange,
  f: RecordedRoundExchange,
): FreshPairMinter | null {
  const { state } = ctx
  const carries = (e: RecordedRoundExchange, ...hs: string[]) =>
    hs.some(h => e.usedHandles.includes(h))
  const bp = state.booleanPairs.findLast(r => carries(t, r.trueHandle) && carries(f, r.falseHandle))
  if (bp !== undefined) {
    const mint = roundMintApi(ctx.core, state, ctx.usedPlaintexts, ctx.input.mode)
    return {
      taken: unicodeTokens(bp.pair.baseValue),
      next: () => {
        const swaps = freshPairSwaps(ctx, mint, bp, recordedFrame(bp))
        const { pair } = state.booleanPairs.at(-1)!
        return { t: swaps, f: swaps, words: pairCanaryWords(pair.trueSuffix, pair.falseSuffix) }
      },
    }
  }
  const ops = state.booleanOperands.findLast(
    r => carries(t, r.aHandle, r.bEqualHandle) && carries(f, r.aHandle, r.bUnequalHandle),
  )
  return ops === undefined ? null : { taken: [], next: () => freshOperandSwaps(ctx, ops) }
}

/**
 * `count` fresh host pairs for a stored schedule's K pairs, their canary words pairwise disjoint and outside the
 * baseValue: a draw reusing a word (two 4-digit `booleanPair` words over 38 collide with probability ~8%) is re-minted,
 * so the kernel's pairwise-fresh operand control never rejects the host's own schedule. `null`: no host record.
 */
export function mintDisjointFreshPairs(
  ctx: QueryDiffReplayContext,
  t: RecordedRoundExchange,
  f: RecordedRoundExchange,
  count: number,
): readonly ArmSwaps[] | null {
  const minter = freshPairMinter(ctx, t, f)
  if (minter === null) return null
  const taken = new Set(minter.taken)
  const pairs: ArmSwaps[] = []
  while (pairs.length < count) {
    const pair = minter.next()
    if (pair.words.some(w => taken.has(w))) continue
    for (const w of pair.words) taken.add(w)
    pairs.push(pair)
  }
  return pairs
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
    ;({ t: swapsT, f: swapsF } = freshOperandSwaps(ctx, prevOperands))
  } else if (rec) {
    const mint = roundMintApi(ctx.core, state, usedPlaintexts, ctx.input.mode)
    swapsT = swapsF = freshPairSwaps(ctx, mint, rec, recordedFrame(rec))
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
 * `rec`'s `sqlBreakout` re-aimed at an untried `style`. A quoted style cannot carry a comment-free `closeParens` frame
 * (the kernel mint refuses it: the query's trailing quote can never rebalance a closed paren), so a numeric round's
 * explicit empty tail is dropped there and the quoted style's default `--` tail applies; every other frame is kept.
 */
function untriedStyleFrame(
  style: BooleanPairStyle,
  sqlBreakout: SqlBooleanBreakout | undefined,
): PairFrame {
  if (style === 'numeric' || sqlBreakout?.commentTail !== '' || !sqlBreakout.closeParens)
    return { style, sqlBreakout }
  const { commentTail: _emptyTail, ...commented } = sqlBreakout
  return { style, sqlBreakout: commented }
}

/**
 * The comment-free quote-balanced twin of a comment-tailed quoted frame (`sqlBreakout.commentTail: ''`, castType
 * kept): the query's own trailing quote closes the last operand, so a comment never swallows trailing SQL (e.g. a
 * bound `LIMIT ?` placeholder after the quoted filter). `null` for numeric styles, frames that are already
 * comment-free, and `closeParens` frames (a comment-free quoted frame cannot rebalance a closed paren).
 */
function quoteBalancedFrame({ style, sqlBreakout }: PairFrame): PairFrame | null {
  if (style === 'numeric' || sqlBreakout?.commentTail === '' || sqlBreakout?.closeParens)
    return null
  const castType = sqlBreakout?.castType
  return { style, sqlBreakout: { ...(castType ? { castType } : {}), commentTail: '' } }
}

/**
 * `true_arm_error` on a 2xx baseline: the minted boolean frame broke the statement for the true arms (a
 * quote style on a numeric slot, or a `--` tail swallowing trailing SQL). For each `ALLOWED_BOOLEAN_STYLES` style the
 * round never sent and the pair's `baseValue` admits (`untriedStyleFrame`), then the recorded comment-tailed quoted
 * style's quote-balanced frame (`quoteBalancedFrame`), mint TWO fresh host pairs (same baseValue / param, one per
 * replayed pair) and replay both recorded arms nested (`tA fA fB tB`) with only the arm handles swapped; the caller
 * settles each frame through the same untouched kernel. `booleanOperands` arms (no style) yield nothing.
 */
export async function* untriedBooleanStyleReplays(
  ctx: QueryDiffReplayContext,
): AsyncGenerator<{ readonly style: string; readonly arms: RecordedRoundExchange[] }> {
  const { state, trueEx, falseEx } = ctx
  const sent = (h: string): boolean => state.exchanges.some(e => e.usedHandles.includes(h))
  const rec = recordedBooleanPair(ctx)
  if (rec === undefined) return
  const sentPairs = state.booleanPairs.filter(bp => sent(bp.trueHandle)).map(bp => bp.pair)
  const tried = new Set(sentPairs.map(p => p.style))
  const frames: { readonly label: string; readonly frame: PairFrame }[] = []
  for (const style of ALLOWED_BOOLEAN_STYLES as ReadonlySet<BooleanPairStyle>) {
    if (tried.has(style) || booleanPairBaseValueRejection(rec.pair.baseValue, style) !== null)
      continue
    frames.push({ label: style, frame: untriedStyleFrame(style, rec.pair.sqlBreakout) })
  }
  const balanced = quoteBalancedFrame(recordedFrame(rec))
  if (
    balanced &&
    !sentPairs.some(p => p.style === balanced.style && p.sqlBreakout?.commentTail === '')
  )
    frames.push({ label: `${balanced.style} quote_balanced`, frame: balanced })
  const mint = roundMintApi(ctx.core, state, ctx.usedPlaintexts, ctx.input.mode)
  for (const { label: style, frame } of frames) {
    ctx.core.onCounter?.('coding_prove.query_diff.style_replay')
    const [a, b] = [freshPairSwaps(ctx, mint, rec, frame), freshPairSwaps(ctx, mint, rec, frame)]
    const tA = await ctx.replay(trueEx, a)
    const fA = await ctx.replay(falseEx, a)
    const fB = await ctx.replay(falseEx, b)
    const tB = await ctx.replay(trueEx, b)
    yield { style, arms: [tA, fA, tB, fB] }
  }
}

/** The six host-replayed arms of one causal window, in send order `base_1 < base_2 < t1 < f1 < f2 < t2`. */
export interface HostSixArmWindow {
  readonly base_1: RecordedRoundExchange
  readonly base_2: RecordedRoundExchange
  readonly true_1: RecordedRoundExchange
  readonly false_1: RecordedRoundExchange
  readonly false_2: RecordedRoundExchange
  readonly true_2: RecordedRoundExchange
}
export type HostSixArmReplay =
  | { readonly kind: 'replayed'; readonly window: HostSixArmWindow }
  | { readonly kind: 'refused'; readonly reason: 'operand_not_host_fresh' }

/**
 * P2-2D-4a2: the host-replayed full six-arm causal window for a round whose recorded exchanges never repeated the
 * baseline. The host first mints two fresh operand records (one per pair) from the host record the settled true /
 * false arms `t` / `f` carry (the latest `booleanPair` with the same baseValue / style / param / sqlBreakout, else a
 * `booleanOperands` record of the same format), then sends, strictly one after another on the round's host order
 * counter: `baselineEx` verbatim twice (`base_1`, `base_2`), then `t` / `f` with only their minted handles swapped,
 * nested `t1 f1 f2 t2`. Arms carrying no host record are never replayed: the round is refused
 * `operand_not_host_fresh` (a model-supplied operand never controls the dimension). Transport failures throw, like
 * `replayExchange`. The caller seals the six recorded arms for the untouched `observational_quotient` kernel, which
 * judges ordering, baseline stability, slot shape and canary freshness itself.
 */
export async function replayHostSixArmWindow(
  ctx: QueryDiffReplayContext,
  baselineEx: RecordedRoundExchange,
  t: RecordedRoundExchange,
  f: RecordedRoundExchange,
): Promise<HostSixArmReplay> {
  const minter = freshPairMinter(ctx, t, f)
  if (minter === null) return { kind: 'refused', reason: 'operand_not_host_fresh' }
  const [p1, p2] = [minter.next(), minter.next()]
  ctx.core.onCounter?.('coding_prove.query_diff.six_arm_replay')
  const base_1 = await ctx.replay(baselineEx, [])
  const base_2 = await ctx.replay(baselineEx, [])
  const true_1 = await ctx.replay(t, p1.t)
  const false_1 = await ctx.replay(f, p1.f)
  const false_2 = await ctx.replay(f, p2.f)
  const true_2 = await ctx.replay(t, p2.t)
  return { kind: 'replayed', window: { base_1, base_2, true_1, false_1, false_2, true_2 } }
}
