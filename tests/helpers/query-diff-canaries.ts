/**
 * `query_differential` fixture factory (`settleQueryDifferentialRound`, `kernel/causal/adapters/observational-quotient-
 * adapter.ts`). A fixture is a baseline plus two ABBA true / false pairs in host send order (`seq`); `sixArmRound`
 * seals it as the host's six-arm round, `base_2` a SYNTHETIC verbatim repeat of the baseline sent right after it (a
 * stable baseline: only ever easier to confirm, so an FP fixture that still rejects rejects on its own defect).
 *
 * QA-C60-D6BF58B14D fixture factory: the host-minted round canaries a live prove round hands `query_differential`
 * (`projector/builders/query-differential.ts` `roundCanaryOf`). A fixture's true / false arms model a host mint, so each round's
 * canary is the words whose position differs between the two arms' request planes (`t1 f1` / `f1 t1` -> `t1 f1`),
 * exactly the host's `mintedCanary` over the minted operand pair. Use only on arms that model host-minted operands
 * (TP twins); an FP fixture keeps its own (missing / model-supplied) canaries.
 */
import type { OrderEpochId } from '../../src/server/core/ports/kernel-host-ports.ts'
import { unicodeTokens } from '../../src/server/core/text/unicode-tokens.ts'
import {
  settleQueryDifferentialRound,
  type FirstOrderQueryDiffRound,
  type QueryDiffVerdict,
  type QueryDiffVulnClass,
} from '../../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type {
  QuotientArmName,
  QuotientCanary,
  RoundCanaries,
} from '../../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import { decodeComponentOrNull } from '../../src/server/kernel/wire-leaves.ts'
import type { OutcomeExchange } from '../../src/server/kernel/support/typed-outcome.ts'

export type { QueryDiffVerdict, QueryDiffVulnClass }

/** One fixture read: raw wire planes plus the host send order `seq`. */
export interface QueryDiffExchange extends OutcomeExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly method: string
  readonly pathAndQuery: string
}
export interface QueryDiffPair {
  readonly trueStep: QueryDiffExchange
  readonly falseStep: QueryDiffExchange
}
export interface QueryDiffInput {
  readonly vulnClass: QueryDiffVulnClass
  readonly baseline: QueryDiffExchange
  readonly pair1: QueryDiffPair
  readonly pair2: QueryDiffPair
  /** Absent (a legacy corpus input) = no host mint record: `model_supplied`. */
  readonly roundCanaries?: RoundCanaries
}

const FIXTURE_EPOCH = 'query-diff-fixture' as OrderEpochId

/** The fixture as the host's six-arm round (module doc): each arm stamped by its `seq` rank on one counter. */
export function sixArmRound(input: QueryDiffInput): FirstOrderQueryDiffRound {
  const { baseline, pair1, pair2 } = input
  const repeat = {
    ...baseline,
    exchangeId: `${baseline.exchangeId}#repeat`,
    seq: baseline.seq + 0.5,
  }
  const reads: Record<QuotientArmName, QueryDiffExchange> = {
    base_1: baseline,
    base_2: repeat,
    true_1: pair1.trueStep,
    false_1: pair1.falseStep,
    true_2: pair2.trueStep,
    false_2: pair2.falseStep,
  }
  const rank = Object.values(reads)
    .map(e => e.seq)
    .sort((a, b) => a - b)
  const arms = Object.fromEntries(
    Object.entries(reads).map(([n, { seq, ...e }]) => {
      const at = 2 * rank.indexOf(seq)
      const span = { orderEpochId: FIXTURE_EPOCH, startOrder: at, endOrder: at + 1 }
      return [n, { ...e, stamp: { kind: 'stamped', span } }]
    }),
  ) as unknown as FirstOrderQueryDiffRound['arms']
  return {
    vulnClass: input.vulnClass,
    arms,
    roundCanaries: input.roundCanaries ?? MODEL_SUPPLIED_CANARIES,
  }
}

/** Settles a fixture through the one authoritative `query_differential` path. */
export const settleQueryDiffFixture = (input: QueryDiffInput): QueryDiffVerdict =>
  settleQueryDifferentialRound(sixArmRound(input))

/** Entropy a fixture attests for its minted words (a host `booleanOperands` alnum draw attests ~70 bits). */
export const FIXTURE_CANARY_BITS = 64

/** A pre-parsed request record as text (`''` when absent or unserializable: those arms reject before freshness). */
const jsonText = (v: unknown): string => {
  try {
    return v === undefined ? '' : (JSON.stringify(v) ?? '')
  } catch {
    return ''
  }
}

const requestTokens = (e: QueryDiffExchange): string[] => {
  const q = e.pathAndQuery.indexOf('?')
  const values = [...new URLSearchParams(q >= 0 ? e.pathAndQuery.slice(q + 1) : '').values()]
  const body = e.requestBody ?? jsonText(e.requestJson)
  return unicodeTokens([...values, body].join(' '))
}

const pathTokens = (e: QueryDiffExchange): string[] =>
  unicodeTokens(
    e.pathAndQuery
      .split('?', 1)[0]!
      .split('/')
      .map(raw => decodeComponentOrNull(raw) ?? raw)
      .join(' '),
  )
const splitWords = (t: readonly string[], f: readonly string[]): string[] =>
  t.length === f.length ? [...new Set(t.filter((w, i) => w !== f[i]))] : []

/**
 * The host canary of one round: positionally differing words of its arms' query and body, else (a path-carried operand)
 * of their path segments; `model_supplied` when none / unaligned.
 */
export function roundCanary(
  trueStep: QueryDiffExchange,
  falseStep: QueryDiffExchange,
  entropyBits = FIXTURE_CANARY_BITS,
): QuotientCanary {
  const carried = splitWords(requestTokens(trueStep), requestTokens(falseStep))
  const words =
    carried.length > 0 ? carried : splitWords(pathTokens(trueStep), pathTokens(falseStep))
  return words.length > 0
    ? { kind: 'host_minted', value: words.join(' '), entropyBits }
    : { kind: 'model_supplied' }
}

export function hostRoundCanaries(
  input: Pick<QueryDiffInput, 'pair1' | 'pair2'>,
  entropyBits = FIXTURE_CANARY_BITS,
): RoundCanaries {
  return {
    round_1: roundCanary(input.pair1.trueStep, input.pair1.falseStep, entropyBits),
    round_2: roundCanary(input.pair2.trueStep, input.pair2.falseStep, entropyBits),
  }
}

/** `input` with the host canaries its (host-minted) arms carry. */
export const withHostCanaries = <T extends Omit<QueryDiffInput, 'roundCanaries'>>(
  input: T,
  entropyBits = FIXTURE_CANARY_BITS,
): T & { readonly roundCanaries: RoundCanaries } => ({
  ...input,
  roundCanaries: hostRoundCanaries(input, entropyBits),
})

/** Canaries a model (never the host) supplied: the kernel rejects them `operand_not_host_fresh`. */
export const MODEL_SUPPLIED_CANARIES: RoundCanaries = Object.freeze({
  round_1: { kind: 'model_supplied' },
  round_2: { kind: 'model_supplied' },
})

/** A corpus `qdiffPins` input: a positive (`tp`) twin models host-minted operands, so it carries the host canaries. */
export const qdiffPinInput = (p: {
  readonly side?: string
  readonly input: QueryDiffInput
}): QueryDiffInput => (p.side === 'tp' ? withHostCanaries(p.input) : p.input)

/** One corpus `qdiffPins` entry (its `expected.reasonCode` names the deleted five-read oracle's code). */
export interface QdiffPin {
  readonly id: string
  readonly side?: string
  readonly input: QueryDiffInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode?: string }
}

/**
 * P2-2D-4a2: a corpus `qdiffPins` entry on the six-arm adapter pins its verdict, never the deleted oracle's code: a
 * `tp` twin confirms; an `fp` pin rejects as recorded AND again with the host canaries its arms would carry, so it
 * rejects on its own request / response defect — unless that defect is canary custody itself
 * (`operand_not_host_fresh`). Returns the as-recorded verdict.
 */
export function assertQdiffPin(p: QdiffPin): QueryDiffVerdict {
  const v = settleQueryDiffFixture(qdiffPinInput(p))
  if (v.confirmed !== p.expected.confirmed)
    throw new Error(
      `${p.id}: expected confirmed=${p.expected.confirmed}, got ${v.reasonCode} (${v.reason})`,
    )
  if (!p.expected.confirmed && p.expected.reasonCode !== 'operand_not_host_fresh') {
    const minted = settleQueryDiffFixture(withHostCanaries(p.input))
    if (minted.confirmed) throw new Error(`${p.id}: confirms once its arms carry host canaries`)
  }
  return v
}
