/**
 * QA-C60-D6BF58B14D fixture factory: the host-minted round canaries a live prove round hands `query_differential`
 * (`prove-query-diff-settlement.ts` `roundCanaryOf`). A fixture's true / false arms model a host mint, so each round's
 * canary is the words whose position differs between the two arms' request planes (`t1 f1` / `f1 t1` -> `t1 f1`),
 * exactly the host's `mintedCanary` over the minted operand pair. Use only on arms that model host-minted operands
 * (TP twins); an FP fixture keeps its own (missing / model-supplied) canaries.
 */
import { unicodeTokens } from '../../src/server/core/text/unicode-tokens.ts'
import type {
  QuotientCanary,
  RoundCanaries,
} from '../../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import type {
  QueryDiffExchange,
  QueryDiffInput,
} from '../../src/server/kernel/oracles/query-differential.ts'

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

/** The host canary of one round: positionally differing words of its arms (`model_supplied` when none / unaligned). */
export function roundCanary(
  trueStep: QueryDiffExchange,
  falseStep: QueryDiffExchange,
  entropyBits = FIXTURE_CANARY_BITS,
): QuotientCanary {
  const [t, f] = [requestTokens(trueStep), requestTokens(falseStep)]
  const words = t.length === f.length ? [...new Set(t.filter((w, i) => w !== f[i]))] : []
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
