/**
 * The live settlement's hand-off to a slot projector (`layer: verify`, pure): the exchanges a settlement placed on named
 * kernel slots, beside its recorded transcript, as arm-tagged facts in transcript order. A placed exchange the transcript
 * does not hold (a sibling worker's prior-run grant) follows it, so a slot is never silently dropped.
 */
import type {
  AssembledInput,
  ExchangeRef,
  ProveArm,
  ProveFact,
} from './universal-fact-projector.ts'

type PlacedSlot<E> = E | readonly E[] | null | undefined

const isList = <E>(slot: PlacedSlot<E>): slot is readonly E[] => Array.isArray(slot)

/** Tag `transcript` with the `intentKeys` slots `placed` fills (a list slot keeps its order as the arm ordinal). */
export function slotFactsOf<E extends ExchangeRef>(
  intentKeys: readonly string[],
  placed: Readonly<Record<string, PlacedSlot<E>>>,
  transcript: readonly E[],
): readonly ProveFact<E>[] {
  const facts = new Map<string, { readonly exchange: E; readonly arms: ProveArm[] }>()
  const factOf = (exchange: E) => {
    const held = facts.get(exchange.exchangeId) ?? { exchange, arms: [] }
    facts.set(exchange.exchangeId, held)
    return held
  }
  for (const exchange of transcript) factOf(exchange)
  for (const key of intentKeys) {
    const slot = placed[key]
    if (slot === undefined || slot === null) continue
    const exchanges = isList(slot) ? slot : [slot]
    exchanges.forEach((exchange, ordinal) => factOf(exchange).arms.push({ key, ordinal }))
  }
  return [...facts.values()]
}

/**
 * A causal request's ledger as arm-tagged facts, in ledger order: each exchange carries every `intentKeys` slot whose
 * id in `cited` names it (the inverse of an id-slot projector's placement).
 */
export function citedLedgerFactsOf<E extends ExchangeRef>(
  intentKeys: readonly string[],
  cited: Readonly<Record<string, unknown>>,
  ledger: readonly E[],
): readonly ProveFact<E>[] {
  return ledger.map(exchange => ({
    exchange,
    arms: intentKeys
      .filter(key => cited[key] === exchange.exchangeId)
      .map(key => ({ key, ordinal: 0 })),
  }))
}

/** The assembled kernel input. A refusal means the settlement filled a slot table wrongly: fail closed, no verdict. */
export function liveInputOf<I>(family: string, assembled: AssembledInput<I>): I {
  if (assembled.kind === 'refused')
    throw new Error(
      `${family} projector refused a live round: ${JSON.stringify(assembled.refusal)}`,
    )
  return assembled.input
}
