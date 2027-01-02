/**
 * What an open broker circuit did to one request, as two independent facts:
 *   - `scope`: the whole `origin` is out, or only the one `route` that tripped its own circuit;
 *   - `sentState`: `unsent` (refused before the first dispatch, so sending it again is exact), or `in_flight_or_sent` (some
 *     hop was dispatched: the target may have acted, so it is never sent again).
 * A prove rejection carries it as the `broker_circuit_open` arm of its `control_or_budget_gap` fact.
 */
export interface BrokerCircuitOutcome {
  readonly scope: 'origin' | 'route'
  readonly sentState: 'unsent' | 'in_flight_or_sent'
}

export interface BrokerCircuitGap extends BrokerCircuitOutcome {
  readonly gap: 'broker_circuit_open'
}

/** The circuit outcome a rejection's typed fact carries; `null` for any other fact and for a malformed one. */
export function circuitOutcomeOfFact(
  fact: Readonly<Record<string, unknown>> | null,
): BrokerCircuitOutcome | null {
  const gap = fact?.['kind'] === 'control_or_budget_gap' ? fact['gap'] : null
  if (typeof gap !== 'object' || gap === null) return null
  return (gap as { gap?: unknown }).gap === 'broker_circuit_open' ? readCircuitOutcome(gap) : null
}

/** `value` as a circuit outcome; `null` when it is none. */
export function readCircuitOutcome(value: unknown): BrokerCircuitOutcome | null {
  if (typeof value !== 'object' || value === null) return null
  const { scope, sentState } = value as Readonly<Record<string, unknown>>
  if (scope !== 'origin' && scope !== 'route') return null
  if (sentState !== 'unsent' && sentState !== 'in_flight_or_sent') return null
  return { scope, sentState }
}
