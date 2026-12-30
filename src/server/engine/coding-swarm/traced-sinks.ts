/**
 * The run's cross-actor marker landings, joined to the operations its answers were recorded on. A landing names its two
 * exchanges (`SinkLanding`), and each exchange was sighted on one exact operation as one persona, so the join reads host ids
 * alone: never a route's words, a field name or the page bytes.
 */
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { SinkLanding } from '../../verify/coding-prove/prove-markup-trace.ts'
import type { TracedSink } from './board-frontier.ts'

/** Where the ledger recorded one exchange, and who sent it. */
export type SightedExchange = TracedSink['write']

/**
 * Each distinct write and later read of another persona that showed its marker, first-seen order. A landing with an exchange
 * the ledger never sighted names no row, and a writer reading its own value back crosses no actor: neither is a pair.
 */
export function tracedSinksOf(
  landings: readonly SinkLanding[],
  sightedOf: (exchangeId: string) => SightedExchange | undefined,
): readonly TracedSink[] {
  const pairs = new Map<string, TracedSink>()
  for (const { writeExchangeId, sinkExchangeId } of landings) {
    const write = sightedOf(writeExchangeId)
    const sink = sightedOf(sinkExchangeId)
    if (write === undefined || sink === undefined) continue
    if (canonicalPersonaId(write.persona) === canonicalPersonaId(sink.persona)) continue
    const key = JSON.stringify([write, sink])
    if (!pairs.has(key)) pairs.set(key, { write, sink })
  }
  return [...pairs.values()]
}
