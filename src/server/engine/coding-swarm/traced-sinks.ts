/**
 * The run's marker landings, joined to the operations its answers were recorded on. A landing names its two
 * exchanges (`SinkLanding`), and each exchange was sighted on one exact operation as one persona, so the join reads host ids
 * alone: never a route's words, a field name or the page bytes.
 */
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { isSelfEcho, type SinkLanding } from '../../verify/coding-prove/prove-markup-trace.ts'
import type { TracedSink } from './board-frontier.ts'

/** Where the ledger recorded one exchange, and who sent it. */
export type SightedExchange = TracedSink['write']

/**
 * Each distinct write and later read that showed its marker, first-seen order. A landing with an exchange the ledger never
 * sighted names no row, and an API answer that hands the writer its own value back is an echo ({@link isSelfEcho}): neither
 * is a pair. A document the writer opened itself is one: whoever opens it next is shown the same markup.
 */
export function tracedSinksOf(
  landings: readonly SinkLanding[],
  sightedOf: (exchangeId: string) => SightedExchange | undefined,
): readonly TracedSink[] {
  const pairs = new Map<string, TracedSink>()
  for (const { writeExchangeId, sinkExchangeId, context } of landings) {
    const write = sightedOf(writeExchangeId)
    const sink = sightedOf(sinkExchangeId)
    if (write === undefined || sink === undefined) continue
    const isSameActor = canonicalPersonaId(write.persona) === canonicalPersonaId(sink.persona)
    if (isSelfEcho(context, isSameActor)) continue
    const key = JSON.stringify([write, sink])
    if (!pairs.has(key)) pairs.set(key, { write, sink })
  }
  return [...pairs.values()]
}
