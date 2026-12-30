/** What the worker loop records of a served turn and of an explore round, as pure projections. */
import { locationTemplateOf } from '../../core/http/redirect-location.ts'
import type { ExploreScriptExchange } from '../../core/ports/kovo-scan-runtime.ts'
import { turnUsageMetadata } from '../live-transcript-writer.ts'
import { tallyLedgerSend, type SwarmFloorLedger } from './swarm-floor.ts'
import type { SwarmLlmMessage, SwarmLlmResponse } from './swarm-llm-types.ts'

/** One served turn as its appended message (verbatim) and that message's transcript metadata. */
export function servedTurnMessage(
  res: SwarmLlmResponse,
  durationMs: number,
): [SwarmLlmMessage, { readonly metadata: Record<string, unknown> }] {
  return [
    {
      role: 'assistant',
      content: res.text,
      ...(res.toolCalls.length > 0 ? { tool_calls: res.toolCalls } : {}),
      ...(res.reasoning ? { reasoning: res.reasoning } : {}), // verbatim, replayed every later turn (Law 1)
    },
    {
      metadata: {
        ...turnUsageMetadata(res, durationMs),
        ...(res.thinking?.trim() ? { thinking: res.thinking } : {}),
      },
    },
  ]
}

/** Tap host-recorded exchanges into the run ledger with the op key (`GET /path`). */
export function tallyExploreExchanges(
  ledger: SwarmFloorLedger,
  target: string,
  exchanges: readonly ExploreScriptExchange[],
  counter: (name: string) => void,
): void {
  const targetOrigin = new URL(target).origin
  for (const ex of exchanges) {
    let op: string | null = null
    if (URL.canParse(ex.path, target)) {
      const url = new URL(ex.path, target)
      const where = url.origin === targetOrigin ? '' : url.origin
      op = `${ex.method.toUpperCase()} ${where}${url.pathname}`
    } else counter('kovo_run.unparsable_exchange_path')
    tallyLedgerSend(
      ledger,
      ex.persona,
      ex.status,
      op,
      locationTemplateOf(ex.redirectTarget ?? null),
    )
  }
}
