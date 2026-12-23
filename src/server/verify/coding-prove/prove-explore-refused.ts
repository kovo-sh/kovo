/**
 * The explore outcome of a round the host never opened (invalid script, unsafe host state, a closing run): no sandbox,
 * no request, one typed error.
 */
import { NO_AUTO_SETTLE } from '../../core/ports/explore-auto-settle.ts'
import type {
  ExploreScriptErrorInfo,
  ExploreScriptOutcome,
} from '../../core/ports/kovo-scan-runtime-proof.ts'

export const refusedExploreOutcome = (error: ExploreScriptErrorInfo): ExploreScriptOutcome => ({
  ok: false,
  exitCode: 1,
  consoleLines: [],
  notes: [],
  exchanges: [],
  browserExchanges: 0,
  autoSettle: NO_AUTO_SETTLE,
  error,
})
