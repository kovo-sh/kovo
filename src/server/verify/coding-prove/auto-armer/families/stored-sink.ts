/**
 * Adoption of a re-armed stored round (`layer: verify`, pure): the half of the stored-sink auto-armer that the
 * `browser_exec` custody builder reads. The host planned and sent each attempt (`choreography/stored-sink.ts`); an
 * attempt is adopted ONLY when the untouched kernel confirms it citing a write on the planned write's endpoint template,
 * otherwise the original rejection is relayed verbatim. One rejection is adopted too: a visitor's own view (of the round's
 * write or of its replant) that the kernel refuses only because its clean twin is another page.
 * Telemetry never carries nonce or marker plaintext.
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type { SealedBrowserExecRound } from '../../prove-causal-browser-exec-producer.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../../prove-round-state.ts'

export const STORED_SINK_COUNTER = 'coding_prove.auto_armer.stored_sink'

/** The kernel's last browser-sink refusal: every other seal held, and only the twin's page is unproven. */
const TWIN_PAGE_UNPROVEN = 'clean_twin_not_same_page'

/** Which kernel verdict on an attempt may replace the round's own rejection. */
export type StoredSinkAdoption = 'confirmation' | 'confirmation_or_twin_page_unproven'

/** One re-armed sub-round as the host sealed it (`sealed: null`: the step rendered or sent nothing to settle). */
export interface StoredSinkAttempt {
  readonly sealed: SealedBrowserExecRound | null
  /** The planned committed write the confirmation must cite the endpoint template of. */
  readonly write: RecordedProveExchange
  /** The sub-round's transcript when it was sealed. */
  readonly exchanges: readonly RecordedProveExchange[]
  readonly adopts: StoredSinkAdoption
}

const templateOf = (e: RecordedProveExchange): string =>
  `${e.method.toUpperCase()} ${e.origin}${normalizePathTemplate(e.path)}`

/** The kernel confirmed, citing a write on the planned write's endpoint template (structural route + method + origin). */
export function confirmsPlannedWrite(
  out: RoundExecutionResult,
  { exchanges, write }: Pick<StoredSinkAttempt, 'exchanges' | 'write'>,
): boolean {
  if (!out.confirmed) return false
  const cited = out.receipt?.['exchangeIds']
  if (!Array.isArray(cited)) return false
  return exchanges.some(e => cited.includes(e.exchangeId) && templateOf(e) === templateOf(write))
}

/** Adopt the first sealed sub-round whose kernel verdict its attempt `adopts`, else relay `rejected` (pure). */
export function adoptStoredSink(
  rejected: RoundExecutionResult,
  attempts: readonly StoredSinkAttempt[],
  settle: (sealed: SealedBrowserExecRound) => RoundExecutionResult,
  onCounter: (name: string) => void,
): RoundExecutionResult {
  for (const attempt of attempts) {
    if (attempt.sealed === null) {
      onCounter(`${STORED_SINK_COUNTER}.rejected.no_settlement`)
      continue
    }
    const out = settle(attempt.sealed)
    if (confirmsPlannedWrite(out, attempt)) {
      onCounter(`${STORED_SINK_COUNTER}.confirmed`)
      return out
    }
    const code = out.confirmed ? 'endpoint_template_mismatch' : out.reasonCode
    onCounter(`${STORED_SINK_COUNTER}.rejected.${code}`)
    if (
      attempt.adopts === 'confirmation_or_twin_page_unproven' &&
      !out.confirmed &&
      out.reasonCode === TWIN_PAGE_UNPROVEN
    )
      return out
  }
  return rejected
}
