/**
 * Root cause of a stringified-nullish path refusal (`layer: verify`, pure): the refused request never reached the wire,
 * but when the app had already rejected every owner setup that carried the round's `victimCanary`, the unset id is only
 * the symptom. The round then rejects as `setup_rejected_non2xx` (a retest settles it as glue), with the refusal kept in
 * the hint. Any other unset segment stays the script's own `sandbox_api_misuse`. Never a confirmation.
 */
import { missingOwnerCanaryDiagnostic } from './prove-missing-owner-diagnostic.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { ProveUnsetPathSegmentError } from './prove-url-literal-segments.ts'

export function refusedSetupBehindUnsetSegment(
  err: unknown,
  state: Pick<RoundState, 'canaries' | 'exchanges'>,
  mode: string | undefined,
  pathTemplate: string | undefined,
): RoundExecutionResult | null {
  if (!(err instanceof ProveUnsetPathSegmentError)) return null
  const hintMode = mode === 'write' || mode === 'delete' ? mode : 'read'
  const cause = missingOwnerCanaryDiagnostic(state.canaries, state.exchanges, hintMode)
  if (cause.reasonCode !== 'setup_rejected_non2xx') return null
  return rejectedSettlement(pathTemplate, cause.reasonCode, `${cause.hint}\n${err.message}`)
}
