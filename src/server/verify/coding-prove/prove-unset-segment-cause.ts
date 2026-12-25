/**
 * Root cause of a stringified-nullish path refusal (`layer: verify`, pure): the refused request never reached the wire,
 * but when the app had already rejected the round's setup, the unset id is only the symptom. The round then rejects as
 * `setup_rejected_non2xx` (a retest settles it as glue), with the refusal kept in the hint, when either:
 *   - every owner setup that carried the round's `victimCanary` got a non-2xx (`missingOwnerCanaryDiagnostic`); or
 *   - the round is canary-less (the write / delete recipes) and its state-changing setup only ever got a non-2xx.
 * Any other unset segment (a 2xx create whose id was read off the wrong property) stays the script's own
 * `sandbox_api_misuse`. Never a confirmation.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { missingOwnerCanaryDiagnostic } from './prove-missing-owner-diagnostic.ts'
import { redirectedSetupLine } from './prove-redirect-create.ts'
import { clipperOf, traceOf } from './prove-rejection-trace.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import {
  type RoundExecutionResult,
  type RoundState,
  scrubMintedSecretsFromBody,
} from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { ProveUnsetPathSegmentError } from './prove-url-literal-segments.ts'

type UnsetSegmentRound = Pick<RoundState, 'canaries' | 'exchanges' | 'mints' | 'mathChallenges'>

export function refusedSetupBehindUnsetSegment(
  err: unknown,
  state: UnsetSegmentRound,
  mode: string | undefined,
  pathTemplate: string | undefined,
): RoundExecutionResult | null {
  if (!(err instanceof ProveUnsetPathSegmentError)) return null
  const hintMode = mode === 'write' || mode === 'delete' ? mode : 'read'
  const cause = missingOwnerCanaryDiagnostic(state.canaries, state.exchanges, hintMode)
  const hint = cause.reasonCode === 'setup_rejected_non2xx' ? cause.hint : refusedSetupHint(state)
  if (hint === null) return null
  return rejectedSettlement(pathTemplate, 'setup_rejected_non2xx', `${hint}\n${err.message}`)
}

/**
 * The rejected setup step of a round no setup of which answered 2xx, or `null`. A setup is a non-probe exchange that
 * changes state or that the script bound as `victimSetup`; a bound one is cited first, else the latest rejected one.
 */
function refusedSetupHint(state: UnsetSegmentRound): string | null {
  const { exchanges } = state
  const setups = exchanges.filter(
    e => e.roleTag !== 'probe' && (e.roleTag === 'victimSetup' || !isBodilessReadMethod(e.method)),
  )
  if (setups.some(e => isHttp2xx(e.status))) return null
  const refused = setups.findLast(e => e.roleTag === 'victimSetup') ?? setups.at(-1)
  if (refused === undefined) return null
  // The step's own trace line: method, path, status and the scrubbed, redacted and clipped response excerpt.
  const trace = traceOf(exchanges, clipperOf(undefined), t => scrubMintedSecretsFromBody(t, state))
  const step = trace[exchanges.indexOf(refused)]!
  const advice =
    redirectedSetupLine(exchanges, [refused], []) ??
    'Fix that setup request (required fields, CSRF, persona rights) until it returns 2xx.'
  return (
    `The target rejected the round's setup, so there was no created id to read: ${step}\n` +
    `${advice} Check \`res.ok\` before reading an id from its body.`
  )
}
