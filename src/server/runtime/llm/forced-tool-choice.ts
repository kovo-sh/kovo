/**
 * Forced tool choice (`tool_choice` that makes the model call a tool), asked for on any wire and withdrawn only where the
 * provider refuses it.
 *
 * Some deployments reject a forced choice outright: thinking-mode models answer HTTP 400 (`Thinking mode does not support
 * this tool_choice`), and a router with no upstream for it answers HTTP 404. No model table predicts this: the transport
 * (`makeFetch` in `provider.ts`) reads the provider's own rejection, re-sends the identical request ONCE without the
 * field, and strips it before egress for that `(endpoint, model)` pair from then on, exactly like the
 * reasoning-parameter ladder (`reasoning-capability.ts`). Self-bounding: a stripped body carries no forced choice, so a
 * second rejection never retries. Callers keep handling a reply without a tool call.
 */
import type { ProviderProtocol, ProviderSettings } from '../../../domain.ts'
import { assertNever } from '../../run-status.ts'
import { MAX_REASONING_CAPABILITY_ENTRIES } from './reasoning-capability.ts'

type CapabilitySettings = Pick<ProviderSettings, 'endpoint' | 'model'>

/** A caller's tool choice, provider-neutral. */
export type TurnToolChoice = 'auto' | 'none' | 'required'

const TOOL_CHOICE_FIELD = 'tool_choice'

/** The stream option for one turn. `auto` is every wire's default for a tool-bearing request, so it adds no field. */
export function toolChoiceOptionOf(
  protocol: ProviderProtocol,
  choice: TurnToolChoice,
):
  | { readonly toolChoice?: 'none' | 'required' }
  | { readonly toolChoice: 'any' } {
  switch (choice) {
    case 'auto':
      return {}
    case 'none':
      return { toolChoice: 'none' }
    case 'required':
      return { toolChoice: protocol === 'messages' ? 'any' : 'required' }
    default:
      return assertNever(choice, 'TurnToolChoice')
  }
}

/** Pairs that refused a forced choice; shares the reasoning-capability cache bound (oldest evicted on overflow). */
const refusingPairs = new Set<string>()

const pairKey = (s: CapabilitySettings): string =>
  `${s.endpoint.trim().replace(/\/+$/, '').toLowerCase()}\u0000${s.model.trim()}`

/** The body without its forced `tool_choice`, or `null` when it forces nothing. */
function withoutForcedChoice(rawBody: string): string | null {
  if (!rawBody.includes(`"${TOOL_CHOICE_FIELD}"`)) return null
  const { [TOOL_CHOICE_FIELD]: choice, ...rest } = JSON.parse(rawBody) as Record<string, unknown>
  const mode =
    typeof choice === 'object' && choice !== null ? (choice as { type?: unknown }).type : choice
  if (mode === undefined || mode === 'auto' || mode === 'none') return null
  return JSON.stringify(rest)
}

/** Pre-egress: drop the forced choice for a pair that already refused one. */
export function withForcedToolChoiceCapability(settings: CapabilitySettings, rawBody: string): string {
  if (!refusingPairs.has(pairKey(settings))) return rawBody
  return withoutForcedChoice(rawBody) ?? rawBody
}

/** The one immediate re-send after a rejection that names the forced `tool_choice` this body carries, else `null`. */
export function forcedToolChoiceRetryBody(
  settings: CapabilitySettings,
  rawBody: string,
  status: number,
  errText: string,
): string | null {
  if ((status !== 400 && status !== 404) || !errText.includes(TOOL_CHOICE_FIELD)) return null
  const stripped = withoutForcedChoice(rawBody)
  if (stripped === null) return null
  while (refusingPairs.size >= MAX_REASONING_CAPABILITY_ENTRIES) {
    const oldest = refusingPairs.values().next()
    if (oldest.done) break
    refusingPairs.delete(oldest.value)
  }
  refusingPairs.add(pairKey(settings))
  return stripped
}
