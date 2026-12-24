/**
 * Per-`(endpoint, model)` reasoning-parameter capability cache for OpenAI-compatible providers.
 *
 * Some OpenAI-compatible `responses` / `chat-completions` deployments (e.g. Azure-hosted DeepSeek
 * models) reject the reasoning request knobs with HTTP 400 `Unsupported parameter: 'reasoning.effort'
 * is not supported with this model.`, or reject the effort VALUE we sent (`Unsupported value: 'medium'`,
 * `error.code: 'unsupported_value'`, `error.param: 'reasoning.effort'`). The provider transport (`makeFetch`
 * in `provider.ts`) uses this module to:
 *   1. detect that 400 class (`isUnsupportedReasoningParam400`, plus the structured value rejection bound to
 *      the request's own reasoning knob: the error envelope's `param`, or the quoted token after the
 *      protocol's `Unsupported value:` prefix naming a reasoning knob / the exact effort value sent),
 *   2. cache the `(endpoint, model)` pair as reasoning-unsupported for the process, and
 *   3. retry the identical request ONCE without the reasoning knobs (`reasoningUnsupportedRetryBody`).
 * Every later request to the same pair is stripped before egress (`withReasoningCapability`), so the
 * capability-incompatible profile is quarantined from the knob for the rest of the process (outliving
 * every run): it never pays the 400 round-trip again, and its turns never fail over on it. The retry is
 * self-bounding: a stripped body carries no reasoning knobs, so a second 400 on it can never trigger another retry.
 *
 * Only top-level protocol config is touched (`reasoning`, `reasoning_effort`, and `reasoning.*` entries
 * of `include`); content-bearing transcript items are never modified. Anthropic `messages` is out of
 * scope (its thinking config is a different contract).
 */
import type { ProviderSettings } from '../../../domain.ts'

type CapabilitySettings = Pick<ProviderSettings, 'endpoint' | 'model' | 'protocol'>

/** Bound on cached unsupported `(endpoint, model)` pairs (oldest evicted on overflow). */
export const MAX_REASONING_CAPABILITY_ENTRIES = 256

const reasoningUnsupportedPairs = new Set<string>()

/** `Unsupported parameter: 'reasoning.effort'`, `Unrecognized request argument supplied: reasoning_effort`, ... */
const UNSUPPORTED_PARAM_NAMING_REASONING_RE = /\b(?:unsupported|unrecognized|unknown)\s+(?:request\s+)?(?:parameter|argument|field)s?\b[^\n]{0,80}?\breasoning(?:[._](?:effort|summary))?\b/i
/** `'reasoning.effort' is not supported with this model`, `reasoning_effort is not supported`, ... */
const REASONING_NOT_SUPPORTED_RE = /\breasoning(?:[._](?:effort|summary))?['"`]?\s+(?:is\s+)?(?:not\s+supported|unsupported|not\s+allowed)\b/i

/** The `(endpoint, model)` pair a wire capability is remembered under. */
export function capabilityKey(settings: Pick<CapabilitySettings, 'endpoint' | 'model'>): string {
  return `${settings.endpoint.trim().replace(/\/+$/, '').toLowerCase()}\u0000${settings.model.trim()}`
}

function appliesTo(settings: CapabilitySettings): boolean {
  return settings.protocol === 'responses' || settings.protocol === 'chat-completions'
}

/** Top-level reasoning request knobs: stripped on a capability mismatch, and (with `reasoning.*`) matched in errors. */
const REASONING_BODY_KNOBS: readonly string[] = ['reasoning', 'reasoning_effort']
/** The OpenAI-compatible error grammar's value-rejection prefix (`Unsupported value: '<token>' ...`). */
const UNSUPPORTED_VALUE_PREFIX = 'unsupported value:'

function namesReasoningKnob(param: string): boolean {
  const name = param.trim()
  return REASONING_BODY_KNOBS.includes(name) || name.startsWith('reasoning.')
}

/** `{ error: { param, message } }` (or a top-level envelope) of a provider error body; `null` when not JSON. */
function errorEnvelope(errText: string): { readonly param: string | null; readonly message: string } | null {
  let parsed: unknown
  try { parsed = JSON.parse(errText) } catch { return null }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
  const outer = parsed as Record<string, unknown>
  const inner = outer.error && typeof outer.error === 'object' && !Array.isArray(outer.error)
    ? outer.error as Record<string, unknown>
    : outer
  return {
    param: typeof inner.param === 'string' ? inner.param : null,
    message: typeof inner.message === 'string' ? inner.message : '',
  }
}

/** The reasoning effort values the outbound body carries (`reasoning.effort`, `reasoning_effort`). */
function sentReasoningEfforts(rawBody: string): string[] {
  let payload: unknown
  try { payload = JSON.parse(rawBody) } catch { return [] }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return []
  const rec = payload as Record<string, unknown>
  const nested = rec.reasoning && typeof rec.reasoning === 'object' ? (rec.reasoning as Record<string, unknown>).effort : undefined
  return [nested, rec.reasoning_effort].filter((v): v is string => typeof v === 'string' && v.length > 0)
}

/** The quoted token right after `Unsupported value:` (`'medium'`, `"reasoning_effort"`), else `null`. */
function unsupportedValueToken(message: string): string | null {
  const at = message.toLowerCase().indexOf(UNSUPPORTED_VALUE_PREFIX)
  if (at < 0) return null
  const rest = message.slice(at + UNSUPPORTED_VALUE_PREFIX.length).trimStart()
  const quote = rest[0]
  if (quote !== "'" && quote !== '"' && quote !== '`') return null
  const end = rest.indexOf(quote, 1)
  return end > 1 ? rest.slice(1, end) : null
}

/**
 * HTTP 400 that rejects a reasoning knob the request actually carries, read from the error's protocol structure: the
 * envelope's `param` names a reasoning knob, or its `Unsupported value:` token is a reasoning knob name or the exact
 * effort value this body sent (Azure: `Unsupported value: 'medium'`).
 */
function rejectsSentReasoningKnob(errText: string, rawBody: string): boolean {
  const envelope = errorEnvelope(errText)
  if (envelope?.param && namesReasoningKnob(envelope.param)) return true
  const token = unsupportedValueToken(envelope?.message || errText)
  if (token === null) return false
  return namesReasoningKnob(token) || sentReasoningEfforts(rawBody).includes(token)
}

/** True when a provider HTTP 400 body says the reasoning request parameter is unsupported. */
export function isUnsupportedReasoningParam400(errText: string): boolean {
  if (!errText) return false
  return UNSUPPORTED_PARAM_NAMING_REASONING_RE.test(errText) || REASONING_NOT_SUPPORTED_RE.test(errText)
}

export function isReasoningUnsupported(settings: CapabilitySettings): boolean {
  return appliesTo(settings) && reasoningUnsupportedPairs.has(capabilityKey(settings))
}

export function noteReasoningUnsupported(settings: CapabilitySettings): void {
  if (!appliesTo(settings)) return
  const key = capabilityKey(settings)
  reasoningUnsupportedPairs.delete(key)
  while (reasoningUnsupportedPairs.size >= MAX_REASONING_CAPABILITY_ENTRIES) {
    const oldest = reasoningUnsupportedPairs.values().next()
    if (oldest.done) break
    reasoningUnsupportedPairs.delete(oldest.value)
  }
  reasoningUnsupportedPairs.add(key)
}

/** Return a JSON body with the reasoning knobs removed, or `null` when the body carries none. */
export function stripReasoningParams(rawBody: string): string | null {
  let payload: unknown
  try { payload = JSON.parse(rawBody) } catch { return null }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null
  const rec = payload as Record<string, unknown>
  let changed = false
  for (const key of REASONING_BODY_KNOBS) {
    if (Object.prototype.hasOwnProperty.call(rec, key)) { delete rec[key]; changed = true }
  }
  if (Array.isArray(rec.include)) {
    const kept = rec.include.filter(entry => !(typeof entry === 'string' && entry.startsWith('reasoning.')))
    if (kept.length !== rec.include.length) {
      changed = true
      if (kept.length) rec.include = kept
      else delete rec.include
    }
  }
  return changed ? JSON.stringify(rec) : null
}

/** Pre-egress: strip the reasoning knobs for a pair already known not to support them. */
export function withReasoningCapability(settings: CapabilitySettings, rawBody: string): string {
  if (!isReasoningUnsupported(settings)) return rawBody
  return stripReasoningParams(rawBody) ?? rawBody
}

/**
 * On an HTTP 400 that rejects the reasoning parameter or the effort value it carries: quarantine the pair
 * (every later body is stripped pre-egress) and return the stripped body for exactly one immediate retry.
 * Returns `null` (no retry) for any other failure, for `messages` protocol, or when the body has no
 * reasoning knobs left to strip (so a 400 on an already-stripped body is never retried again).
 */
export function reasoningUnsupportedRetryBody(
  settings: CapabilitySettings,
  rawBody: string,
  status: number,
  errText: string,
): string | null {
  if (status !== 400 || !appliesTo(settings)) return null
  if (!isUnsupportedReasoningParam400(errText) && !rejectsSentReasoningKnob(errText, rawBody)) return null
  const stripped = stripReasoningParams(rawBody)
  if (stripped === null) return null
  noteReasoningUnsupported(settings)
  return stripped
}
