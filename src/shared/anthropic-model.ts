/** Which model identifiers name an Anthropic model: one list for the Tier 2 review guard and the Settings warning. */

/** Anthropic provider / model-family names a Tier 2 attorney identifier may never contain (case-insensitive). */
const ANTHROPIC_MODEL_FAMILY = ['claude', 'sonnet', 'opus', 'haiku', 'anthropic'] as const

/** Whether a profile id, model id or endpoint names an Anthropic model or provider. */
export function namesAnthropicModel(identifier: string): boolean {
  const folded = identifier.toLowerCase()
  return ANTHROPIC_MODEL_FAMILY.some(name => folded.includes(name))
}
