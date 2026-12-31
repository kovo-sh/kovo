/** On/off environment switches: one reading of the usual words, shared by everything that asks for one. */

/** Env-boolean wire codec: the conventional switch tokens decode to a boolean; empty/unknown → `null`. */
const ENV_BOOLEAN_CODEC: Readonly<Record<string, boolean>> = {
  '1': true,
  true: true,
  yes: true,
  on: true,
  '0': false,
  false: false,
  no: false,
  off: false,
}

export function decodeEnvBoolean(raw: string | undefined): boolean | null {
  const token = (raw ?? '').trim().toLowerCase()
  return Object.hasOwn(ENV_BOOLEAN_CODEC, token) ? ENV_BOOLEAN_CODEC[token]! : null
}

/**
 * Whether a privacy switch (`KOVO_OFFLINE`, `KOVO_ZDR_MODE`) is on. Fails closed: only an empty value or a word for "off"
 * leaves it off, so a mistyped one keeps data in instead of silently letting it out. The CLI's copy is
 * `packages/cli/src/privacy-switch.mjs`.
 */
export function isPrivacySwitchOn(raw: string | undefined): boolean {
  return (raw ?? '').trim() !== '' && decodeEnvBoolean(raw) !== false
}
