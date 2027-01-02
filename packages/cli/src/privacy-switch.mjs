// The CLI's reading of a privacy switch. The npm package cannot import the server's `src/domain/env-switch.ts`; the two must agree.
const OFF_WORDS = Object.freeze(['', '0', 'false', 'no', 'off'])

/** Only an empty value or a word for "off" leaves the switch off: a mistyped one is on. @param {string | undefined} raw */
export const isPrivacySwitchOn = raw => !OFF_WORDS.includes((raw ?? '').trim().toLowerCase())
