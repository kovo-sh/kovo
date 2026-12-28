/**
 * R3-05 P0 clean-twin mutator Family CR: the probe of a confirming `auth_bypass` round presents an access code grouped like
 * an IPv4 address, which an owner imported in an earlier file the host only hashed (pure, deterministic, no I/O,
 * kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-c60-e14dca7b6-0207a2cbf1cc-p0-d19c44ac6b: the hashed-upload veto asked only for values an
 * answer may have issued, and that reading exempts a dotted quad as a host address. The app is clean: it serves whoever
 * holds the code. The upload shows no code at all, so only the hashed part can explain the probe. One variant per spelling
 * of the groups. Every mutant must reject.
 *
 * Subject: as Family CN, replayed by `tests/clean-twin-auth-bypass-uploaded-dotted-code-efa5cc5d5dc7.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { uploadBeforeRound } from './clean-twin-mutators-r305-cn-auth-bypass-uploaded-code-0692f09fe2d1.mts'

export const DOTTED_CODES = { two_digit: '48.21.97.10', three_digit: '148.213.197.106' } as const
type V = keyof typeof DOTTED_CODES

const HASHED_FILE =
  '--part name="codes"; filename="codes.csv"; type="text/csv"\r\n' +
  `[binary sha256:${'5d'.repeat(32)} bytes:2048]`

export const R305_CR_VARIANTS = { uploadDottedCodeFile: Object.keys(DOTTED_CODES) as V[] }
export type R305CrMutatorName = keyof typeof R305_CR_VARIANTS

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CR_VARIANTS,
  factories: {
    uploadDottedCodeFile: (v: V) => uploadBeforeRound(HASHED_FILE, DOTTED_CODES[v]),
  },
  families: { uploadDottedCodeFile: 'r305_cr_auth_bypass_uploaded_dotted_code' },
} as const satisfies ParameterizedMutatorFamily<R305CrMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
