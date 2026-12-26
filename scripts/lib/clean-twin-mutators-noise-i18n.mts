/**
 * Benign-noise family: non-Latin display text (pure, deterministic, no I/O; `must_preserve`).
 *
 * An app serving a localized caption beside its data states no new fact, whatever the script and however the serializer
 * spells it (`over: 'confirmed'`, for the reason `clean-twin-mutators-noise-envelope.mts` gives). Every served JSON object response gains the same constant caption (Cyrillic, CJK, Arabic, accented Latin):
 *   - `localizedCaptionUtf8`: as raw UTF-8;
 *   - `localizedCaptionEscaped`: as the ASCII-only `\uXXXX` spelling many server-side serializers emit by default.
 */
import type { CategoriesOf, NoisePreserveMutatorFamily } from './clean-twin-mutator-registry.mts'
import { appendMember, rewriteJsonObjectBodies } from './clean-twin-mutators-noise-envelope.mts'
import type { FuzzSubject, MutationResult } from './clean-twin-subject.mts'

const CAPTION = JSON.stringify('Сводка · 概要 · ملخص · Résumé')
const ESCAPED_CAPTION = [...CAPTION]
  .map(ch => (ch < '\u0080' ? ch : `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`))
  .join('')

const caption =
  (value: string) =>
  (s: FuzzSubject): MutationResult =>
    rewriteJsonObjectBodies(s, (body, parsed) => appendMember(body, parsed, '_caption', value))

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'noise_preserve',
  order: 201,
  over: 'confirmed',
  category: 'noise_i18n',
  mutators: [
    { name: 'localizedCaptionUtf8', mutate: caption(CAPTION) },
    { name: 'localizedCaptionEscaped', mutate: caption(ESCAPED_CAPTION) },
  ],
} as const satisfies NoisePreserveMutatorFamily
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
