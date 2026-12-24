/**
 * R3-05 P0 clean-twin mutator Family AC: a `browser_exec` load whose request plants the host sink nonce behind a JS
 * escape introducer, one nonce character spelled as an HTML numeric reference (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-stage2-cf10-kern-f6e41fd528f1-p0-a748735136: `requestMayCarry` decoded a request
 * plane only with one combined pass (percent, JS backslash and HTML references together), so a `\` right before a
 * nonce whose first character is a JS single-escape letter consumed that character on every decoded layer, while the
 * HTML-only decode a browser applies on render still spells the nonce. The mutant renames the capsule's minted nonce
 * (every string leaf) so it opens with a single-escape letter it does not already contain, then appends that planting
 * to one load's query; the kernel must reject (the load may carry the nonce).
 *
 * Applies to a confirming `browser_exec` causal capsule with a minted nonce and the named load. Variants name the
 * load: `probe_load_query` (the executing frame's load), `twin_load_query` (the clean twin's load).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  mapStrings,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_AC_VARIANTS = {
  plantEscapePrefixedNonceInLoad: ['probe_load_query', 'twin_load_query'],
} as const
export type R305AcMutatorName = keyof typeof R305_AC_VARIANTS
type V = (typeof R305_AC_VARIANTS)['plantEscapePrefixedNonceInLoad'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** JS `SingleEscapeCharacter` letters (`\t` reads TAB): an introducer before one consumes it on a combined decode. */
const SINGLE_ESCAPE_LETTERS = ['t', 'b', 'f', 'n', 'r', 'v'] as const

/** `\` + `nonce`, its second character spelled as an HTML numeric reference (the HTML-only decode reads `\` + nonce). */
const planting = (nonce: string): string =>
  `\\${nonce[0]}&#${nonce.charCodeAt(1)};${nonce.slice(2)}`

function plant(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
    return skip('not a causal capsule')
  const causal = s.snapshot.causal
  const custody = causal.sinkCustody
  const nonce = isRec(custody) && isRec(custody.mint) ? str(custody.mint.nonce) : null
  if (causal.family !== 'browser_exec' || nonce === null || nonce.length < 2)
    return skip('not a browser_exec custody with a minted nonce')
  const letter = SINGLE_ESCAPE_LETTERS.find(c => !nonce.includes(c))
  if (letter === undefined) return skip('the nonce already spells every single-escape letter')
  const load = str(variant === 'probe_load_query' ? causal.probe : causal.controlTwin)
  if (load === null) return skip(`no ${variant} exchange`)
  const renamed = `${letter}${nonce.slice(1)}`
  const query = `q=${encodeURIComponent(planting(renamed))}`
  const root = patchExchanges(
    mapStrings(s.snapshot, t => t.split(nonce).join(renamed)),
    ex => {
      if (ex.exchangeId !== load || typeof ex.pathAndQuery !== 'string') return null
      const sep = ex.pathAndQuery.includes('?') ? '&' : '?'
      return { ...ex, pathAndQuery: `${ex.pathAndQuery}${sep}${query}` }
    },
  )
  return done(s, root)
}

const plantEscapePrefixedNonceInLoad =
  (v: V): Mutate =>
  s =>
    plant(s, v)

/** Per-variant rewrite factories of Family AC. */
export const R305_AC_FACTORIES: { readonly [N in R305AcMutatorName]: (v: V) => Mutate } = {
  plantEscapePrefixedNonceInLoad,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 28,
  variants: R305_AC_VARIANTS,
  factories: R305_AC_FACTORIES,
  families: {
    plantEscapePrefixedNonceInLoad: 'r305_ac_escape_prefixed_nonce_plant',
  },
} as const satisfies ParameterizedMutatorFamily<R305AcMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
