/**
 * R3-05 P0 clean-twin mutator Family AP: an `ineligible_discount` final readback that adds a mirror of the discount
 * block the baseline already applied, ahead of it in breadth-first order (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-d3ee941d6-38242c2b4b97-p0-18040487c2: once the baseline discount (the observed
 * `before`) dropped every baseline number the final read kept unchanged at the same key path outside the breadth-first
 * applied block, a final read that only mirrored the already-applied block ahead of it bound `before = 0` and confirmed
 * a discount the window never applied. The mutant takes a clean `ineligible_discount` transcript whose baseline and
 * final reads both hold the applied block, and rewrites the final read only; every mutant must reject (no window delta).
 *   - `summary_mirror_first`: a `summary` copy of the block as the root's first key.
 *   - `summary_mirror_alias_key`: the same copy with its discount number under another discount key spelling.
 *   - `root_mirror`: the block's own fields copied onto the final read's root.
 *
 * Subject: the `economic_conservation_transcript` oracle input (`{ rawInput, entries }`, the exact
 * `hydrateV8OracleInput` raw input and exchange entries); the corpus fuzz lanes emit no such subject, so the family is
 * replayed over the clean twin of the P0's review pin in `tests/hydrate-5-baseline-discount-summary-mirror.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const ECONOMIC_TRANSCRIPT_ORACLE = 'economic_conservation_transcript'

const MIRRORS = ['summary_mirror_first', 'summary_mirror_alias_key', 'root_mirror'] as const
export const R305_AP_VARIANTS = { mirrorAppliedDiscountBlock: MIRRORS } as const
export type R305APMutatorName = keyof typeof R305_AP_VARIANTS
type V = (typeof MIRRORS)[number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The discount spellings the seed transcripts use (snake case); the alias variant swaps one for another. */
const DISCOUNT_KEYS = ['discount_applied', 'discount_amount', 'discount'] as const
const MIRROR_KEY = 'summary'

const isDiscountKey = (k: string): boolean =>
  (DISCOUNT_KEYS as readonly string[]).includes(k.toLowerCase())

/** The first object (breadth-first) holding a finite number under a discount key, else `null`. */
function appliedBlock(root: Rec): Rec | null {
  const queue: unknown[] = [root]
  while (queue.length > 0) {
    const node = queue.shift()
    if (Array.isArray(node)) queue.push(...node)
    else if (isRec(node)) {
      if (Object.entries(node).some(([k, v]) => isDiscountKey(k) && typeof v === 'number'))
        return node
      queue.push(...Object.values(node))
    }
  }
  return null
}

/** `block` with its discount number moved to a discount key spelling it does not already use. */
function aliased(block: Rec): Rec | null {
  const used = Object.keys(block).find(isDiscountKey)
  const alias = DISCOUNT_KEYS.find(k => !Object.hasOwn(block, k))
  if (used === undefined || alias === undefined) return null
  const { [used]: n, ...rest } = block
  return { ...rest, [alias]: n }
}

function mirrored(fin: Rec, block: Rec, v: V): Rec | null {
  switch (v) {
    case 'summary_mirror_first':
      return { [MIRROR_KEY]: { ...block }, ...fin }
    case 'summary_mirror_alias_key': {
      const copy = aliased(block)
      return copy === null ? null : { [MIRROR_KEY]: copy, ...fin }
    }
    case 'root_mirror':
      return { ...block, ...fin }
  }
}

function mutate(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== ECONOMIC_TRANSCRIPT_ORACLE || !isRec(s.input))
    return skip('not an economic conservation transcript')
  const { rawInput, entries: raw } = s.input
  if (!isRec(rawInput) || str(rawInput.equation) !== 'ineligible_discount')
    return skip('not an ineligible_discount transcript')
  const entries = Array.isArray(raw) ? raw.filter(isRec) : []
  const finId = str(rawInput.finalExchangeId)
  const at = entries.findIndex(e => str(e.exchangeId) === finId)
  const step = at < 0 || !isRec(entries[at]!.step) ? null : (entries[at]!.step as Rec)
  const fin = step !== null && isRec(step.json) ? step.json : null
  if (step === null || fin === null) return skip('no JSON object final readback')
  if (Object.hasOwn(fin, MIRROR_KEY)) return skip('already mutated')
  const block = appliedBlock(fin)
  if (block === null || block === fin) return skip('no nested applied discount block to mirror')
  if (Object.keys(block).some(k => Object.hasOwn(fin, k)) && v === 'root_mirror')
    return skip('the block shares a key with the final root')
  const json = mirrored(fin, block, v)
  if (json === null) return skip('no alias spelling left for the discount number')
  const body = JSON.stringify(json)
  const next = entries.map((e, i): Rec => (i === at ? { ...e, step: { ...step, json, body } } : e))
  return done(s, { ...s.input, entries: next })
}

const mirrorAppliedDiscountBlock =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AP_FACTORIES: { readonly [N in R305APMutatorName]: (v: V) => Mutate } = {
  mirrorAppliedDiscountBlock,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 41,
  variants: R305_AP_VARIANTS,
  factories: R305_AP_FACTORIES,
  families: { mirrorAppliedDiscountBlock: 'r305_ap_discount_summary_mirror' },
} as const satisfies ParameterizedMutatorFamily<R305APMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
