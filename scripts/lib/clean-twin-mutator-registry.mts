/**
 * Auto-discovered clean-twin mutator families (the registry behind `clean-twin-mutator.mts`).
 *
 * A family is ONE file, `scripts/lib/clean-twin-mutators-<family>.mts`, with no hub to edit. It exports its registration
 * and merges its mutator names into the open `MutatorCategories` interface (so `MutatorName` and friends include them):
 *
 *   export const MUTATOR_FAMILY_MODULE = {
 *     kind: 'parameterized', order: 100, variants: MY_VARIANTS, factories: MY_FACTORIES,
 *     families: { myMutator: 'r305_x_my_family' },
 *   } as const satisfies ParameterizedMutatorFamily<MyMutatorName>
 *   declare module './clean-twin-mutator-registry.mts' {
 *     interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
 *   }
 *
 * Every entry carries a {@link MutatorPolarity}, implied by the family `kind`: `plain` / `parameterized` families rewrite a
 * true positive into a clean twin the kernel must reject; a `noise_preserve` family adds benign wire noise the verdict must
 * survive.
 *
 * Discovery fails closed: a missing or malformed registration, or a mutator name registered twice, throws at load.
 */
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

import { assertNever } from '../../src/shared/run-status.ts'
import { isRec, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

type Mutate = (subject: FuzzSubject) => MutationResult

interface FamilyOrder {
  /**
   * Registry position: the order mutants are replayed and reported in; the original families hold 1–18. A new family
   * takes 100 and lands after them. Equal orders are legal: ties sort by file name.
   */
  readonly order: number
}
/** Mutators that take no parameter, all of one category. */
export interface PlainMutatorFamily<N extends string = string> extends FamilyOrder {
  readonly kind: 'plain'
  readonly category: string
  readonly mutators: readonly { readonly name: N; readonly mutate: Mutate }[]
}
/** R3-05 mutators, each registered once per variant; `families` names each mutator's protocol-algebraic family. */
export interface ParameterizedMutatorFamily<N extends string = string> extends FamilyOrder {
  readonly kind: 'parameterized'
  readonly variants: { readonly [K in N]: readonly string[] }
  readonly factories: { readonly [K in N]: (variant: never) => Mutate }
  readonly families: { readonly [K in N]: `r305_${string}` }
}
/**
 * Benign wire noise: every mutant of a confirming subject must still confirm. `over: 'any'` noise carries no fact a verdict
 * may rest on either way, so it must also leave a rejecting clean twin rejected; `over: 'confirmed'` is judged on true
 * positives only.
 */
export interface NoisePreserveMutatorFamily<N extends string = string> extends FamilyOrder {
  readonly kind: 'noise_preserve'
  readonly over: PreservedVerdicts
  readonly category: `noise_${string}`
  readonly mutators: readonly { readonly name: N; readonly mutate: Mutate }[]
}
export type MutatorFamilyModule =
  | PlainMutatorFamily
  | ParameterizedMutatorFamily
  | NoisePreserveMutatorFamily

/** Which unmutated verdicts a noise mutant must keep: a confirmation only, or a rejection as well. */
export type PreservedVerdicts = 'confirmed' | 'any'
/** What the untouched kernel owes a mutant of a confirming subject. */
export type MutatorPolarity =
  | { readonly kind: 'must_reject' }
  | { readonly kind: 'must_preserve'; readonly over: PreservedVerdicts }

/** Mutator name -> category of one registration, for merging into `MutatorCategories`. */
export type CategoriesOf<M extends MutatorFamilyModule> = M extends
  | PlainMutatorFamily
  | NoisePreserveMutatorFamily
  ? { readonly [N in M['mutators'][number]['name']]: M['category'] }
  : M extends ParameterizedMutatorFamily
    ? M['families']
    : never

/** Mutator name -> category over every family: open, each family module merges its own names in. */
// oxlint-disable-next-line typescript/no-empty-object-type -- filled by declaration merging
export interface MutatorCategories {}

export interface MutatorFamilySource {
  /** Where the registration came from (named in every error). */
  readonly file: string
  readonly family: MutatorFamilyModule
}
export interface MutatorEntry {
  readonly name: string
  readonly variant: string | null
  readonly mutate: Mutate
  readonly polarity: MutatorPolarity
}
export interface MutatorRegistry {
  readonly entries: readonly MutatorEntry[]
  readonly categories: ReadonlyMap<string, string>
}

const FAMILY_FILE = /^clean-twin-mutators-.+\.mts$/
const CATEGORY = /^[a-z][a-z0-9_]*$/

const isMutate = (v: unknown): v is Mutate => typeof v === 'function'
const isFactory = (v: unknown): v is (variant: string) => Mutate => typeof v === 'function'
const isName = (v: unknown): v is string => typeof v === 'string' && v !== ''
const isNoise = (v: unknown): v is `noise_${string}` =>
  typeof v === 'string' && CATEGORY.test(v) && v.startsWith('noise_')
const isR305 = (v: unknown): v is `r305_${string}` =>
  typeof v === 'string' && CATEGORY.test(v) && v.startsWith('r305_')

/** The registration a family module exports; anything malformed throws, naming the file. */
function parseFamily(file: string, exported: unknown): MutatorFamilyModule {
  const fail = (why: string): never => {
    throw new TypeError(`${file}: MUTATOR_FAMILY_MODULE ${why}`)
  }
  if (!isRec(exported)) return fail('is not exported')
  const { kind, order } = exported
  if (typeof order !== 'number' || !Number.isFinite(order)) return fail('has no finite `order`')
  if (kind === 'plain' || kind === 'noise_preserve') {
    const { category, mutators, over } = exported
    if (typeof category !== 'string' || !CATEGORY.test(category))
      return fail(`has an invalid category ${JSON.stringify(category)}`)
    // The `noise_` prefix and the kind imply each other, so a category alone always tells the polarity.
    if (isNoise(category) !== (kind === 'noise_preserve'))
      return fail(`has category ${JSON.stringify(category)} under kind ${JSON.stringify(kind)}`)
    if (!Array.isArray(mutators) || mutators.length === 0) return fail('registers no mutator')
    const parsed = mutators.map((m: unknown) =>
      isRec(m) && isName(m.name) && isMutate(m.mutate)
        ? { name: m.name, mutate: m.mutate }
        : fail('has a mutator without a name or a `mutate` function'),
    )
    if (kind === 'plain') return { kind, order, category, mutators: parsed }
    if (!isNoise(category) || (over !== 'confirmed' && over !== 'any'))
      return fail(`has an invalid \`over\` ${JSON.stringify(over)}`)
    return { kind, order, over, category, mutators: parsed }
  }
  if (kind === 'parameterized') {
    const { variants, factories, families } = exported
    if (!isRec(variants) || !isRec(factories) || !isRec(families))
      return fail('needs `variants`, `factories` and `families` records')
    const names = Object.keys(variants)
    if (names.length === 0) return fail('registers no mutator')
    for (const name of [...Object.keys(factories), ...Object.keys(families)])
      if (!Object.hasOwn(variants, name)) return fail(`declares no variants for ${name}`)
    const parsed = names.map(name => {
      const points = variants[name]
      if (!Array.isArray(points) || points.length === 0) return fail(`has no variant of ${name}`)
      if (!points.every(isName) || new Set(points).size !== points.length)
        return fail(`has an empty or duplicate variant of ${name}`)
      const factory = Object.hasOwn(factories, name) ? factories[name] : undefined
      if (!isFactory(factory)) return fail(`has no factory for ${name}`)
      const family = Object.hasOwn(families, name) ? families[name] : undefined
      if (!isR305(family))
        return fail(`has an invalid family ${JSON.stringify(family)} for ${name}`)
      return { name, points, factory, family }
    })
    return {
      kind,
      order,
      variants: Object.fromEntries(parsed.map(p => [p.name, p.points])),
      factories: Object.fromEntries(parsed.map(p => [p.name, p.factory])),
      families: Object.fromEntries(parsed.map(p => [p.name, p.family])),
    }
  }
  return fail(`has an unknown kind ${JSON.stringify(kind)}`)
}

/** Every `clean-twin-mutators-*.mts` family module directly in `dir`, by file name. */
export async function discoverMutatorFamilies(dir: string): Promise<MutatorFamilySource[]> {
  const files = readdirSync(dir)
    .filter(f => FAMILY_FILE.test(f))
    .sort()
  if (files.length === 0) throw new Error(`no clean-twin mutator family module in ${dir}`)
  return Promise.all(
    files.map(async file => {
      const loaded = (await import(pathToFileURL(join(dir, file)).href)) as Record<string, unknown>
      return { file, family: parseFamily(file, loaded.MUTATOR_FAMILY_MODULE) }
    }),
  )
}

/** The polarity a family's kind implies (no module declares one). */
function polarityOf(family: MutatorFamilyModule): MutatorPolarity {
  switch (family.kind) {
    case 'plain':
    case 'parameterized':
      return { kind: 'must_reject' }
    case 'noise_preserve':
      return { kind: 'must_preserve', over: family.over }
    default:
      return assertNever(family)
  }
}

function entriesOf(family: MutatorFamilyModule): (MutatorEntry & { readonly category: string })[] {
  const polarity = polarityOf(family)
  if (family.kind !== 'parameterized')
    return family.mutators.map(({ name, mutate }) => ({
      name,
      variant: null,
      mutate,
      polarity,
      category: family.category,
    }))
  return Object.entries(family.variants).flatMap(([name, variants]) => {
    const factory = family.factories[name] as (variant: string) => Mutate
    const category = family.families[name]!
    return variants.map(variant => ({
      name,
      variant,
      mutate: factory(variant),
      polarity,
      category,
    }))
  })
}

/** Reduce `sources` to one ordered registry; a mutator name two registrations (or one, twice) claim throws. */
export function buildMutatorRegistry(sources: readonly MutatorFamilySource[]): MutatorRegistry {
  const ordered = [...sources].sort(
    (a, b) => a.family.order - b.family.order || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0),
  )
  const entries: MutatorEntry[] = []
  const categories = new Map<string, string>()
  const owner = new Map<string, string>()
  for (const { file, family } of ordered) {
    const claimed = new Set<string>()
    for (const { category, ...entry } of entriesOf(family)) {
      const taken = owner.get(entry.name)
      if (taken !== undefined || (entry.variant === null && claimed.has(entry.name)))
        throw new TypeError(
          `duplicate clean-twin mutator ${JSON.stringify(entry.name)}: ${taken ?? file} and ${file}`,
        )
      claimed.add(entry.name)
      categories.set(entry.name, category)
      entries.push(entry)
    }
    for (const name of claimed) owner.set(name, file)
  }
  return { entries, categories }
}
