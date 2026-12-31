/**
 * Whether a conviction's restriction is about the entity it convicts on. When a same-entity conviction
 * (`restrictsSameEntity`) states the entity its operation reads or changes (`primaryEntity`), the executable text of a
 * restriction span the host resolved must name it: a filter on the choices of another model, or on an embedded child,
 * names another one.
 *
 * The host only looks the stated name up in committed code and never guesses one, so a conviction that states none is
 * not checked here: the fact is optional, and every abstain records whether it was stated.
 * Pure; neutral by construction: it imports no tier file.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { SpanVerification } from './span-attestor.ts'
import {
  restrictsSameEntity,
  type RestrictionBasis,
  type RoledCitation,
} from './verdict-facts-shared.ts'

/** The entity a conviction says its operation reads or changes (`unstated`: it left it out, or the label is another). */
export type PrimaryEntity =
  | { readonly kind: 'unstated' }
  | { readonly kind: 'stated'; readonly name: string }

/** No restriction span of a same-entity conviction that resolved names the entity it states. */
export interface EntityGap {
  readonly entity: string
}

// @syntactic-regex: wire-grammar Unicode general categories (Lu, Ll, L, N): the words of an identifier — never a word list
const IDENTIFIER_WORD = /\p{Lu}+(?!\p{Ll})|\p{Lu}?\p{Ll}+|\p{L}|\p{N}+/gu

// @syntactic-regex: wire-grammar namespace separators of a qualified type name (`Shop::Item`, `shop.Item`) — never a word list
const NAMESPACE_SEPARATOR = /::|[.\\/]/

const wordsOf = (text: string): readonly string[] =>
  (text.match(IDENTIFIER_WORD) ?? []).map(word => word.toLowerCase())

/** The words of an entity name without its namespace (`[]`: the text names nothing). */
const entityWordsOf = (name: string): readonly string[] =>
  wordsOf(name.trim().split(NAMESPACE_SEPARATOR).at(-1) ?? '')

/** Whether `name` holds a name at all. */
export const isEntityName = (name: string): boolean => entityWordsOf(name).length > 0

/** The regular plural spellings of a noun: a table or a collection is often the plural of its model. */
const pluralsOf = (noun: string): readonly string[] => [
  `${noun}s`,
  `${noun}es`,
  ...(noun.endsWith('y') ? [`${noun.slice(0, -1)}ies`] : []),
]

const isSameNoun = (a: string, b: string): boolean =>
  a === b || pluralsOf(a).includes(b) || pluralsOf(b).includes(a)

/**
 * Whether `text` names `entity`, however an identifier spells it (`OrderItem`, `order_items`, `orderItemId`, `/order-items`).
 * Whole words only: `Item` is not named by `itemize`.
 */
export function namesEntity(text: string, entity: string): boolean {
  const wanted = entityWordsOf(entity).join('')
  if (wanted === '') return false
  const longest = Math.max(...pluralsOf(wanted).map(plural => plural.length))
  const words = wordsOf(text)
  return words.some((_, from) => {
    let spelled = ''
    for (let at = from; at < words.length && spelled.length < longest; at += 1) {
      spelled += words[at]!
      if (isSameNoun(spelled, wanted)) return true
    }
    return false
  })
}

/** The stated entity no resolved restriction line names (`null`: one does, none is stated, or the basis is no same-entity one). */
export function entityGapOf(
  conviction: {
    readonly restrictionBasis: RestrictionBasis
    readonly primaryEntity: PrimaryEntity
    readonly citations: readonly RoledCitation[]
  },
  /** One check per citation, in the same order. */
  checks: readonly SpanVerification[],
): EntityGap | null {
  const { restrictionBasis, primaryEntity, citations } = conviction
  if (!restrictsSameEntity(restrictionBasis)) return null
  switch (primaryEntity.kind) {
    case 'unstated':
      return null
    case 'stated': {
      const { name } = primaryEntity
      const isNamed = checks.some(
        (check, i) =>
          check.kind === 'verified' &&
          citations[i]?.role === 'restriction' &&
          namesEntity(check.executableText, name),
      )
      return isNamed ? null : { entity: name }
    }
    default:
      return assertNever(primaryEntity, 'PrimaryEntity')
  }
}

/** One gap in words: what the abstain records, and what the reviewer is told once. */
export const entityGapText = ({ entity }: EntityGap): string =>
  `no executable line cited as restriction names primaryEntity ${JSON.stringify(entity)}`
