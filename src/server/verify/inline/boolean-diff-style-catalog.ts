import booleanDiffStylesJson from './boolean-diff-styles.data.json' with { type: 'json' }
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import { VALID_BOOLEAN_STYLES } from './differential-arg-shaping.ts'

const CATALOG_SCHEMA = 'kovo-boolean-diff-styles/v1'
const PAIR_FIELDS = ['baseValue', 'trueValue', 'falseValue', 'trueSuffix', 'falseSuffix'] as const

function bad(where: string, problem: string): never {
  throw new Error(`Invalid boolean-diff style catalog: ${where} ${problem}`)
}
const isOneOf = <T extends string>(allowed: readonly T[], v: unknown): v is T =>
  typeof v === 'string' && (allowed as readonly string[]).includes(v)

/** Object with exactly `keys` (unknown or missing keys fail closed). */
function exactRecord(v: unknown, where: string, keys: readonly string[]) {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) bad(where, 'must be an object')
  for (const k of Object.keys(v)) if (!keys.includes(k)) bad(where, `has unknown key "${k}"`)
  for (const k of keys) if (!Object.hasOwn(v, k)) bad(where, `is missing key "${k}"`)
  return v as Record<string, unknown>
}

/** Non-empty array of exact records keyed by unique non-empty string `id`s. */
function idEntries(v: unknown, at: string, keys: readonly string[]) {
  if (!Array.isArray(v) || v.length === 0) bad(at, 'must be a non-empty array')
  const seen = new Set<string>()
  return v.map((entry: unknown, i) => {
    const where = `${at}[${i}]`
    const rec = exactRecord(entry, where, keys)
    const id = rec.id
    if (typeof id !== 'string' || id === '') bad(where, 'id must be a non-empty string')
    if (seen.has(id)) bad(where, `duplicates id "${id}"`)
    seen.add(id)
    return { rec, id, where }
  })
}

/** Fail-closed validator for `boolean-diff-styles.data.json`; throws a descriptive Error on any violation. */
export function parseBooleanDiffStyleCatalog(raw: unknown) {
  const root = exactRecord(raw, 'root', ['schema', 'styles', 'templatePlaceholders', 'invalidHint'])
  if (root.schema !== CATALOG_SCHEMA) bad('schema', `must be "${CATALOG_SCHEMA}"`)
  const synonyms: Record<string, BooleanPairStyle> = {}
  const styles = idEntries(root.styles, 'styles', ['id', 'synonyms'])
  for (const { rec, id, where } of styles) {
    if (!isOneOf(VALID_BOOLEAN_STYLES, id)) bad(where, `id "${id}" is not a boolean pair style`)
    if (!Array.isArray(rec.synonyms)) bad(where, 'synonyms must be an array')
    for (const syn of rec.synonyms as unknown[]) {
      if (typeof syn !== 'string' || !/^[a-z][a-z0-9_]*$/.test(syn)) bad(where, 'bad synonym')
      if (Object.hasOwn(synonyms, syn) || isOneOf(VALID_BOOLEAN_STYLES, syn)) {
        bad(where, `repeats synonym "${syn}"`)
      }
      synonyms[syn] = id
    }
  }
  const phs = idEntries(root.templatePlaceholders, 'templatePlaceholders', [
    'id',
    'token',
    'pairField',
  ])
  const templatePlaceholders = phs.map(({ rec: { token, pairField }, id, where }) => {
    if (typeof token !== 'string' || token === id || !token.includes(id)) {
      bad(where, `token must wrap the variable "${id}"`)
    }
    if (!isOneOf(PAIR_FIELDS, pairField)) bad(where, 'pairField is not a boolean pair field')
    return { token, pairField }
  })
  for (const f of PAIR_FIELDS) {
    const n = templatePlaceholders.filter(p => p.pairField === f).length
    if (n !== 1) bad('templatePlaceholders', `must bind pairField "${f}" exactly once (got ${n})`)
  }
  const hint = root.invalidHint
  if (typeof hint !== 'string' || hint.trim() === '') bad('invalidHint', 'must be non-empty')
  for (const { id } of styles) if (!hint.includes(`'${id}'`)) bad('invalidHint', `omits '${id}'`)
  return { synonyms, templatePlaceholders, invalidHint: hint }
}

export const BOOLEAN_DIFF_STYLE_CATALOG = parseBooleanDiffStyleCatalog(booleanDiffStylesJson)
