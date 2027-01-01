/**
 * Which values one database cell may join another row by (`layer: runtime`; pure, reads no table or column name). An app
 * may keep several references in one cell (`["crew-1","crew-2"]`, `{crew-1,crew-2}`, `crew-1:editor`), so a cell says
 * more than its whole text. Used only to find joins the grant walk cannot follow: a value too many names a table
 * uncovered, never credits anything.
 */
import { isPlainObj, parseJsonSafe } from '../../protocol/json-path-helpers.ts'

/** What a cell says, each value as it is spelled there. */
export interface CellNames {
  /** The whole text and every list entry or JSON leaf of it: joins any row that says the same value at all. */
  readonly names: readonly string[]
  /**
   * Looser pieces (a JSON property name, a part of a path or of `crew-1:editor`, a word holding a digit): one joins only
   * a row that has it as one of its `names`. Two JSON cells sharing a property name, or two texts a word, are no join.
   */
  readonly words: readonly string[]
}

const LIST_MARKS = ',;|{}[]()\r\n\t'
const PART_MARKS = '/:=&'
const QUOTES = `"'\` `

function splitAt(text: string, marks: string): string[] {
  const out: string[] = []
  let start = 0
  for (let i = 0; i <= text.length; i++) {
    if (i < text.length && !marks.includes(text[i]!)) continue
    if (i > start) out.push(text.slice(start, i))
    start = i + 1
  }
  return out
}

/** `text` without the quotes and spaces around it. */
function unquoted(text: string): string {
  let [from, to] = [0, text.length]
  while (from < to && QUOTES.includes(text[from]!)) from++
  while (to > from && QUOTES.includes(text[to - 1]!)) to--
  return text.slice(from, to)
}

const hasDigit = (v: string): boolean => [...v].some(ch => ch >= '0' && ch <= '9')

/** The scalar leaves and the property names of a JSON array or object, or `null` when `text` is neither. */
function jsonParts(text: string): { leaves: string[]; properties: string[] } | null {
  const parsed = parseJsonSafe(text)
  if (!parsed.ok || typeof parsed.value !== 'object' || parsed.value === null) return null
  const leaves: string[] = []
  const properties: string[] = []
  const pending: unknown[] = [parsed.value]
  // An array iterates the values appended while it is walked: one pass reads every depth.
  for (const v of pending) {
    if (Array.isArray(v)) {
      for (const entry of v) pending.push(entry)
    } else if (isPlainObj(v)) {
      for (const [property, value] of Object.entries(v)) {
        properties.push(property)
        pending.push(value)
      }
    } else if (typeof v === 'string') {
      leaves.push(v)
    } else if (v !== null && typeof v !== 'boolean') {
      // A number, or the exact digits `parseJsonSafe` keeps of one too large for a double.
      leaves.push(JSON.stringify(v))
    }
  }
  return { leaves, properties }
}

/** Everything the cell spelled `text` may join another row by (module doc). */
export function cellNamesOf(text: string): CellNames {
  // A text that is no JSON (or too large to decode) is split at its list marks instead, never skipped.
  const json = jsonParts(text)
  const entries = (json?.leaves ?? [text]).flatMap(v => [
    v,
    ...splitAt(v, LIST_MARKS).map(unquoted),
  ])
  const words = entries.flatMap(entry => {
    const spaced = splitAt(entry, ' ')
    // A spaced-out word of letters alone is prose.
    const kept = spaced.length > 1 ? spaced.filter(hasDigit) : spaced
    return kept.flatMap(w => [w, ...splitAt(w, PART_MARKS)].map(unquoted))
  })
  return { names: [text, ...entries], words: [...(json?.properties ?? []), ...words] }
}
