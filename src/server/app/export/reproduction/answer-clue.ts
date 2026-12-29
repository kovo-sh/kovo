/** What a reader looks for in an answer: the one place where it differs from an earlier answer, or gives back what was sent. */
import { decodeHtmlCharRefs } from '../../../core/http/html-char-refs.ts'
import { htmlDomTokens } from '../../../core/http/html-dom-codec.ts'
import {
  isContainer,
  jsonPathOf,
  type JsonPlace,
  walkJson,
  WHOLE_DOCUMENT,
} from '../../../core/json/json-walk.ts'

/** The name of a value: in a JSON document the place it stands in. */
export type ValueName = string | JsonPlace

export const nameText = (name: ValueName): string =>
  typeof name === 'string' ? name : jsonPathOf(name)

/** One value an answer shows, and where. */
export interface AnswerPiece {
  readonly place: ValueName
  readonly value: string
}

/** Every scalar of a JSON document with its place. */
export function jsonLeavesOf(document: unknown): { place: JsonPlace; value: string }[] {
  if (!isContainer(document)) return [{ place: WHOLE_DOCUMENT, value: String(document) }]
  const leaves: { place: JsonPlace; value: string }[] = []
  walkJson(document, WHOLE_DOCUMENT, (key, value, around) => {
    const place = { around, key }
    if (isContainer(value)) return place
    leaves.push({ place, value: String(value) })
    return null
  })
  return leaves
}

/** `undefined`: it is not JSON. */
export const parsedJson = (text: string): unknown => {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

function piecesOf(answer: string): readonly AnswerPiece[] {
  const document = parsedJson(answer)
  if (document !== undefined) return jsonLeavesOf(document)
  // Not JSON: read it as a page. A plain text is one run of text there.
  return htmlDomTokens(answer).tokens.flatMap((token): AnswerPiece[] => {
    const attributes = (): AnswerPiece[] =>
      token.kind === 'startTag' || token.kind === 'rawText'
        ? token.attributes.map(a => ({
            place: `${token.name}.${a.name}`,
            value: decodeHtmlCharRefs(a.value, 'attribute').trim(),
          }))
        : []
    if (token.kind === 'text')
      return [{ place: 'text', value: decodeHtmlCharRefs(token.raw, 'text').trim() }]
    if (token.kind === 'rawText')
      return [...attributes(), { place: token.name, value: token.text.trim() }]
    return attributes()
  })
}

/** One value of an answer, and every place that shows it: its name says whether it is a secret. */
export interface AnswerValue {
  readonly value: string
  readonly places: readonly ValueName[]
}

function valuesOf(answer: string): readonly AnswerValue[] {
  const pieces = piecesOf(answer).filter(({ value }) => value !== '')
  return [...Map.groupBy(pieces, p => p.value)].map(([value, shown]) => ({
    value,
    places: [...new Set(shown.map(p => p.place))],
  }))
}

export const isDigit = (c: string): boolean => c >= '0' && c <= '9'

/** A digit or a letter: only a letter has two cases. */
export const isWordCharacter = (c: string | undefined): boolean =>
  c !== undefined && (isDigit(c) || c.toLowerCase() !== c.toUpperCase())

/** Whether `text` holds `value` as a whole: `211601` does not hold a sent `1`. */
export function holdsValue(text: string, value: string): boolean {
  if (value === '') return false
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
    const cutsStart = isWordCharacter(value[0]) && isWordCharacter(text[at - 1])
    const cutsEnd = isWordCharacter(value.at(-1)) && isWordCharacter(text[at + value.length])
    if (!cutsStart && !cutsEnd) return true
  }
  return false
}

export type AnswerChange =
  | { readonly kind: 'same' }
  /** One value stands here that the earlier answer did not have; `before`: the one value it had instead. */
  | { readonly kind: 'one'; readonly value: AnswerValue; readonly before: AnswerValue | null }
  /** They differ in several places. */
  | { readonly kind: 'several' }

/** How `answer` differs from an `earlier` one. Of several new values, one that holds a value just `sent` is the clue. */
export function answerChangeOf(
  answer: string,
  earlier: string,
  sent: readonly string[],
): AnswerChange {
  if (answer === earlier) return { kind: 'same' }
  const [here, there] = [valuesOf(answer), valuesOf(earlier)]
  const missingIn = (other: readonly AnswerValue[]): ((v: AnswerValue) => boolean) => {
    const values = new Set(other.map(v => v.value))
    return v => !values.has(v.value)
  }
  const fresh = here.filter(missingIn(there))
  const gone = there.filter(missingIn(here))
  const echoing = fresh.filter(v => sent.some(s => holdsValue(v.value, s)))
  const [value, ...others] = echoing.length === 1 ? echoing : fresh
  if (value === undefined || others.length > 0) return { kind: 'several' }
  const before = fresh.length === 1 && gone.length === 1 ? gone[0]! : null
  return { kind: 'one', value, before }
}

/** Whether the answer shows `value` as one of its values or inside one. */
export const answerShows = (answer: string, value: string): boolean =>
  valuesOf(answer).some(v => holdsValue(v.value, value))
