/**
 * The request parameters a worker read in the source (`kovo-board route ... --params body:title,visibility,query:notify`),
 * admitted only when the anchored files spell them. A name is checked raw, one step at a time (`meta.source`: `meta`, then
 * `source`), each as a whole identifier or quoted key of at least one file: a schema may declare the parent object in one
 * file and its fields in another. Only then is it folded to its schema spelling (`schemaParamNameOf`), so nothing a value
 * was mixed into is kept. Pure over file text the caller loaded.
 */
import { schemaParamNameOf, type ParamName, type ParamPlane } from '../../protocol/param-name.ts'

/** One anchored file, whole. */
export interface ParamSourceFile {
  readonly path: string
  readonly lines: readonly string[]
}

type SourceParams =
  | { readonly kind: 'verified'; readonly params: readonly ParamName[] }
  | { readonly kind: 'refused'; readonly reason: string }

const refused = (reason: string) => ({ kind: 'refused', reason }) as const

const PLANE_FORM = 'write query:<name> or body:<name>; a plane holds until the next one is named'

/** The plane a `--params` entry may name; `null`: none a source route takes. */
function planeNamed(text: string): Exclude<ParamPlane, 'graphql_arg'> | null {
  switch (text) {
    case 'query':
    case 'body':
      return text
    default:
      return null
  }
}

/** The names of a list as written, each on the plane last named before it (`string`: why the list is refused). */
function rawParamsOf(list: string): readonly ParamName[] | string {
  const params: ParamName[] = []
  let plane: ParamPlane | null = null
  for (const entry of list.split(',').map(e => e.trim())) {
    const colon = entry.indexOf(':')
    if (colon >= 0) {
      plane = planeNamed(entry.slice(0, colon))
      if (plane === null) return `--params '${entry}': unknown plane; ${PLANE_FORM}`
    }
    if (plane === null) return `--params '${entry}' names no plane; ${PLANE_FORM}`
    const name = entry.slice(colon + 1).trim()
    if (name === '') return `--params '${list}' has an empty name`
    params.push({ plane, name })
  }
  return params
}

/** The keys a name descends through: `meta.source` and `meta[source]` are `meta`, then `source`; `ids[]` is `ids`. */
const stepsOf = (name: string): string[] =>
  name.replaceAll('[', '.').replaceAll(']', '.').split('.').filter(Boolean)

const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'

/** Any non-ASCII character counts, so a word is never cut at one. `''`: past an end of the line. */
const isWordChar = (ch: string): boolean =>
  (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || isDigit(ch) || ch === '_' || ch > '\x7f'

const isQuote = (ch: string): boolean => ch === "'" || ch === '"' || ch === '`'

const isIdentifier = (step: string): boolean => {
  const word = step.startsWith('$') ? step.slice(1) : step
  return word !== '' && !isDigit(word[0]!) && [...word].every(isWordChar)
}

/**
 * Whether the text at `start..end` is a whole token: quoted on both sides, or an identifier nothing extends. A `-` or `$`
 * between two words extends them (`page-title`, `row$title`); a leading `$` is a sigil (PHP `$title`).
 */
function isWholeToken(line: string, start: number, end: number): boolean {
  const at = (i: number): string => line.charAt(i)
  const [before, after] = [at(start - 1), at(end)]
  if (isQuote(before) && before === after) return true
  if (!isIdentifier(line.slice(start, end))) return false
  const joins = (ch: string, beyond: string): boolean =>
    isWordChar(ch) || ((ch === '-' || ch === '$') && isWordChar(beyond))
  return !joins(before, at(start - 2)) && !joins(after, at(end + 1)) && after !== '$'
}

function lineSpells(line: string, step: string): boolean {
  for (let i = line.indexOf(step); i >= 0; i = line.indexOf(step, i + 1))
    if (isWholeToken(line, i, i + step.length)) return true
  return false
}

/** Verify a `--params` list against the anchored files, read as one; every name they do not spell is reported. */
export function verifySourceParams(list: string, files: readonly ParamSourceFile[]): SourceParams {
  const raw = rawParamsOf(list)
  if (typeof raw === 'string') return refused(raw)
  const params = new Map<string, ParamName>()
  const reasons: string[] = []
  for (const { plane, name } of raw) {
    const steps = stepsOf(name)
    const missing = steps.filter(step => !files.some(f => f.lines.some(l => lineSpells(l, step))))
    const folded = schemaParamNameOf(name)
    if (steps.length === 0 || name.split('.').includes(''))
      reasons.push(`'${plane}:${name}' is not a dotted name`)
    else if (missing.length > 0)
      reasons.push(
        `'${plane}:${name}': no whole identifier or quoted key '${missing.join("', '")}'`,
      )
    else if (stepsOf(folded).every(step => step === ':id'))
      reasons.push(`'${plane}:${name}' reads as an id or value, not a parameter name`)
    else params.set(`${plane}:${folded}`, { plane, name: folded })
  }
  if (reasons.length === 0) return { kind: 'verified', params: [...params.values()] }
  const paths = [...new Set(files.map(f => f.path))].join(', ')
  return refused(
    `--params ${reasons.join('; ')} (read ${paths}; add the file that spells it with --params-at <file:line>)`,
  )
}
