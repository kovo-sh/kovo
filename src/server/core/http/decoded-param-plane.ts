/**
 * The one lossless decoded parameter plane for `application/x-www-form-urlencoded` bodies and URL query strings.
 *
 * A parameter plane never silently collapses a repeated key with last-wins: a key that appears more than once (after
 * percent-decoding and optional case folding) yields `kind: 'ambiguous_duplicate_key'`, so a consumer must decide
 * explicitly how to treat parameter pollution instead of reading whichever spelling a map happened to keep. Malformed
 * percent escapes fail closed with a typed rejection rather than leaking the raw spelling into the plane.
 *
 * `FormFieldKey` and `FormFieldValue` are distinct nominal brands, so a key can never flow into a value set (and vice
 * versa) without a compile error; {@link allDecodedValues} is the only value projection.
 */

declare const formFieldKeyBrand: unique symbol
declare const formFieldValueBrand: unique symbol

/** A percent-decoded (and, when requested, case-folded) parameter name. */
export type FormFieldKey = string & { readonly [formFieldKeyBrand]: 'FormFieldKey' }
/** A percent-decoded parameter value. */
export type FormFieldValue = string & { readonly [formFieldValueBrand]: 'FormFieldValue' }

export type DecodedParamEntry = readonly [FormFieldKey, FormFieldValue]

export type DecodedParamPlane =
  | {
      readonly kind: 'unique'
      readonly values: ReadonlyMap<FormFieldKey, FormFieldValue>
      readonly entries: readonly DecodedParamEntry[]
    }
  | {
      readonly kind: 'ambiguous_duplicate_key'
      /** Each repeated key once, in the order its first repetition was seen. */
      readonly duplicateKeys: readonly FormFieldKey[]
      readonly entries: readonly DecodedParamEntry[]
    }

/** Fail-closed rejection: a `%` escape that is not `%XX` hex, or escapes that do not form valid UTF-8. */
export interface MalformedParamPlane {
  readonly kind: 'malformed_percent_encoding'
  /** The raw (undecoded) `name=value` segment that failed to decode. */
  readonly rawSegment: string
}

export type DecodedParamPlaneParse = DecodedParamPlane | MalformedParamPlane

export interface DecodedParamPlaneOptions {
  /** Fold keys to lower case before duplicate detection; the plane then carries the folded keys. */
  readonly caseFoldKeys?: boolean
}

type PlusSemantics = 'plus_is_space' | 'plus_is_literal'

/** RFC 3986 query string (`+` stays literal). A single leading `?` is ignored. */
export function parseDecodedQueryPlane(
  query: string,
  opts: DecodedParamPlaneOptions = {},
): DecodedParamPlaneParse {
  const raw = query.startsWith('?') ? query.slice(1) : query
  return parsePlane(raw, 'plus_is_literal', opts.caseFoldKeys === true)
}

/** WHATWG `application/x-www-form-urlencoded` body (`+` decodes to a space). */
export function parseDecodedFormUrlEncodedPlane(
  body: string,
  opts: DecodedParamPlaneOptions = {},
): DecodedParamPlaneParse {
  return parsePlane(body, 'plus_is_space', opts.caseFoldKeys === true)
}

/** Every decoded value in wire order (duplicates included). Never yields a key. */
export function allDecodedValues(plane: DecodedParamPlane): readonly FormFieldValue[] {
  return plane.entries.map(([, value]) => value)
}

function parsePlane(
  raw: string,
  plus: PlusSemantics,
  caseFoldKeys: boolean,
): DecodedParamPlaneParse {
  const entries: DecodedParamEntry[] = []
  const values = new Map<FormFieldKey, FormFieldValue>()
  const duplicateKeys: FormFieldKey[] = []
  const duplicateSeen = new Set<FormFieldKey>()
  for (const segment of raw.split('&')) {
    if (segment.length === 0) continue
    const eq = segment.indexOf('=')
    const rawKey = eq === -1 ? segment : segment.slice(0, eq)
    const rawValue = eq === -1 ? '' : segment.slice(eq + 1)
    const decodedKey = percentDecode(rawKey, plus)
    const decodedValue = percentDecode(rawValue, plus)
    if (decodedKey === null || decodedValue === null)
      return { kind: 'malformed_percent_encoding', rawSegment: segment }
    const key = (caseFoldKeys ? decodedKey.toLowerCase() : decodedKey) as FormFieldKey
    const value = decodedValue as FormFieldValue
    entries.push([key, value])
    if (!values.has(key)) {
      values.set(key, value)
    } else if (!duplicateSeen.has(key)) {
      duplicateSeen.add(key)
      duplicateKeys.push(key)
    }
  }
  if (duplicateKeys.length > 0) return { kind: 'ambiguous_duplicate_key', duplicateKeys, entries }
  return { kind: 'unique', values, entries }
}

function isHexDigit(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102)
}

/** Percent-decodes one component; `null` on a malformed `%` escape or escapes that are not valid UTF-8. */
function percentDecode(component: string, plus: PlusSemantics): string | null {
  const spaced = plus === 'plus_is_space' ? component.replaceAll('+', ' ') : component
  for (let i = spaced.indexOf('%'); i !== -1; i = spaced.indexOf('%', i + 3)) {
    if (!isHexDigit(spaced.charCodeAt(i + 1)) || !isHexDigit(spaced.charCodeAt(i + 2))) return null
  }
  try {
    return decodeURIComponent(spaced)
  } catch (error) {
    // Every escape is well-formed `%XX` here, so a URIError means the bytes are not valid UTF-8: fail closed.
    if (error instanceof URIError) return null
    throw error
  }
}
