/**
 * The names of request parameters, never their values. A name is schema only while the app chose it: a JSON map keyed by
 * e-mail or a form field built from a row id (`item_4211_qty`) carries data in the name itself, so
 * {@link schemaParamNameOf} folds each such part to `:id` before any reader sees it. Pure: zero I/O.
 */
import { foldHostMarkers } from '../core/url/host-marker-path.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import { redact } from '../redact.ts'
import type { ParamName, ParamPlane } from './param-name-types.ts'

export type {
  DeclaredParam,
  ParamDeclarationSource,
  ParamName,
  ParamPlane,
  SentParams,
} from './param-name-types.ts'

const ID_PART = ':id'

/** `text` with `fold` applied between the separators, each kept as spelled. */
function foldBetween(
  text: string,
  [separator, ...rest]: readonly string[],
  fold: (part: string) => string,
): string {
  if (separator === undefined) return fold(text)
  return text
    .split(separator)
    .map(part => foldBetween(part, rest, fold))
    .join(separator)
}

/** A word stands when it is URL-literal text the shared route normalizer reads no id or opaque token in. */
function foldWord(word: string): string {
  if (word === '') return word
  const isLiteral =
    word.isWellFormed() &&
    encodeURIComponent(word) === word &&
    normalizeRouteTemplate(`/${word}`) === `/${word}`
  return isLiteral ? word : ID_PART
}

/** One bracket step: text around an inner `@` is an address, a leading `@` is a sigil (`@type`). */
function foldStep(step: string): string {
  if (step.indexOf('@') > 0) return ID_PART
  const sigil = step.startsWith('@') ? '@' : ''
  return `${sigil}${foldBetween(step.slice(sigil.length), ['.', ':', '$', '_'], foldWord)}`
}

/** `raw` with every part that is data (an address, id, opaque token, credential, host marker, free text) as `:id`. */
export function schemaParamNameOf(raw: string): string {
  if (redact(raw) !== raw) return ID_PART
  return foldBetween(foldHostMarkers(`?${raw}`).slice(1), ['[', ']'], foldStep)
}

/** The distinct schema names of `raw` on one plane, in first-seen order. */
export function paramNamesOf(plane: ParamPlane, raw: Iterable<string>): ParamName[] {
  const names = new Set([...new Set(raw)].map(schemaParamNameOf).filter(name => name !== ''))
  return [...names].map(name => ({ plane, name }))
}
