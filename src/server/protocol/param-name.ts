/**
 * The names of request parameters, never their values. A name is schema only while the app chose it: a JSON map keyed by
 * e-mail or a form field built from a row id (`item_4211_qty`) carries data in the name itself, so
 * {@link schemaParamNameOf} folds each such part to `:id` before any reader sees it. Pure: zero I/O.
 */
import type { GraphqlOperationType } from '../core/graphql/lexer.ts'
import { foldHostMarkers } from '../core/url/host-marker-path.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import { redact } from '../redact.ts'

/** Where a parameter rides: a server reads `?role=` and a body `role` as different inputs. */
export type ParamPlane = 'query' | 'body' | 'graphql_arg'

export interface ParamName {
  readonly plane: ParamPlane
  /** As spelled on the wire (`ids[]` is not `ids`); a GraphQL argument is its schema path (`input.title`). */
  readonly name: string
}

/** The parameter names of one operation of a request. */
export interface SentParams {
  /** The GraphQL root field the arguments belong to; `null`: the request itself. */
  readonly rootField: { readonly opType: GraphqlOperationType; readonly field: string } | null
  readonly names: readonly ParamName[]
  /** The request may have sent names the host could not read, so an absent name proves nothing. */
  readonly unread: boolean
}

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
