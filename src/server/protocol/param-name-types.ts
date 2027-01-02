/** The shapes of request parameter names, apart from the reader that mints them (`param-name.ts`) so a store can hold them. */
import type { GraphqlOperationType } from '../core/graphql/lexer.ts'

/**
 * Where a parameter rides: a server reads `?role=` and a body `role` as different inputs. A `header` name is lower case; the
 * headers of a multipart part are named by their field (`file.filename`, `file.content-type`).
 */
export const PARAM_PLANES = ['query', 'body', 'graphql_arg', 'header', 'cookie'] as const
export type ParamPlane = (typeof PARAM_PLANES)[number]

/**
 * What declared a parameter. `graphql_partial`: a schema answer that may leave out other inputs of the operation.
 * `source_anchored`: a `file:line` of the repo holds the declaration. `source_read_input`: a worker read the handler take it
 * and the anchored file spells it; the handler may take others.
 */
export const PARAM_DECLARATION_SOURCES = [
  'openapi',
  'graphql',
  'graphql_partial',
  'html_form',
  'source_anchored',
  'source_read_input',
] as const
export type ParamDeclarationSource = (typeof PARAM_DECLARATION_SOURCES)[number]

export interface ParamName {
  readonly plane: ParamPlane
  /** As spelled on the wire (`ids[]` is not `ids`); a GraphQL argument is its schema path (`input.title`). */
  readonly name: string
}

/** A parameter the app declares, and everything that declares it (each source once, first-seen order). */
export interface DeclaredParam extends ParamName {
  readonly sources: readonly ParamDeclarationSource[]
}

/** The parameter names of one operation of a request. */
export interface SentParams {
  /** The GraphQL root field the arguments belong to; `null`: the request itself. */
  readonly rootField: { readonly opType: GraphqlOperationType; readonly field: string } | null
  readonly names: readonly ParamName[]
  /** The request may have sent names the host could not read, so an absent name proves nothing. */
  readonly unread: boolean
}
