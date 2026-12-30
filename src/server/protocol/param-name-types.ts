/** The shapes of request parameter names, apart from the reader that mints them (`param-name.ts`) so a store can hold them. */
import type { GraphqlOperationType } from '../core/graphql/lexer.ts'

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
