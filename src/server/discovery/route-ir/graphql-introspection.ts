/**
 * The root fields a GraphQL endpoint declares in its own introspection answer. The target writes that answer, so every
 * name in it is untrusted: one that is no GraphQL `Name`, or is reserved for introspection (`__` prefix, spec §3.3), is
 * dropped before it can reach an operation key, a row or a file.
 */
import { isGraphqlName } from '../../protocol/graphql-op-id.ts'
import { graphqlOpTypeOf, type GraphqlOpType } from '../declared-spec-operation.ts'
import { argPathsOf, type GraphqlInputField } from './graphql-sdl.ts'

/** One root field and its argument paths (`input.ownerId`). */
export interface GraphqlRootField {
  readonly opType: GraphqlOpType
  readonly field: string
  readonly args: readonly string[]
}

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const recordsOf = (v: unknown): readonly Readonly<Record<string, unknown>>[] =>
  Array.isArray(v) ? v.filter(isRecord) : []

/** A name a schema may give its own field or argument. */
export const isValidGraphqlUserFieldName = (name: string): boolean =>
  isGraphqlName(name) && !name.startsWith('__')

const isUserName = (name: unknown): name is string =>
  typeof name === 'string' && isValidGraphqlUserFieldName(name)

/** The named type below every `NON_NULL` / `LIST` wrapper (`''`: the query asked for too few `ofType` levels to show it). */
function namedTypeOf(type: unknown): string {
  let at = type
  while (isRecord(at) && isRecord(at['ofType'])) at = at['ofType']
  return isRecord(at) && typeof at['name'] === 'string' ? at['name'] : ''
}

const inputFieldsOf = (v: unknown): GraphqlInputField[] =>
  recordsOf(v).flatMap(({ name, type }) =>
    isUserName(name) ? [{ name, type: namedTypeOf(type) }] : [],
  )

/** The root fields of one execution result. A root the query did not ask for has its default name; a `null` one does not exist. */
function rootFieldsOf(result: Readonly<Record<string, unknown>>): GraphqlRootField[] {
  const { data } = result
  const schema = isRecord(data) ? data['__schema'] : null
  if (!isRecord(schema)) return []
  const types = [...recordsOf(schema['types'])]
  const roots = new Map<unknown, GraphqlOpType>()
  for (const type of ['Query', 'Mutation', 'Subscription'] as const) {
    const opType = graphqlOpTypeOf(type)
    const root = schema[`${opType}Type`]
    if (root === undefined) roots.set(type, opType)
    else if (isRecord(root) && typeof root['name'] === 'string') {
      roots.set(root['name'], opType)
      // A query for the roots alone reads their fields right here.
      if (Array.isArray(root['fields'])) types.push(root)
    }
  }
  const inputs = new Map(
    types.flatMap(({ kind, name, inputFields }) =>
      kind === 'INPUT_OBJECT' && typeof name === 'string'
        ? [[name, inputFieldsOf(inputFields)] as const]
        : [],
    ),
  )
  return types.flatMap(({ name, fields }) => {
    const opType = roots.get(name)
    if (opType === undefined) return []
    return recordsOf(fields).flatMap(({ name: field, args }) =>
      isUserName(field) ? [{ opType, field, args: argPathsOf(inputFieldsOf(args), inputs) }] : [],
    )
  })
}

/**
 * The root fields an introspection answer declares, in type order, each with the argument paths a schema document of it
 * would give (`argPathsOf`: an input type is expanded once per operation, so a cycle ends). A batched answer is read slot
 * by slot; the first slot to declare a field gives its arguments. `[]`: any other JSON.
 */
export function parseGraphqlIntrospectionOperations(json: unknown): GraphqlRootField[] {
  const byField = new Map<string, GraphqlRootField>()
  for (const root of recordsOf(Array.isArray(json) ? json : [json]).flatMap(rootFieldsOf)) {
    const key = `${root.opType}:${root.field}`
    if (!byField.has(key)) byField.set(key, root)
  }
  return [...byField.values()]
}
