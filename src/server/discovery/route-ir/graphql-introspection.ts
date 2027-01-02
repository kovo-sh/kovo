/**
 * The root fields a GraphQL endpoint declares in its own introspection answer. The target writes that answer, so every
 * name in it is untrusted: one that is no GraphQL `Name`, or is reserved for introspection (`__` prefix, spec §3.3), is
 * dropped before it can reach an operation key, a row or a file.
 */
import { isGraphqlName } from '../../protocol/graphql-op-id.ts'
import { graphqlOpTypeOf, type GraphqlOpType } from '../declared-spec-operation.ts'
import type { DeclaredParamRead } from '../graph/world-graph-openapi.ts'
import { argPathsOf, type GraphqlInputField } from './graphql-sdl.ts'

/** One root field and its argument paths (`input.ownerId`). */
export interface GraphqlRootField {
  readonly opType: GraphqlOpType
  readonly field: string
  readonly args: readonly string[]
  /** `partial`: the query did not ask for every argument and input field there, or for its type, so `args` may lack some. */
  readonly paramRead: DeclaredParamRead
}

/** The arguments of a field or the fields of an `input` type, as far as an answer shows them. */
interface ShownInputs {
  readonly fields: readonly GraphqlInputField[]
  readonly paramRead: DeclaredParamRead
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

/** The type below every `NON_NULL` / `LIST` wrapper, or the last wrapper a query that asked for too few `ofType` levels shows. */
function innerTypeOf(type: unknown): Readonly<Record<string, unknown>> {
  let at = type
  while (isRecord(at) && isRecord(at['ofType'])) at = at['ofType']
  return isRecord(at) ? at : {}
}

/** `listed`: the types whose own input fields, or lack of any, the answer shows. */
function shownInputsOf(v: unknown, listed: ReadonlySet<string>): ShownInputs {
  const fields: GraphqlInputField[] = []
  let isWhole = Array.isArray(v)
  for (const { name, type } of recordsOf(v)) {
    const { kind, name: shown } = innerTypeOf(type)
    const typeName = typeof shown === 'string' ? shown : ''
    const isTypeShown = kind === 'SCALAR' || kind === 'ENUM' || listed.has(typeName)
    if (!isUserName(name) || !isTypeShown) isWhole = false
    if (isUserName(name)) fields.push({ name, type: typeName })
  }
  return { fields, paramRead: isWhole ? 'whole' : 'partial' }
}

/** The argument paths of one root field; an input type read in part leaves every operation that takes it read in part. */
function argsOf(
  v: unknown,
  listed: ReadonlySet<string>,
  inputs: ReadonlyMap<string, ShownInputs>,
): Pick<GraphqlRootField, 'args' | 'paramRead'> {
  const own = shownInputsOf(v, listed)
  let { paramRead } = own
  const args = argPathsOf(own.fields, {
    get: type => {
      const nested = inputs.get(type)
      if (nested?.paramRead === 'partial') paramRead = 'partial'
      return nested?.fields
    },
  })
  return { args, paramRead }
}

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
  const listed = new Set(
    types.flatMap(({ kind, name, inputFields }) =>
      typeof name === 'string' &&
      typeof kind === 'string' &&
      (kind !== 'INPUT_OBJECT' || Array.isArray(inputFields))
        ? [name]
        : [],
    ),
  )
  const inputs = new Map(
    types.flatMap(({ kind, name, inputFields }) =>
      kind === 'INPUT_OBJECT' && typeof name === 'string'
        ? [[name, shownInputsOf(inputFields, listed)] as const]
        : [],
    ),
  )
  return types.flatMap(({ name, fields }) => {
    const opType = roots.get(name)
    if (opType === undefined) return []
    return recordsOf(fields).flatMap(({ name: field, args }) =>
      isUserName(field) ? [{ opType, field, ...argsOf(args, listed, inputs) }] : [],
    )
  })
}

/**
 * The root fields an introspection answer declares, in type order, each with the argument paths a schema document of it
 * would give (`argPathsOf`: an input type is expanded once per operation, so a cycle ends). A batched answer is read slot
 * by slot; the first slot to show all of a field's arguments gives them, else the first to declare it. `[]`: any other JSON.
 */
export function parseGraphqlIntrospectionOperations(json: unknown): GraphqlRootField[] {
  const byField = new Map<string, GraphqlRootField>()
  for (const root of recordsOf(Array.isArray(json) ? json : [json]).flatMap(rootFieldsOf)) {
    const key = `${root.opType}:${root.field}`
    const held = byField.get(key)
    if (held === undefined || (held.paramRead === 'partial' && root.paramRead === 'whole'))
      byField.set(key, root)
  }
  return [...byField.values()]
}
