/**
 * The arguments each root field of a GraphQL document receives, by schema path: `update(input: $i)` with
 * `{ i: { title } }` sends `input.title`, whatever the client called its variable. Lists add no step. An argument whose
 * variable has neither a value nor a default is not sent (GraphQL 6.4.1), nor is anything `@skip` / `@include` removes.
 * Argument values go to `sent-params.ts` alone, which compares two sends and keeps the names. Pure: zero I/O.
 */
import { assertNever } from '../../shared/run-status.ts'
import {
  type GraphqlArgument,
  type GraphqlDirective,
  type GraphqlSelection,
  type GraphqlValue,
  parseGraphqlExecutableDocument,
} from '../core/graphql/lexer.ts'
import { type SentParams, schemaParamNameOf } from './param-name.ts'
import { isRecord } from './wire-error.ts'

/** An operation whose arguments the host could not read. */
export const UNREAD_PARAMS: SentParams = Object.freeze({ rootField: null, names: [], unread: true })

/** What a variable with neither a value nor a default stands for: the argument or input field is not sent. */
const OMITTED = Symbol('omitted')

/** The JSON value the request gives a variable, else its default, else {@link OMITTED}. */
type VariableReader = (name: string) => unknown

/** A document value as the JSON its field receives, every variable in it replaced. */
function jsonOf(value: GraphqlValue, variableOf: VariableReader): unknown {
  switch (value.kind) {
    case 'variable':
      return variableOf(value.text)
    case 'string':
    case 'enum':
      return value.text
    case 'number':
      return Number(value.text)
    case 'boolean':
      return value.value
    case 'null':
      return null
    case 'list':
      return value.items.map(item => jsonOf(item, variableOf)).filter(item => item !== OMITTED)
    case 'object':
      return sentMembersOf(value.fields, variableOf)
    default:
      return assertNever(value, 'GraphqlValue')
  }
}

/** The arguments or input fields that are sent, by name. */
const sentMembersOf = (
  members: readonly GraphqlArgument[],
  variableOf: VariableReader,
): Readonly<Record<string, unknown>> =>
  Object.fromEntries(
    members
      .map(({ name, value }) => [name, jsonOf(value, variableOf)] as const)
      .filter(([, value]) => value !== OMITTED),
  )

/** What an object or list holds (`name: null` for a list item); empty for a scalar. */
function childrenOf(
  value: unknown,
): readonly { readonly name: string | null; readonly value: unknown }[] {
  if (Array.isArray(value)) return value.map(item => ({ name: null, value: item }))
  return isRecord(value) ? Object.entries(value).map(([name, v]) => ({ name, value: v })) : []
}

/**
 * The leaf paths of one JSON body field or argument, each key folded on its own (`meta.source`; a list adds no step). An
 * empty object or list is itself a leaf.
 */
export function jsonLeafPathsOf(root: string, value: unknown): readonly string[] {
  const out = new Set<string>()
  const pending = [{ path: schemaParamNameOf(root), value }]
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const { path } = next
    const children = childrenOf(next.value)
    if (children.length === 0) out.add(path)
    for (const child of children.toReversed())
      pending.push({
        path: child.name === null ? path : `${path}.${schemaParamNameOf(child.name)}`,
        value: child.value,
      })
  }
  return [...out]
}

/** Whether `@skip` / `@include` keep a selection; `unknown`: a condition holds no boolean. */
function inclusionOf(
  directives: readonly GraphqlDirective[],
  variableOf: VariableReader,
): 'kept' | 'removed' | 'unknown' {
  let inclusion: 'kept' | 'unknown' = 'kept'
  for (const { name, args } of directives) {
    if (name !== 'skip' && name !== 'include') continue
    const condition = args.find(a => a.name === 'if')
    const value = condition === undefined ? OMITTED : jsonOf(condition.value, variableOf)
    if (typeof value !== 'boolean') inclusion = 'unknown'
    else if (value === (name === 'skip')) return 'removed'
  }
  return inclusion
}

/** One root field call and the arguments it receives. */
export interface GraphqlRootCall {
  /** Where the document spells the call: the same in every send of one document. */
  readonly at: string
  readonly rootField: NonNullable<SentParams['rootField']>
  readonly args: Readonly<Record<string, unknown>>
}

/**
 * The root field calls the selected operation makes under `variables` (an aliased second call is its own entry). `null`: the
 * document does not parse, or names no single operation under `operationName`. `undecided`: a condition holds no boolean, so
 * more calls may run than `calls` lists.
 */
export function graphqlRootCallsOf(
  docText: string,
  variables: unknown,
  operationName: string | null,
): { readonly calls: readonly GraphqlRootCall[]; readonly undecided: boolean } | null {
  const doc = parseGraphqlExecutableDocument(docText, operationName)
  if (!doc.ok || doc.selected.kind === 'ambiguous') return null
  const { operations, fragments } = doc.definitions
  const op = operations[doc.selected.index]!
  const defaults = new Map(op.variables.map(v => [v.name, v.defaultValue]))
  const variableOf: VariableReader = name => {
    if (isRecord(variables) && Object.hasOwn(variables, name)) return variables[name]
    const value = defaults.get(name) ?? null
    // A default is constant: it refers to no variable.
    return value === null ? OMITTED : jsonOf(value, () => OMITTED)
  }
  const calls: GraphqlRootCall[] = []
  let undecided = false
  // The parser refused fragment cycles and bounded this same expansion, so the walk ends.
  const visit = (selections: readonly GraphqlSelection[], within: string): void => {
    for (const [i, selection] of selections.entries()) {
      const at = `${within}/${i}`
      const inclusion = inclusionOf(selection.directives, variableOf)
      if (inclusion === 'unknown') undecided = true
      if (inclusion !== 'kept') continue
      if (selection.kind === 'spread') visit(fragments.get(selection.name)?.selections ?? [], at)
      else if (selection.kind === 'inline') visit(selection.selections, at)
      else if (selection.field !== '__typename')
        calls.push({
          at,
          rootField: { opType: op.type, field: selection.field },
          args: sentMembersOf(selection.args, variableOf),
        })
    }
  }
  visit(op.selections, '')
  return { calls, undecided }
}

/** The argument names of each {@link graphqlRootCallsOf} call; what could not be read is one unread entry. */
export function graphqlRootArgsOf(
  docText: string,
  variables: unknown,
  operationName: string | null,
): readonly SentParams[] {
  const read = graphqlRootCallsOf(docText, variables, operationName)
  if (read === null) return [UNREAD_PARAMS]
  const out = read.calls.map(({ rootField, args }): SentParams => {
    const paths = new Set(Object.entries(args).flatMap(([name, v]) => jsonLeafPathsOf(name, v)))
    return {
      rootField,
      names: [...paths].map(name => ({ plane: 'graphql_arg', name })),
      unread: false,
    }
  })
  return read.undecided ? [...out, UNREAD_PARAMS] : out
}
