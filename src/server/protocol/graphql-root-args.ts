/**
 * The arguments each root field of a GraphQL document receives, by schema path: `update(input: $i)` with
 * `{ i: { title } }` sends `input.title`, whatever the client called its variable. Lists add no step. An argument whose
 * variable has neither a value nor a default is not sent (GraphQL 6.4.1), nor is anything `@skip` / `@include` removes.
 * Names only: no value leaves this module. Pure: zero I/O.
 */
import {
  type GraphqlDirective,
  type GraphqlSelection,
  type GraphqlValue,
  parseGraphqlExecutableDocument,
} from '../core/graphql/lexer.ts'
import { type SentParams, schemaParamNameOf } from './param-name.ts'
import { isRecord } from './wire-error.ts'

/** An operation whose arguments the host could not read. */
export const UNREAD_PARAMS: SentParams = Object.freeze({ rootField: null, names: [], unread: true })

/** An argument value: written in the document, or taken from the request's JSON variables. */
type ArgValue =
  | { readonly kind: 'literal'; readonly value: GraphqlValue }
  | { readonly kind: 'json'; readonly value: unknown }

type VariableReader = (name: string) => ArgValue | null

/** The value behind any variable reference; `null`: the argument or input field is omitted. */
function resolved(value: GraphqlValue, variableOf: VariableReader): ArgValue | null {
  return value.kind === 'variable' ? variableOf(value.text) : { kind: 'literal', value }
}

/** What an input object or list holds (`name: null` for a list item); empty for a scalar. */
function childrenOf(
  arg: ArgValue,
  variableOf: VariableReader,
): readonly { readonly name: string | null; readonly value: ArgValue }[] {
  if (arg.kind === 'json') {
    const { value } = arg
    if (Array.isArray(value))
      return value.map(item => ({ name: null, value: { kind: 'json', value: item } }))
    if (!isRecord(value)) return []
    return Object.entries(value).map(([name, v]) => ({ name, value: { kind: 'json', value: v } }))
  }
  const { value } = arg
  const members =
    value.kind === 'object'
      ? value.fields
      : value.kind === 'list'
        ? value.items.map(item => ({ name: null, value: item }))
        : []
  return members.flatMap(member => {
    const read = resolved(member.value, variableOf)
    return read === null ? [] : [{ name: member.name, value: read }]
  })
}

/** Adds the path of every leaf under `root` to `out`; an empty object or list is itself a leaf. */
function addLeafPaths(
  out: Set<string>,
  root: string,
  arg: ArgValue,
  variableOf: VariableReader,
): void {
  const pending = [{ path: schemaParamNameOf(root), value: arg }]
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const { path, value } = next
    const children = childrenOf(value, variableOf)
    if (children.length === 0) out.add(path)
    for (const child of children.toReversed())
      pending.push({
        path: child.name === null ? path : `${path}.${schemaParamNameOf(child.name)}`,
        value: child.value,
      })
  }
}

/** The leaf paths of one JSON body field, each key folded on its own (`meta.source`; a list adds no step). */
export function jsonLeafPathsOf(root: string, value: unknown): readonly string[] {
  const out = new Set<string>()
  addLeafPaths(out, root, { kind: 'json', value }, () => null)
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
    const read = condition === undefined ? null : resolved(condition.value, variableOf)
    const value =
      read?.kind === 'json'
        ? read.value
        : read?.value.kind === 'boolean'
          ? read.value.value
          : undefined
    if (typeof value !== 'boolean') inclusion = 'unknown'
    else if (value === (name === 'skip')) return 'removed'
  }
  return inclusion
}

/**
 * One entry per root field call the selected operation makes (an aliased second call is its own entry). A document that
 * does not parse, or names no single operation under `operationName`, is one unread entry.
 */
export function graphqlRootArgsOf(
  docText: string,
  variables: unknown,
  operationName: string | null,
): readonly SentParams[] {
  const doc = parseGraphqlExecutableDocument(docText, operationName)
  if (!doc.ok || doc.selected.kind === 'ambiguous') return [UNREAD_PARAMS]
  const { operations, fragments } = doc.definitions
  const op = operations[doc.selected.index]!
  const defaults = new Map(op.variables.map(v => [v.name, v.defaultValue]))
  const variableOf: VariableReader = name => {
    if (isRecord(variables) && Object.hasOwn(variables, name))
      return { kind: 'json', value: variables[name] }
    const value = defaults.get(name) ?? null
    return value === null ? null : { kind: 'literal', value }
  }
  const out: SentParams[] = []
  let undecided = false
  // The parser refused fragment cycles and bounded this same expansion, so the walk ends.
  const visit = (selections: readonly GraphqlSelection[]): void => {
    for (const selection of selections) {
      const inclusion = inclusionOf(selection.directives, variableOf)
      if (inclusion === 'unknown') undecided = true
      if (inclusion !== 'kept') continue
      if (selection.kind === 'spread') visit(fragments.get(selection.name)?.selections ?? [])
      else if (selection.kind === 'inline') visit(selection.selections)
      else if (selection.field !== '__typename') {
        const paths = new Set<string>()
        for (const { name, value } of selection.args) {
          const read = resolved(value, variableOf)
          if (read !== null) addLeafPaths(paths, name, read, variableOf)
        }
        out.push({
          rootField: { opType: op.type, field: selection.field },
          names: [...paths].map(name => ({ plane: 'graphql_arg', name })),
          unread: false,
        })
      }
    }
  }
  visit(op.selections)
  return undecided ? [...out, UNREAD_PARAMS] : out
}
