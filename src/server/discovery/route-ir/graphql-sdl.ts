/**
 * The one GraphQL SDL root-operation reader: `type Query { users: [User] }` / `extend type Mutation { ... }` /
 * `type Subscription { ... }` -> one logical operation per root field, in document order. Grammar-level only (GraphQL
 * SDL lexical syntax: block strings, strings, `#` comments, balanced braces/parens), zero parser / AST imports and no
 * document size cap. Phase-0 static routes (`providers/phase0/static-routes.ts`), the session static surface and the
 * run plane's `graphql-operations.jsonl` all read through it, by way of the schema each document belongs to
 * (`graphql-sdl-groups.ts`).
 *
 * Root types follow the GraphQL spec, per schema: a `schema { mutation: RootMutation }` definition names them (and
 * then only the types it names are roots); without one the default names apply, and `extend schema { ... }` adds to them.
 */
import { extname } from 'node:path'

export interface GraphqlSdlOperation {
  readonly type: 'Query' | 'Mutation' | 'Subscription'
  readonly field: string
  /** Declared arguments, the fields of an `input` type the schema declares as dotted paths (`input.ownerId`). */
  readonly args: readonly string[]
  readonly file: string
  readonly line: number
}

const SDL_EXTS: Readonly<Record<string, true>> = {
  '.graphql': true,
  '.graphqls': true,
  '.gql': true,
}
/** GraphQL SDL document path (the topology walk, the static snapshot and the SDL readers share this one predicate). */
export const isSdlSourcePath = (path: string): boolean =>
  Object.hasOwn(SDL_EXTS, extname(path).toLowerCase())

const isNameStart = (ch: string): boolean =>
  (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_'
const isNameChar = (ch: string): boolean => isNameStart(ch) || (ch >= '0' && ch <= '9')

/**
 * Lexically neutralize `text`: block strings, strings and `#` comments become spaces (newlines kept), so every later
 * scan sees only SDL punctuation and names while character offsets and line numbers stay byte-for-byte aligned.
 */
function blankNonCode(text: string): string {
  const out: string[] = []
  const blank = (from: number, to: number): void => {
    for (let k = from; k < to; k += 1) out.push(text[k] === '\n' ? '\n' : ' ')
  }
  let i = 0
  while (i < text.length) {
    const ch = text[i]!
    if (ch === '#') {
      const end = text.indexOf('\n', i)
      const stop = end < 0 ? text.length : end
      blank(i, stop)
      i = stop
    } else if (text.startsWith('"""', i)) {
      let j = i + 3
      while (j < text.length && !text.startsWith('"""', j)) j += text.startsWith('\\"""', j) ? 4 : 1
      const stop = Math.min(text.length, j + 3)
      blank(i, stop)
      i = stop
    } else if (ch === '"') {
      let j = i + 1
      while (j < text.length && text[j] !== '"' && text[j] !== '\n') j += text[j] === '\\' ? 2 : 1
      const stop = Math.min(text.length, j + 1)
      blank(i, stop)
      i = stop
    } else {
      out.push(ch)
      i += 1
    }
  }
  return out.join('')
}

/** SDL definition keywords: a bodiless `extend type Query @dir` ends at the next definition, never borrowing its body. */
const DEFINITION_KEYWORDS: Readonly<Record<string, true>> = {
  type: true,
  interface: true,
  input: true,
  enum: true,
  union: true,
  scalar: true,
  schema: true,
  directive: true,
  extend: true,
}

/** Field-grammar position inside a definition body at depth 0: `name (args)? : Type @directive(args)*`. */
type FieldState = 'head' | 'named' | 'args_done' | 'type' | 'after_type' | 'directive'

/** An argument or input field; `type` is its named type, read through any list or non-null wrapper. */
export interface GraphqlInputField {
  readonly name: string
  readonly type: string
}

/** The fields of an `input` type by its name. */
export type SdlInputLookup = Pick<ReadonlyMap<string, readonly GraphqlInputField[]>, 'get'>

/** What the fields of a document's root types are read in: its own definitions, or those of its whole schema. */
interface SdlSchema {
  readonly roots: ReadonlyMap<string, GraphqlSdlOperation['type']>
  readonly inputs: SdlInputLookup
}

/** One body field or argument. */
interface SdlField extends GraphqlInputField {
  readonly line: number
  type: string
  args: readonly SdlField[]
}

/** Keywords followed by the name of the type they define. */
// @syntactic-regex: lexer GraphQL spec §3.4 Types — TypeDefinition keywords, not a semantic wordlist
const NAMED_KEYWORDS: ReadonlySet<string> = new Set([
  'type',
  'interface',
  'input',
  'enum',
  'union',
  'scalar',
])

/** One `type Name { ... }` / `schema { ... }` definition (or extension), in document order; a bodiless one has no fields. */
export interface SdlDefinition {
  readonly keyword: string
  readonly extension: boolean
  /** The defined type's name (`''`: a `schema` or `directive`). */
  readonly name: string
  readonly fields: readonly SdlField[]
}

/** Every type definition, and every other one with a `{ ... }` body. Header directives (`@auth(rules: [{ allow: owner }])`) are skipped balanced. */
function readDefinitions(code: string): SdlDefinition[] {
  const out: SdlDefinition[] = []
  let line = 1
  let i = 0
  const step = (): void => {
    if (code[i] === '\n') line += 1
    i += 1
  }
  const readName = (): string => {
    const from = i
    while (i < code.length && isNameChar(code[i]!)) i += 1
    return code.slice(from, i)
  }
  /** Skip one balanced `(...)` / `[...]` / `{...}` group; `i` is on its opening bracket. */
  const skipGroup = (): void => {
    let depth = 0
    do {
      const c = code[i]!
      if (c === '(' || c === '{' || c === '[') depth += 1
      else if (c === ')' || c === '}' || c === ']') depth -= 1
      step()
    } while (depth > 0 && i < code.length)
  }
  /**
   * Read the fields of a `{ ... }` body, or the arguments of one field's `( ... )`, up to and including `close`; `i` is
   * just past the opening bracket. Arguments take none of their own, so the recursion is one level deep.
   */
  const readFields = (close: '}' | ')'): SdlField[] => {
    const fields: SdlField[] = []
    let state: FieldState = 'head'
    let candidate: SdlField = { name: '', line: 0, type: '', args: [] }
    while (i < code.length) {
      const c = code[i]!
      if (c === close) {
        step()
        break
      }
      if (isNameStart(c)) {
        const nameLine = line
        const word = readName()
        if (state === 'type') candidate.type = word
        if (state === 'type' || state === 'directive') state = 'after_type'
        else {
          candidate = { name: word, line: nameLine, type: '', args: [] }
          state = 'named'
        }
        continue
      }
      if (c === '(' && state === 'named' && close === '}') {
        fields.push(candidate)
        state = 'args_done'
        step()
        candidate.args = readFields(')')
        continue
      }
      // A list type's brackets are stepped over, so its named type is read like any other.
      if (c === '(' || c === '{' || (c === '[' && state !== 'type')) {
        skipGroup()
        if (state === 'type') state = 'after_type'
        continue
      }
      if (c === ':') {
        if (state === 'named') fields.push(candidate)
        if (state === 'named' || state === 'args_done') state = 'type'
      } else if (c === '@') state = 'directive'
      else if (c === ',') state = 'head'
      step()
    }
    return fields
  }
  let keyword = ''
  let extension = false
  let name = ''
  let prev = ''
  const endBodiless = (): void => {
    if (name !== '') out.push({ keyword, extension, name, fields: [] })
  }
  while (i < code.length) {
    const ch = code[i]!
    if (isNameStart(ch)) {
      const word = readName()
      if (prev === '@') {
        // A directive name (`@extend`) is never a keyword or the definition's own name.
      } else if (NAMED_KEYWORDS.has(keyword) && name === '') name = word
      else if (Object.hasOwn(DEFINITION_KEYWORDS, word)) {
        endBodiless()
        extension = prev === 'extend'
        keyword = word
        name = ''
      }
      prev = word
    } else if (ch === '{') {
      step()
      const fields = readFields('}')
      out.push({ keyword, extension, name, fields })
      keyword = name = prev = ''
      extension = false
    } else if (ch === '(' || ch === '[') skipGroup()
    else {
      if (ch === '@') prev = ch
      step()
    }
  }
  endBodiless()
  return out
}

export const readSdlDefinitions = (text: string): SdlDefinition[] =>
  readDefinitions(blankNonCode(text))

/** The root type name -> operation kind (see the module doc for the `schema` rules). */
export function rootTypesOf(
  definitions: readonly SdlDefinition[],
): Map<string, GraphqlSdlOperation['type']> {
  const schemas = definitions.filter(d => d.keyword === 'schema')
  const explicit = schemas.some(d => !d.extension)
  const roots = new Map<string, GraphqlSdlOperation['type']>(
    explicit
      ? []
      : [
          ['Query', 'Query'],
          ['Mutation', 'Mutation'],
          ['Subscription', 'Subscription'],
        ],
  )
  for (const { name, type } of schemas.flatMap(d => d.fields)) {
    if (type === '') continue
    if (name === 'query') roots.set(type, 'Query')
    else if (name === 'mutation') roots.set(type, 'Mutation')
    else if (name === 'subscription') roots.set(type, 'Subscription')
  }
  return roots
}

/** The fields of every `input` type the definitions declare, its extensions included. */
export function inputTypesOf(
  definitions: readonly SdlDefinition[],
): ReadonlyMap<string, SdlField[]> {
  const inputs = new Map<string, SdlField[]>()
  for (const { keyword, name, fields } of definitions) {
    if (keyword === 'input') inputs.set(name, [...(inputs.get(name) ?? []), ...fields])
  }
  return inputs
}

/**
 * Dotted paths of one operation's arguments, shallowest first: `input`, then `input.ownerId`. Each `input` type is
 * expanded once per operation and only listed where it recurs, so a filter type that refers to itself or is shared by
 * many relations (`and` / `or` / `not`) stays bounded by the declared types, never by the paths through them.
 */
export function argPathsOf(args: readonly GraphqlInputField[], inputs: SdlInputLookup): string[] {
  const paths = new Set<string>()
  const expanded = new Set<string>()
  const levels = [{ prefix: '', fields: args }]
  // The list grows while it is read: breadth first.
  for (const { prefix, fields } of levels) {
    for (const { name, type } of fields) {
      const path = `${prefix}${name}`
      paths.add(path)
      const nested = inputs.get(type)
      if (nested === undefined || expanded.has(type)) continue
      expanded.add(type)
      levels.push({ prefix: `${path}.`, fields: nested })
    }
  }
  return [...paths]
}

const schemaOf = (definitions: readonly SdlDefinition[]): SdlSchema => ({
  roots: rootTypesOf(definitions),
  inputs: inputTypesOf(definitions),
})

/**
 * `type Query { users: [User] }` / `extend type Mutation { ... }` -> one logical operation per root field of the document,
 * read in `schema` (left out: the document is a whole schema).
 */
export function parseGraphqlSdlOperations(
  text: string,
  file: string,
  schema?: SdlSchema,
): GraphqlSdlOperation[] {
  const definitions = readSdlDefinitions(text)
  const { roots, inputs } = schema ?? schemaOf(definitions)
  return definitions.flatMap(d => {
    const type = d.keyword === 'type' ? roots.get(d.name) : undefined
    if (type === undefined) return []
    return d.fields.map(f => ({
      type,
      field: f.name,
      args: argPathsOf(f.args, inputs),
      file,
      line: f.line,
    }))
  })
}
