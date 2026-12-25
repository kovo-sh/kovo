/**
 * The one GraphQL SDL root-operation reader: `type Query { users: [User] }` / `extend type Mutation { ... }` /
 * `type Subscription { ... }` -> one logical operation per root field, in document order. Grammar-level only (GraphQL
 * SDL lexical syntax: block strings, strings, `#` comments, balanced braces/parens), zero parser / AST imports and no
 * document size cap; the same shape live introspection produces (`engine/live-bootstrap.ts`), so disk SDL and
 * introspected schemas share one type. Phase-0 static routes (`providers/phase0/static-routes.ts`) and the session
 * static surface both read through this function.
 *
 * Root types follow the GraphQL spec, per document: a `schema { mutation: RootMutation }` definition names them (and
 * then only the types it names are roots); without one the default names apply, and `extend schema { ... }` adds to them.
 */
import { extname } from 'node:path'

export interface GraphqlSdlOperation {
  readonly type: 'Query' | 'Mutation' | 'Subscription'
  readonly field: string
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

/** One body field; `type` is its named type (`''` for a list type, which no root operation can have). */
interface SdlField {
  readonly name: string
  readonly line: number
  type: string
}

/** One `type Name { ... }` / `schema { ... }` definition (or extension) that has a body, in document order. */
interface SdlDefinition {
  readonly keyword: string
  readonly extension: boolean
  /** The declared type name (`''` for `schema`, which has none). */
  readonly name: string
  readonly fields: readonly SdlField[]
}

/** Every definition with a `{ ... }` body. Header directives (`@auth(rules: [{ allow: owner }])`) are skipped balanced. */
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
  /** Read the body fields up to and including the closing `}`; `i` is just past the opening `{`. */
  const readFields = (): SdlField[] => {
    const fields: SdlField[] = []
    let state: FieldState = 'head'
    let candidate: SdlField = { name: '', line: 0, type: '' }
    while (i < code.length) {
      const c = code[i]!
      if (c === '}') {
        step()
        break
      }
      if (isNameStart(c)) {
        const nameLine = line
        const word = readName()
        if (state === 'type') candidate.type = word
        if (state === 'type' || state === 'directive') state = 'after_type'
        else {
          candidate = { name: word, line: nameLine, type: '' }
          state = 'named'
        }
        continue
      }
      if (c === '(' || c === '{' || c === '[') {
        if (c === '(' && state === 'named') {
          fields.push(candidate)
          state = 'args_done'
        }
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
  while (i < code.length) {
    const ch = code[i]!
    if (isNameStart(ch)) {
      const word = readName()
      if (prev === '@') {
        // A directive name (`@extend`) is never a keyword or the definition's own name.
      } else if (keyword === 'type' && name === '') name = word
      else if (Object.hasOwn(DEFINITION_KEYWORDS, word)) {
        extension = prev === 'extend'
        keyword = word
        name = ''
      }
      prev = word
    } else if (ch === '{') {
      step()
      const fields = readFields()
      out.push({ keyword, extension, name, fields })
      keyword = name = prev = ''
      extension = false
    } else if (ch === '(' || ch === '[') skipGroup()
    else {
      if (ch === '@') prev = ch
      step()
    }
  }
  return out
}

/** The document's root type name -> operation kind (see the module doc for the `schema` rules). */
function rootTypesOf(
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

/** `type Query { users: [User] }` / `extend type Mutation { ... }` -> one logical operation per root field. */
export function parseGraphqlSdlOperations(text: string, file: string): GraphqlSdlOperation[] {
  const definitions = readDefinitions(blankNonCode(text))
  const roots = rootTypesOf(definitions)
  return definitions.flatMap(d => {
    const type = d.keyword === 'type' ? roots.get(d.name) : undefined
    return type ? d.fields.map(f => ({ type, field: f.name, file, line: f.line })) : []
  })
}
