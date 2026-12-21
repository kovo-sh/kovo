/**
 * The one GraphQL SDL root-operation reader: `type Query { users: [User] }` / `extend type Mutation { ... }` /
 * `type Subscription { ... }` -> one logical operation per root field, in document order. Grammar-level only (GraphQL
 * SDL lexical syntax: block strings, strings, `#` comments, balanced braces/parens), zero parser / AST imports and no
 * document size cap; the same shape live introspection produces (`engine/live-bootstrap.ts`), so disk SDL and
 * introspected schemas share one type. Phase-0 static routes (`providers/phase0/static-routes.ts`) and the session
 * static surface both read through this function.
 */

export interface GraphqlSdlOperation {
  readonly type: 'Query' | 'Mutation' | 'Subscription'
  readonly field: string
  readonly file: string
  readonly line: number
}

const ROOT_TYPES: Readonly<Record<string, true>> = {'Query': true, 'Mutation': true, 'Subscription': true}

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
  'type': true,
  'interface': true,
  'input': true,
  'enum': true,
  'union': true,
  'scalar': true,
  'schema': true,
  'directive': true,
  'extend': true,
}

/** Field-grammar position inside a type body at depth 0: `name (args)? : Type @directive(args)*`. */
type FieldState = 'head' | 'named' | 'args_done' | 'type' | 'after_type' | 'directive'

/** `type Query { users: [User] }` / `extend type Mutation { ... }` -> one logical operation per root field. */
export function parseGraphqlSdlOperations(text: string, file: string): GraphqlSdlOperation[] {
  const code = blankNonCode(text)
  const out: GraphqlSdlOperation[] = []
  let line = 1
  let pendingRoot: GraphqlSdlOperation['type'] | undefined
  let prevWord = ''
  let i = 0
  const readName = (): string => {
    let j = i + 1
    while (j < code.length && isNameChar(code[j]!)) j += 1
    const word = code.slice(i, j)
    i = j
    return word
  }
  while (i < code.length) {
    const ch = code[i]!
    if (ch === '\n') line += 1
    if (isNameStart(ch)) {
      const word = readName()
      if (prevWord === 'type' && Object.hasOwn(ROOT_TYPES, word))
        pendingRoot = word as GraphqlSdlOperation['type']
      else if (Object.hasOwn(DEFINITION_KEYWORDS, word)) pendingRoot = undefined
      prevWord = word
      continue
    }
    i += 1
    if (ch !== '{') continue
    const root = pendingRoot
    pendingRoot = undefined
    prevWord = ''
    let depth = 0
    let state: FieldState = 'head'
    let candidate = { name: '', line: 0 }
    const emit = (): void => {
      if (root) out.push({ type: root, field: candidate.name, file, line: candidate.line })
    }
    while (i < code.length) {
      const c = code[i]!
      if (c === '\n') line += 1
      if (depth > 0) {
        if (c === '(' || c === '{' || c === '[') depth += 1
        else if (c === ')' || c === '}' || c === ']') {
          depth -= 1
          if (depth === 0 && state === 'type') state = 'after_type'
        }
        i += 1
        continue
      }
      if (c === '}') {
        i += 1
        break
      }
      if (isNameStart(c)) {
        const nameLine = line
        const word = readName()
        if (state === 'type' || state === 'directive') state = 'after_type'
        else {
          candidate = { name: word, line: nameLine }
          state = 'named'
        }
        continue
      }
      if (c === '(' || c === '{' || c === '[') {
        if (c === '(' && state === 'named') {
          emit()
          state = 'args_done'
        }
        depth += 1
      } else if (c === ':') {
        if (state === 'named') emit()
        if (state === 'named' || state === 'args_done') state = 'type'
      } else if (c === '@') state = 'directive'
      else if (c === ',') state = 'head'
      i += 1
    }
  }
  return out
}
