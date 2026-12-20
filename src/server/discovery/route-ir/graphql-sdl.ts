/**
 * Pure-text GraphQL SDL root-operation reader: `type Query { users: [User] }` / `extend type Mutation { ... }` -> one
 * logical operation per root field. Grammar-level only (GraphQL SDL syntax), zero parser / AST imports; the same shape
 * live introspection produces (`engine/live-bootstrap.ts`), so disk SDL and introspected schemas share one type.
 */

export interface GraphqlSdlOperation {
  readonly type: 'Query' | 'Mutation' | 'Subscription'
  readonly field: string
  readonly file: string
  readonly line: number
}

/** Precomputed line starts for fast repeated `index -> line` lookups on one file (1-based lines). */
function lineIndexer(text: string): (index: number) => number {
  const starts = [0]
  for (let i = 0; i < text.length; i += 1) if (text.charCodeAt(i) === 10) starts.push(i + 1)
  return (index: number): number => {
    let lo = 0,
      hi = starts.length - 1
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1
      if (starts[mid]! <= index) lo = mid
      else hi = mid - 1
    }
    return lo + 1
  }
}

/** Interior of the balanced `{ ... }` block opened at `open` (string-literal aware); `''` when unbalanced. */
function braceBody(text: string, open: number, maxChars: number): string {
  let depth = 0,
    quote: string | undefined
  for (let i = open; i < text.length && i - open <= maxChars; i += 1) {
    const ch = text[i]!
    if (quote) {
      if (ch === '\\') i += 1
      else if (ch === quote) quote = undefined
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch
      continue
    }
    if (ch === '(' || ch === '{' || ch === '[') depth += 1
    else if (ch === ')' || ch === '}' || ch === ']') {
      depth -= 1
      if (depth === 0) return text.slice(open + 1, i)
    }
  }
  return ''
}

/** First identifier token (`[A-Za-z_$][\w$]*`) in `text`, or `undefined`. */
function firstIdentifier(text: string): string | undefined {
  let cur = ''
  for (const ch of text) {
    const word =
      (ch >= 'a' && ch <= 'z') ||
      (ch >= 'A' && ch <= 'Z') ||
      ch === '_' ||
      ch === '$' ||
      (cur.length > 0 && ch >= '0' && ch <= '9')
    if (word) cur += ch
    else if (cur) return cur
  }
  return cur || undefined
}

/** Whether the trimmed body line `t` declares the root field `name` (`name(` / `name:` / `name (` / `name :`). */
function declaresField(t: string, name: string): boolean {
  if (!t.startsWith(name)) return false
  const rest = t.slice(name.length)
  if (rest[0] === '(' || rest[0] === ':') return true
  const tail = rest.trimStart()
  return tail.startsWith(':') || tail.startsWith('(')
}

/** `type Query { users: [User] }` / `extend type Mutation { ... }` -> one logical operation per root field. */
export function parseGraphqlSdlOperations(text: string, file: string): GraphqlSdlOperation[] {
  const out: GraphqlSdlOperation[] = [],
    at = lineIndexer(text)
  for (const type of ['Query', 'Mutation', 'Subscription'] as const) {
    let from = 0
    for (;;) {
      const idx = text.indexOf(`type ${type}`, from)
      if (idx < 0) break
      from = idx + 5
      const after = text[idx + 5 + type.length]
      if (
        after !== undefined &&
        after !== ' ' &&
        after !== '{' &&
        after !== '\n' &&
        after !== '\r' &&
        after !== '@'
      )
        continue
      const open = text.indexOf('{', idx)
      if (open < 0) break
      const body = braceBody(text, open, 40_000)
      let depth = 0,
        offset = open + 1
      for (const rawLine of body.split('\n')) {
        const t = rawLine.trim()
        if (depth === 0 && t && !t.startsWith('#') && !t.startsWith('"')) {
          const name = firstIdentifier(t)
          if (name && declaresField(t, name))
            out.push({ type, field: name, file, line: at(offset) })
        }
        for (const ch of rawLine) {
          if (ch === '(') depth += 1
          else if (ch === ')') depth -= 1
        }
        offset += rawLine.length + 1
      }
    }
  }
  return out
}
