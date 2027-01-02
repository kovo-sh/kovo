/**
 * The lexer half of the import graph (`test-impact-graph.ts`): one file's import, source-path and directory references,
 * read by scanning its text. It never loads a parser, so the dispatcher's lease rules read test imports with it on a
 * host without npm packages.
 */
/** Generated-bundle reads (UI build) make a test-side file opaque: the bundle depends on all of src/. */
const GENERATED_BUNDLE_RE =
  /build\/(?:server|client)\b|npm run build|['"]run['"]\s*,\s*['"]build['"]/
/** `import|export <clause> from 'x'` (group 1 = clause) and side-effect `import 'x'` (no clause), one pass. */
const STATIC_RE = /\b(?:import|export)\s*(?:([^;'"`]*?)\bfrom\s*)?(['"])([^'"\n]+)\2/g
const STATEMENT_KEYWORD_RE = /\n\s*(?:import|export)\b/g
const CALL_RE = /(?<![\w$.])(?:import|require|require\.resolve|import\.meta\.resolve)\s*\(\s*/g
const URL_RE = /\bnew\s+URL\(\s*(['"`])([^'"`\n$]+)\1\s*,\s*import\.meta\.url/g
const LITERAL_RE = /(['"`])([\w.@/[\]+-]{1,240})\1/g

export type DepKind = 'import' | 'path'

export interface FileScan {
  /**
   * `lazy`: a call-site load (`import('x')` / `require('x')`), executed only when its enclosing code runs. `at`: the
   * opening-quote offsets of the string literal(s) a `path` spec was read from (empty: not a plain literal).
   */
  readonly deps: Array<{
    spec: string
    kind: DepKind
    index: number
    lazy: boolean
    at: readonly number[]
  }>
  /** Template-import static heads (`../src/dir`) → directory-prefix dependency. */
  readonly dirPrefixes: Array<{ prefix: string; index: number }>
  /** Non-literal `import(expr)` / `require(expr)`: opaque unless `expr` embeds a resolvable repo path literal. */
  readonly unknownCalls: Array<{ literals: string[]; index: number }>
  /** File-level opacity (generated-bundle reads on the test side). */
  readonly opaque: boolean
}

/**
 * Comment/string/template/regex-aware lexer mask: `mask[i] === 1` iff char `i` is executable code
 * (template `${…}` bodies count as code). Used only to re-check suspicious regex hits, so speed is secondary.
 */
export function codeMask(src: string, upTo = src.length): Uint8Array {
  const mask = new Uint8Array(src.length)
  const KW =
    /(?:^|[^\w$])(?:return|typeof|case|do|else|in|of|new|delete|void|throw|instanceof|yield|await)$/
  const braceStack: number[] = []
  let i = 0
  let lastSig = ''
  let lastSigEnd = 0
  const n = src.length
  const regexAllowed = (): boolean => {
    if (lastSig === '') return true
    if (/[\w$)\]}'"`]/.test(lastSig)) {
      return /[\w$]/.test(lastSig) && KW.test(src.slice(Math.max(0, lastSigEnd - 12), lastSigEnd))
    }
    return true
  }
  const skipString = (q: string): void => {
    i++
    while (i < n && src[i] !== q && src[i] !== '\n') i += src[i] === '\\' ? 2 : 1
    i++
  }
  // Returns true when the template ended, false when it entered a `${` expression.
  const skipTemplate = (): boolean => {
    while (i < n) {
      const c = src[i]
      if (c === '\\') {
        i += 2
        continue
      }
      if (c === '`') {
        i++
        return true
      }
      if (c === '$' && src[i + 1] === '{') {
        i += 2
        braceStack.push(0)
        return false
      }
      i++
    }
    return true
  }
  while (i < n && i <= upTo) {
    const c = src[i]
    if (c === '/' && src[i + 1] === '/') {
      const e = src.indexOf('\n', i)
      i = e < 0 ? n : e
      continue
    }
    if (c === '/' && src[i + 1] === '*') {
      const e = src.indexOf('*/', i + 2)
      i = e < 0 ? n : e + 2
      continue
    }
    if (c === '"' || c === "'") {
      skipString(c)
      lastSig = c
      lastSigEnd = i
      continue
    }
    if (c === '`') {
      i++
      skipTemplate()
      lastSig = '`'
      lastSigEnd = i
      continue
    }
    if (c === '/' && regexAllowed()) {
      i++
      let inClass = false
      while (i < n && src[i] !== '\n') {
        const r = src[i]
        if (r === '\\') {
          i += 2
          continue
        }
        if (r === '[') inClass = true
        else if (r === ']') inClass = false
        else if (r === '/' && !inClass) break
        i++
      }
      i++
      while (i < n && (src.charCodeAt(i) | 32) >= 97 && (src.charCodeAt(i) | 32) <= 122) i++
      lastSig = ')'
      lastSigEnd = i
      continue
    }
    if (braceStack.length > 0) {
      if (c === '{') braceStack[braceStack.length - 1]++
      else if (c === '}') {
        if (braceStack[braceStack.length - 1] === 0) {
          braceStack.pop()
          i++
          if (!skipTemplate()) continue
          lastSig = '`'
          lastSigEnd = i
          continue
        }
        braceStack[braceStack.length - 1]--
      }
    }
    mask[i] = 1
    if (c !== ' ' && c !== '\n' && c !== '\t' && c !== '\r') {
      lastSig = c
      lastSigEnd = i + 1
    }
    i++
  }
  return mask
}

/** End index (exclusive) of the balanced call argument starting at `start` (just after `(`), capped. */
function callArgEnd(src: string, start: number): number {
  let depth = 0
  const cap = Math.min(src.length, start + 400)
  for (let i = start; i < cap; i++) {
    const c = src[i]
    if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) return i
      depth--
    }
  }
  return cap
}

/**
 * Cheap comment check (no allocation): the literal's line (looked back <=160 chars) opens with `//`, `/*`,
 * or a JSDoc `*`, or has a `//` after whitespace/punctuation with no quote between it and the literal.
 */
function inCommentLine(src: string, index: number): boolean {
  const floor = Math.max(0, index - 160)
  let start = index
  while (start > floor && src.charCodeAt(start - 1) !== 10) start--
  let i = start
  while (i < index && (src.charCodeAt(i) === 32 || src.charCodeAt(i) === 9)) i++
  const c0 = src.charCodeAt(i)
  const c1 = src.charCodeAt(i + 1)
  if (c0 === 47 && (c1 === 47 || c1 === 42)) return true // `//` or `/*`
  if (c0 === 42 && c1 !== 47) return true // JSDoc ` * …`
  for (let j = index - 1; j > start; j--) {
    const c = src.charCodeAt(j)
    if (c === 39 || c === 34 || c === 96) return false // a quote between: the `//` (if any) is inside a string
    if (c === 47 && src.charCodeAt(j - 1) === 47) {
      const before = j - 2 < start ? 32 : src.charCodeAt(j - 2)
      if (
        before === 32 ||
        before === 9 ||
        before === 59 ||
        before === 44 ||
        before === 40 ||
        before === 41 ||
        before === 123 ||
        before === 125
      )
        return true
    }
  }
  return false
}

/** True when only whitespace and exactly one comma separate `a` and `b` (a literal run continues). */
function commaOnlyBetween(src: string, a: number, b: number): boolean {
  if (b - a > 24) return false
  let commas = 0
  for (let i = a; i < b; i++) {
    const c = src.charCodeAt(i)
    if (c === 44) commas++
    else if (c !== 32 && c !== 10 && c !== 13 && c !== 9) return false
  }
  return commas === 1
}

const hasExtension = (lit: string): boolean => {
  const dot = lit.lastIndexOf('.')
  return dot >= 0 && dot < lit.length - 1
}

/** `join(REPO_ROOT, ` / `resolve(process.cwd(), `: a bare-word literal right after it names a repo top-level entry. */
const REPO_ROOT_JOIN_RE =
  /\b(?:join|resolve)\(\s*(?:REPO_ROOT|ROOT|ROOT_DIR|REPO_DIR|REPO_ROOT_DIR|KOVO_REPO_ROOT|PROJECT_ROOT|repoRoot|process\.cwd\(\))\s*,\s*$/

/**
 * Path-shaped string literals plus comma-joined literal runs (`'src', 'server'` → `src/server`). A lone
 * single-segment word (`'docs'`, `'src'`) is a path only when `bareWords` is set and it is joined onto a
 * repo-root identifier (`join(REPO_ROOT, 'src')`), never a fixture dir (`join(tmp, 'src')`) or a word list.
 */
function literalRuns(
  src: string,
  bareWords = false,
  skip?: ReadonlySet<number>,
): Array<{ spec: string; index: number; at: readonly number[] }> {
  const out: Array<{ spec: string; index: number; at: readonly number[] }> = []
  let run: string[] = []
  let runAt: number[] = []
  let runEnd = -1
  let runIndex = 0
  const flush = (): void => {
    const before = out.length
    for (const [k, lit] of run.entries())
      if (lit.includes('/') || hasExtension(lit))
        out.push({ spec: lit, index: runIndex, at: [runAt[k]!] })
    if (run.length > 1 && run.length <= 12)
      out.push({ spec: run.join('/'), index: runIndex, at: runAt })
    else if (
      run.length === 1 &&
      bareWords &&
      !run[0].includes('/') &&
      REPO_ROOT_JOIN_RE.test(src.slice(Math.max(0, runIndex - 48), runIndex))
    ) {
      out.push({ spec: run[0], index: runIndex, at: runAt })
    }
    if (out.length > before && inCommentLine(src, runIndex)) out.length = before // runs inside comments are not edges
    run = []
    runAt = []
  }
  for (const m of src.matchAll(LITERAL_RE)) {
    if (skip?.has(m.index)) continue
    if (!(runEnd >= 0 && commaOnlyBetween(src, runEnd, m.index))) {
      flush()
      runIndex = m.index
    }
    run.push(m[2])
    runAt.push(m.index)
    runEnd = m.index + m[0].length
  }
  flush()
  return out
}

/**
 * `import type X` / `export type { X }` / `import { type A, type B }` (every binding type-only) are erased
 * at runtime: they cannot change suite behaviour, and `tsc` (always run by graph-scoped gates) covers types.
 */
export function isTypeOnlyClause(clause: string): boolean {
  const c = clause.trim()
  if (/^type\s+(?!from\b)[\w${*]/.test(c)) return true
  const braces = /^\{([^{}]*)\}$/.exec(c)
  if (!braces) return false
  const specs = braces[1]
    .split(',')
    .map(x => x.trim())
    .filter(Boolean)
  return specs.length > 0 && specs.every(x => /^type\s+[\w$]/.test(x))
}

export function scanSource(src: string, isTestSide: boolean, pathHint: RegExp = /['"`]/): FileScan {
  const deps: FileScan['deps'] = []
  const dirPrefixes: FileScan['dirPrefixes'] = []
  const unknownCalls: FileScan['unknownCalls'] = []
  const typeOnlySpecs = new Set<number>() // opening-quote offsets of erased specifiers (not path literals either)
  for (const m of src.matchAll(STATIC_RE)) {
    if (m[1] === undefined && /^export/.test(m[0])) continue
    // No-semicolon style: `export type { A }\nimport { b } from 'x'` matches as ONE clause; the specifier
    // belongs to the LAST statement keyword inside it, so classify only that statement's clause.
    let clause = m[1]
    if (clause !== undefined && clause.includes('\n')) {
      let last = -1
      for (const k of clause.matchAll(STATEMENT_KEYWORD_RE)) last = k.index + k[0].length
      if (last >= 0) clause = clause.slice(last)
    }
    if (clause !== undefined && isTypeOnlyClause(clause)) {
      typeOnlySpecs.add(m.index + m[0].length - m[3].length - 2)
      continue
    }
    deps.push({ spec: m[3], kind: 'import', index: m.index, lazy: false, at: [] })
  }
  if (src.includes('import.meta.url'))
    for (const m of src.matchAll(URL_RE))
      deps.push({ spec: m[2], kind: 'path', index: m.index, lazy: false, at: [] })
  for (const m of src.matchAll(CALL_RE)) {
    const at = m.index + m[0].length
    const q = src[at]
    if (q === ')') continue
    if (q === "'" || q === '"' || q === '`') {
      const close = src.indexOf(q, at + 1)
      const lit = close < 0 ? '' : src.slice(at + 1, close)
      if (close > 0 && !lit.includes('\n') && !(q === '`' && lit.includes('${'))) {
        deps.push({ spec: lit, kind: 'import', index: m.index, lazy: true, at: [] })
        continue
      }
      if (q === '`' && close > 0 && lit.includes('${')) {
        const head = lit.slice(0, lit.indexOf('${'))
        if (/^[a-z]+:/i.test(head)) continue // data:/node: URL templates carry no repo file dependency
        if (/^@[\w-][\w.-]*\/[\w-][\w.-]*\//.test(head)) continue // scoped npm package path: node_modules, never a repo file
        if (head.includes('?')) {
          // cache-busting query
          deps.push({
            spec: head.slice(0, head.indexOf('?')),
            kind: 'import',
            index: m.index,
            lazy: true,
            at: [],
          })
          continue
        }
        const slash = head.lastIndexOf('/')
        if (slash >= 0) {
          dirPrefixes.push({ prefix: head.slice(0, slash) || '.', index: m.index })
          continue
        }
      }
      unknownCalls.push({ literals: [], index: m.index })
      continue
    }
    const arg = src.slice(at, callArgEnd(src, at))
    if (/^\s*\w+\s*\??\s*:/.test(arg)) continue // a method *named* import/require: `require(cond: boolean, …)`
    unknownCalls.push({ literals: literalRuns(arg, true).map(r => r.spec), index: m.index })
  }
  // Repo path literals (subprocess spawns, source-text readers, asset paths), incl. segment runs.
  // Prefilter: skip the literal pass when no literal starts like a repo path (`'./`, `'src/`, `'docs'` …). A test may name
  // a program without its folder, so its literals are always read.
  if (isTestSide || pathHint.test(src))
    for (const r of literalRuns(src, isTestSide, typeOnlySpecs))
      deps.push({ spec: r.spec, kind: 'path', index: r.index, lazy: false, at: r.at })
  return {
    deps,
    dirPrefixes,
    unknownCalls,
    opaque: isTestSide && src.includes('build') && GENERATED_BUNDLE_RE.test(src),
  }
}
