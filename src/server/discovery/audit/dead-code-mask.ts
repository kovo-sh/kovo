/**
 * Line-preserving dead-code mask for static guard / deny-signal scans (language grammar only, zero target-app identifiers,
 * zero policy-file dependencies). Dead code is read structurally, never by text pattern:
 *   - JS / TS: the `typescript-v6` AST (TSX when the TS parse reports diagnostics) blanks every comment, the arm of a
 *     constant-false / constant-true `if` that never runs, and statements after an always-exiting `return` / `throw`
 *     in the same statement list (hoisted function / interface / type / import declarations stay live);
 *   - polyglot IR files: constant-false / constant-true `if` arms and statements after an always-exiting statement
 *     (`../syntax/flow.ts` `alwaysExits`, calls never count as exits), plus the language's full-line comments;
 *   - text no parser accepts, or text with no grammar (`'lexical'`): full-line comments and multi-line `"""` / `'''`
 *     string interiors only (a lexical scan).
 * Masking only ever blanks characters (a dead arm keeps a `{}` / `;` stand-in so the masked text still parses): line
 * count and every live character's UTF-16 offset are unchanged. Ambiguity masks less, never more (fail closed).
 */
import ts from 'typescript-v6'
import { alwaysExits, walkDecl, walkStmts } from '../syntax/flow.ts'
import { memoizedMask, parseTsSource } from './ts-parse-memo.ts'
import type { Decl, Expr, ParsedSyntaxFile, Span, Stmt } from '../syntax/polyglot-ir.ts'

/**
 * What the masked text is: a file's parsed polyglot IR (its spans address that file's whole text), JS / TS source parsed
 * here (`'typescript'`), or text with no grammar (`'lexical'`: comments only, no branch or exit is ever guessed).
 */
export type DeadCodeSyntax = ParsedSyntaxFile | 'typescript' | 'lexical'

/**
 * Copy-on-write edit buffer over `text`, one slot per UTF-16 code unit (exactly `text.split('')`'s indexes): `0` keeps
 * the original unit, any other value is the replacement unit. Never allocates a per-character string array.
 */
interface MaskBuf {
  readonly text: string
  readonly over: Uint16Array
}
const NL = 10,
  CR = 13,
  SPACE = 32,
  SEMI = 59
const unitAt = (out: MaskBuf, k: number): number => out.over[k] || out.text.charCodeAt(k)
function blank(out: MaskBuf, from: number, to: number): void {
  for (let k = Math.max(0, from); k < Math.min(out.over.length, to); k += 1) {
    const u = unitAt(out, k)
    if (u !== NL && u !== CR) out.over[k] = SPACE
  }
}
/** The edited text: untouched runs are sliced from the original (lone surrogates included), edits are repeated units. */
function renderMask(out: MaskBuf): string {
  const { text, over } = out
  let res = ''
  for (let k = 0; k < over.length;) {
    const u = over[k]!
    let j = k + 1
    while (j < over.length && over[j] === u) j += 1
    res += u === 0 ? text.slice(k, j) : String.fromCharCode(u).repeat(j - k)
    k = j
  }
  return res
}

// ---- lexical comment / multi-line string scan (unparsed text and IR languages) -------------------------------

/** Index just past the line-bounded string opened by the quote at `i` (backslash escapes), or its line break. */
function skipLineString(text: string, i: number): number {
  for (let k = i + 1; k < text.length; k += 1) {
    if (text[k] === '\\') k += 1
    else if (text[k] === text[i]) return k + 1
    else if (text[k] === '\n') return k
  }
  return text.length
}

/** Index of the closing triple quote of the block opened at `open` (three `q`s, backslash escapes), or -1. */
function tripleQuoteClose(text: string, open: number, q: string): number {
  for (let k = open + 3; k + 2 < text.length; k += 1) {
    if (text[k] === '\\') k += 1
    else if (text[k] === q && text[k + 1] === q && text[k + 2] === q) return k
  }
  return -1
}

const lineEnd = (text: string, from: number): number => {
  const nl = text.indexOf('\n', from)
  return nl < 0 ? text.length : nl
}

/** End of a full-line comment starting at `k` (the line's first non-blank character), or -1 when none starts there. */
function fullLineCommentEnd(text: string, k: number): number {
  if (text.startsWith('//', k)) return lineEnd(text, k)
  if (text.startsWith('/*', k)) {
    const close = text.indexOf('*/', k + 2)
    return close < 0 ? text.length : close + 2
  }
  // `# x` / bare `#`: never `#include`, `#[attr]`, `#!` or a private `#field`.
  const next = text[k + 1]
  return text[k] === '#' && (next === undefined || next === ' ' || next === '\t' || next === '\n')
    ? lineEnd(text, k)
    : -1
}

/**
 * Blank full-line comments (`//`, `/* … *\/`, `# `) and the interiors of multi-line `"""` / `'''` string blocks.
 * Strings, backtick templates and mid-line comments are skipped so their content never opens a comment or a block.
 */
function maskLexicalComments(text: string, out: MaskBuf): void {
  let atLineHead = true
  for (let k = 0; k < text.length;) {
    const c = text[k]!
    if (c === '\n' || c === ' ' || c === '\t' || c === '\r') {
      if (c === '\n') atLineHead = true
      k += 1
      continue
    }
    const commentEnd = atLineHead ? fullLineCommentEnd(text, k) : -1
    atLineHead = false
    if (commentEnd >= 0) {
      blank(out, k, commentEnd)
      k = commentEnd
    } else if ((c === '"' || c === "'") && text[k + 1] === c && text[k + 2] === c) {
      const close = tripleQuoteClose(text, k, c)
      if (close >= 0) blank(out, k + 3, close) // string content, never code
      k = close >= 0 ? close + 3 : k + 3
    } else if (c === '"' || c === "'") k = skipLineString(text, k)
    else if (c === '`') {
      const close = backtickClose(text, k)
      k = close < 0 ? text.length : close + 1
    } else if (text.startsWith('//', k) || (c === '#' && text[k + 1] === ' ')) k = lineEnd(text, k)
    else if (text.startsWith('/*', k)) {
      const close = text.indexOf('*/', k + 2)
      k = close < 0 ? text.length : close + 2
    } else k += 1
  }
}

function backtickClose(text: string, open: number): number {
  for (let k = open + 1; k < text.length; k += 1) {
    if (text[k] === '\\') k += 1
    else if (text[k] === '`') return k
  }
  return -1
}

/** Hash-comment languages: every line whose first non-blank character is `#` is a comment. */
function maskHashLines(text: string, out: MaskBuf): void {
  for (let at = 0; at < text.length;) {
    const end = lineEnd(text, at)
    let k = at
    while (k < end && (text[k] === ' ' || text[k] === '\t')) k += 1
    if (text[k] === '#') blank(out, k, end)
    at = end + 1
  }
}

// ---- JS / TS: compiler AST -------------------------------------------------------------------------------------

function parseDiagnosticsOf(sf: ts.SourceFile): readonly ts.Diagnostic[] {
  const diagnostics = (sf as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] })
    .parseDiagnostics
  if (!Array.isArray(diagnostics))
    throw new Error('dead-code-mask: typescript SourceFile.parseDiagnostics is unavailable')
  return diagnostics
}

/** The TS parse of `text`, else its TSX parse; `null` when both report diagnostics (not JS / TS: no AST masking). */
function parseClean(text: string): ts.SourceFile | null {
  for (const [name, kind] of [
    ['mask.ts', ts.ScriptKind.TS],
    ['mask.tsx', ts.ScriptKind.TSX],
  ] as const) {
    const sf = parseTsSource(name, text, true, kind)
    if (parseDiagnosticsOf(sf).length === 0) return sf
  }
  return null
}

/** Statically known truthiness of a branch test (`false`, `0`, `null`, `undefined`, `!true`, `('')`), else undefined. */
function tsConstTruth(e: ts.Expression): boolean | undefined {
  switch (e.kind) {
    case ts.SyntaxKind.TrueKeyword:
      return true
    case ts.SyntaxKind.FalseKeyword:
    case ts.SyntaxKind.NullKeyword:
      return false
    case ts.SyntaxKind.NumericLiteral:
      return Number((e as ts.NumericLiteral).text) !== 0
    case ts.SyntaxKind.StringLiteral:
    case ts.SyntaxKind.NoSubstitutionTemplateLiteral:
      return (e as ts.StringLiteral).text !== ''
    case ts.SyntaxKind.Identifier:
      return (e as ts.Identifier).text === 'undefined' ? false : undefined
    case ts.SyntaxKind.ParenthesizedExpression:
      return tsConstTruth((e as ts.ParenthesizedExpression).expression)
    case ts.SyntaxKind.PrefixUnaryExpression: {
      const u = e as ts.PrefixUnaryExpression
      const v = u.operator === ts.SyntaxKind.ExclamationToken ? tsConstTruth(u.operand) : undefined
      return v === undefined ? undefined : !v
    }
    default:
      return undefined
  }
}

/** A `break` / `continue` inside `node` (nested functions excluded): control may leave the block another way. */
function containsJump(node: ts.Node): boolean {
  if (ts.isBreakOrContinueStatement(node)) return true
  if (ts.isFunctionLike(node) || ts.isClassLike(node)) return false
  return ts.forEachChild(node, containsJump) === true
}

/** True when control never falls through `s` (it returns or throws on every path; calls never count). */
function tsAlwaysExits(s: ts.Statement): boolean {
  if (ts.isReturnStatement(s) || ts.isThrowStatement(s)) return true
  if (ts.isBlock(s)) return s.statements.some(tsAlwaysExits) && !containsJump(s)
  if (ts.isIfStatement(s)) {
    const truth = tsConstTruth(s.expression),
      thenExits = tsAlwaysExits(s.thenStatement),
      elseExits = s.elseStatement !== undefined && tsAlwaysExits(s.elseStatement)
    return truth === true ? thenExits : truth === false ? elseExits : thenExits && elseExits
  }
  if (ts.isTryStatement(s)) {
    if (s.finallyBlock && tsAlwaysExits(s.finallyBlock)) return true
    return tsAlwaysExits(s.tryBlock) && (!s.catchClause || tsAlwaysExits(s.catchClause.block))
  }
  return false
}

/** Declarations that exist before any statement of their list runs: never masked after an exit. */
const isHoistedDeclaration = (s: ts.Statement): boolean =>
  ts.isFunctionDeclaration(s) ||
  ts.isInterfaceDeclaration(s) ||
  ts.isTypeAliasDeclaration(s) ||
  ts.isImportDeclaration(s)

function statementListOf(node: ts.Node): readonly ts.Statement[] | undefined {
  if (ts.isSourceFile(node) || ts.isBlock(node) || ts.isModuleBlock(node)) return node.statements
  if (ts.isCaseClause(node) || ts.isDefaultClause(node)) return node.statements
  return undefined
}

/** Blank a statement that never runs, keeping a parseable stand-in: `{ … }` -> `{   }`, `stmt;` -> `    ;`. */
function blankStatement(s: ts.Statement, sf: ts.SourceFile, out: MaskBuf): void {
  const start = s.getStart(sf)
  if (ts.isBlock(s)) return blank(out, start + 1, s.end - 1)
  const live = unitAt(out, s.end - 1) !== SPACE // already inside a blanked dead region: no stand-in needed
  blank(out, start, s.end)
  if (live) out.over[s.end - 1] = SEMI
}

/**
 * A constant-test `if` keeps only its live arm: `if (false) a; else b` -> `b`, `if (true) a; else b` -> `if (true) a`,
 * and an else-less `if (false) a` disappears from its statement list (an unbraced sole body keeps a stand-in arm).
 */
function maskConstantIf(node: ts.IfStatement, sf: ts.SourceFile, out: MaskBuf): void {
  const truth = tsConstTruth(node.expression),
    otherwise = node.elseStatement
  if (truth === true && otherwise) blank(out, node.thenStatement.end, node.end)
  if (truth !== false) return
  if (otherwise) blank(out, node.getStart(sf), otherwise.getStart(sf))
  else if (statementListOf(node.parent)) blank(out, node.getStart(sf), node.end)
  else blankStatement(node.thenStatement, sf, out)
}

/**
 * Token scanner over the gaps between a node's children: exactly the scan `node.getChildren()` runs to materialize its
 * synthetic punctuation / keyword tokens (Latest target, trivia skipped), without allocating or caching token nodes on
 * the (possibly shared, memoized) tree.
 */
const gapScanner = ts.createScanner(ts.ScriptTarget.Latest, true)

/** Blank the leading trivia of every synthetic token in [pos, end); the first token's start, else -1. */
function blankGapTrivia(out: MaskBuf, from: number, end: number): number {
  let first = -1,
    pos = from
  gapScanner.resetTokenState(pos)
  while (pos < end) {
    const token = gapScanner.scan(),
      textPos = gapScanner.getTokenEnd()
    if (textPos <= end) {
      if (token === ts.SyntaxKind.Identifier)
        throw new Error('dead-code-mask: identifier in the trivia between AST children')
      const start = gapScanner.getTokenStart()
      if (first < 0) first = start
      blank(out, pos, start)
    }
    pos = textPos
    if (token === ts.SyntaxKind.EndOfFileToken) break
  }
  return first
}

/** First non-trivia offset at or after `pos` (an empty child list's start). */
function triviaEnd(pos: number): number {
  gapScanner.resetTokenState(pos)
  gapScanner.scan()
  return gapScanner.getTokenStart()
}

/** A child list (`SyntaxList`): its leading trivia, then its elements and the separator tokens between them, in order. */
function maskTsList(nodes: ts.NodeArray<ts.Node>, sf: ts.SourceFile, out: MaskBuf): void {
  const head = nodes[0],
    t0 = blankGapTrivia(out, nodes.pos, head ? head.pos : nodes.end)
  // A zero-width list is "missing" to the compiler: it starts at its own `pos` (no trivia is its own).
  const start =
    nodes.pos === nodes.end
      ? nodes.pos
      : t0 >= 0
        ? t0
        : head
          ? head.getStart(sf)
          : triviaEnd(nodes.pos)
  blank(out, nodes.pos, start)
  let pos = nodes.pos
  for (const [k, n] of nodes.entries()) {
    if (k > 0) blankGapTrivia(out, pos, n.pos)
    maskTsNode(n, sf, out)
    pos = n.end
  }
  blankGapTrivia(out, pos, nodes.end)
}

/**
 * Pre-order walk over `getChildren()`'s view of the tree (real children, child lists and synthetic tokens in source
 * order): every node's and token's leading trivia is blanked, constant `if` arms and post-exit statements masked.
 */
function maskTsNode(node: ts.Node, sf: ts.SourceFile, out: MaskBuf): void {
  if (node.kind >= ts.SyntaxKind.FirstJSDocNode && node.kind <= ts.SyntaxKind.LastJSDocNode) return
  // Leading trivia holds only whitespace and comments (JSX text is content, not trivia).
  if (node.kind !== ts.SyntaxKind.JsxText) blank(out, node.pos, node.getStart(sf))
  if (ts.isIfStatement(node)) maskConstantIf(node, sf, out)
  const list = statementListOf(node)
  const exitAt = list ? list.findIndex(tsAlwaysExits) : -1
  if (list && exitAt >= 0)
    for (const s of list.slice(exitAt + 1))
      if (!isHoistedDeclaration(s)) blank(out, s.getStart(sf), s.end)
  if (node.kind < ts.SyntaxKind.FirstNode) return // tokens, identifiers and literals have no children
  let pos = node.pos
  for (const d of (node as { readonly jsDoc?: readonly ts.Node[] }).jsDoc ?? []) {
    blankGapTrivia(out, pos, d.pos) // JSDoc children are never walked into
    pos = d.end
  }
  pos = node.pos
  ts.forEachChild(
    node,
    child => {
      blankGapTrivia(out, pos, child.pos)
      maskTsNode(child, sf, out)
      pos = child.end
    },
    nodes => {
      blankGapTrivia(out, pos, nodes.pos)
      maskTsList(nodes, sf, out)
      pos = nodes.end
    },
  )
  blankGapTrivia(out, pos, node.end)
}

function maskTsAst(sf: ts.SourceFile, out: MaskBuf): void {
  gapScanner.setText(sf.text)
  try {
    maskTsNode(sf, sf, out)
  } finally {
    gapScanner.setText(undefined)
  }
}

// ---- polyglot IR -------------------------------------------------------------------------------------------------

const irConstTruth = (e: Expr): boolean | undefined =>
  e.kind === 'bool' ? e.value : e.kind === 'null' ? false : undefined

const blankSpan = (out: MaskBuf, span: Span): void => blank(out, span.startOffset, span.endOffset)

function maskIr(sf: ParsedSyntaxFile, out: MaskBuf): void {
  const never = (): boolean => false // no terminal-call vocabulary: only `return` / `throw` forms prove an exit
  const list = (stmts: readonly Stmt[]): void => {
    const exitAt = stmts.findIndex(s => alwaysExits([s], never))
    for (const s of exitAt < 0 ? [] : stmts.slice(exitAt + 1)) {
      const hoisted = s.kind === 'decl' && (s.decl.kind === 'function' || s.decl.kind === 'type')
      if (!hoisted) blankSpan(out, s.span)
    }
    for (const s of stmts) {
      if (s.kind === 'if') {
        const truth = irConstTruth(s.test)
        for (const d of truth === false ? s.then : truth === true ? s.otherwise : [])
          blankSpan(out, d.span)
        list(s.then)
        list(s.otherwise)
      } else if (s.kind === 'loop') list(s.body)
      else if (s.kind === 'try') for (const b of [s.body, ...s.handlers, s.finalizer]) list(b)
    }
  }
  // Function bodies (declared or expression-valued, nested ones included) are statement lists of their own.
  const visitor = {
    expr: (e: Expr): void => {
      if (e.kind === 'func') list(e.body)
    },
    decl: (d: Decl): void => {
      if (d.kind === 'function' && d.body !== null) list(d.body)
    },
  }
  for (const d of sf.decls) walkDecl(d, visitor)
  list(sf.topLevel)
  walkStmts(sf.topLevel, visitor)
}

/**
 * Line-preserving copy of `text` with dead code blanked (see the module comment). `syntax` is the file's polyglot IR,
 * `'typescript'` for JS / TS source (text neither the TS nor the TSX parser accepts keeps only the lexical mask), or
 * `'lexical'` for text with no grammar. Every production caller names its syntax (pinned by
 * `tests/dead-code-mask-structural.test.ts`); the JS / TS default only keeps the retired-module surface test's call.
 */
export function maskDeadCode(text: string, syntax: DeadCodeSyntax = 'typescript'): string {
  if (!text) return text
  // Pure in (syntax, text): one extraction masks each JS / TS / grammar-less text once (an IR mask is per parsed file).
  return typeof syntax === 'string'
    ? memoizedMask(syntax, text, () => maskOnce(text, syntax))
    : maskOnce(text, syntax)
}
function maskOnce(text: string, syntax: DeadCodeSyntax): string {
  const out: MaskBuf = { text, over: new Uint16Array(text.length) }
  if (syntax === 'lexical') maskLexicalComments(text, out)
  else if (syntax === 'typescript') {
    const sf = parseClean(text)
    if (sf) maskTsAst(sf, out)
    else maskLexicalComments(text, out)
  } else {
    if (syntax.lang === 'python' || syntax.lang === 'ruby') maskHashLines(text, out)
    else maskLexicalComments(text, out)
    maskIr(syntax, out)
  }
  return renderMask(out)
}

/**
 * Line-array form of `maskDeadCode` over a WHOLE file's lines (same length, same indexes). Never pass a window: an IR
 * `syntax` addresses offsets of exactly `lines.join('\n')`, and a lone method slice does not parse as JS / TS.
 */
export const maskDeadCodeLines = (lines: readonly string[], syntax: DeadCodeSyntax): string[] =>
  maskDeadCode(lines.join('\n'), syntax).split('\n')
