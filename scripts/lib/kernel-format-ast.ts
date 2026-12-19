/**
 * Strict paren-tolerant TypeScript AST identity: the second predicate of the format-equivalence exemption
 * (`kernel-format-equivalence.ts`), on top of the exact pinned-oxfmt byte proof.
 *
 * Both sides must parse; every identifier, literal value (string, template, numeric, bigint, regex, JSX text),
 * operator, declaration kind, type-only / optional-chain / `yield*` / `for await` marker and child count must be
 * unchanged. The only tolerated differences are the ones a formatter makes:
 *   - redundant parentheses (`ParenthesizedExpression` / `ParenthesizedType`) are transparent EXCEPT where they
 *     carry semantics: `NodeFlags.OptionalChain` extent and a parenthesized string statement vs. a directive;
 *   - stray `;` may disappear only from statement lists and class bodies;
 *   - quoted property names may lose their quotes (`'a': 1` -> `a: 1`) when the name text is identical;
 *   - regex flag order (`/x/gi` === `/x/ig`; the pattern stays byte-exact).
 */
import ts from 'typescript-v6'
import { unwrapParentheses } from './ts-unwrap-expression.mts'

const TS_FILE_RE = /\.(?:ts|tsx|mts|cts)$/i

export type FormatAstResult = { ok: true } | { ok: false; reason: string }

function children(node: ts.Node): ts.Node[] {
  const out: ts.Node[] = []
  ts.forEachChild(node, child => {
    out.push(child)
  })
  return out
}

/** Statement lists / class bodies may drop stray `;` (EmptyStatement / SemicolonClassElement) — nowhere else. */
function formatChildren(node: ts.Node): ts.Node[] {
  const kids = children(node)
  if (
    ts.isSourceFile(node) ||
    ts.isBlock(node) ||
    ts.isModuleBlock(node) ||
    ts.isCaseOrDefaultClause(node)
  ) {
    return kids.filter(c => !ts.isEmptyStatement(c))
  }
  if (ts.isClassLike(node)) return kids.filter(c => !ts.isSemicolonClassElement(c))
  return kids
}

function skipFormatParens(node: ts.Node): ts.Node {
  let cur = node
  for (;;) {
    if (ts.isParenthesizedTypeNode(cur)) cur = cur.type
    else if (ts.isParenthesizedExpression(cur)) cur = unwrapParentheses(cur)
    else return cur
  }
}

function sortRegexFlags(text: string): string {
  const slash = text.lastIndexOf('/')
  return `${text.slice(0, slash + 1)}${[...text.slice(slash + 1)].sort().join('')}`
}

const PROPERTY_NAME_PARENTS = new Set<ts.SyntaxKind>([
  ts.SyntaxKind.PropertyAssignment,
  ts.SyntaxKind.PropertySignature,
  ts.SyntaxKind.PropertyDeclaration,
  ts.SyntaxKind.MethodDeclaration,
  ts.SyntaxKind.MethodSignature,
  ts.SyntaxKind.GetAccessor,
  ts.SyntaxKind.SetAccessor,
  ts.SyntaxKind.EnumMember,
])

function isPropertyNameSlot(node: ts.Node): boolean {
  const parent = node.parent as (ts.Node & { name?: ts.Node }) | undefined
  return !!parent && PROPERTY_NAME_PARENTS.has(parent.kind) && parent.name === node
}

const isStringLike = (n: ts.Node): n is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral =>
  ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)

const isTemplateChunk = (n: ts.Node): n is ts.TemplateHead | ts.TemplateMiddle | ts.TemplateTail =>
  ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)

const kindName = (k: ts.SyntaxKind): string => ts.SyntaxKind[k]

/** Leaf / marker rules for one (parens-skipped) node pair: a mismatch, `null` (equal leaf), or `undefined` (recurse). */
function compareNodeHeader(b: ts.Node, h: ts.Node, at: string): string | null | undefined {
  if ((b.flags & ts.NodeFlags.OptionalChain) !== (h.flags & ts.NodeFlags.OptionalChain)) {
    return `${at}: optional-chain extent changed (parenthesization of ?. is semantic)`
  }
  if (ts.isExpressionStatement(b) && ts.isExpressionStatement(h)) {
    const bParen = ts.isParenthesizedExpression(b.expression)
    if (
      bParen !== ts.isParenthesizedExpression(h.expression) &&
      isStringLike(skipFormatParens(b.expression))
    ) {
      return `${at}: parenthesized string statement <-> directive prologue changed`
    }
  }
  const nameSwap =
    isPropertyNameSlot(b) &&
    isPropertyNameSlot(h) &&
    ((ts.isIdentifier(b) && ts.isStringLiteral(h)) || (ts.isStringLiteral(b) && ts.isIdentifier(h)))
  if (nameSwap) {
    return (b as ts.Identifier).text === (h as ts.Identifier).text
      ? null
      : `${at}: property name changed`
  }
  if (isStringLike(b) || isStringLike(h) || isTemplateChunk(b)) {
    if (b.kind !== h.kind)
      return `${at}: string literal kind changed (${kindName(b.kind)} -> ${kindName(h.kind)})`
    const bl = b as ts.LiteralLikeNode & { rawText?: string }
    const hl = h as ts.LiteralLikeNode & { rawText?: string }
    return bl.text === hl.text && bl.rawText === hl.rawText
      ? null
      : `${at}: string literal value changed`
  }
  if (b.kind !== h.kind)
    return `${at}: AST node kind changed (${kindName(b.kind)} -> ${kindName(h.kind)})`
  if (ts.isRegularExpressionLiteral(b)) {
    return sortRegexFlags(b.text) === sortRegexFlags((h as ts.RegularExpressionLiteral).text)
      ? null
      : `${at}: regex literal changed`
  }
  if (
    ts.isIdentifier(b) ||
    ts.isPrivateIdentifier(b) ||
    ts.isNumericLiteral(b) ||
    ts.isBigIntLiteral(b) ||
    ts.isJsxText(b)
  ) {
    const bt = b.text
    const ht = (h as typeof b).text
    return bt === ht ? null : `${at}: ${kindName(b.kind)} changed (${bt} -> ${ht})`
  }
  return compareMarkers(b, h, at)
}

/** Operators / modifiers that are node properties rather than child nodes. */
function compareMarkers(b: ts.Node, h: ts.Node, at: string): string | undefined {
  const same = (label: string, x: unknown, y: unknown): string | undefined =>
    x === y ? undefined : `${at}: ${label} changed`
  if (ts.isPrefixUnaryExpression(b) || ts.isPostfixUnaryExpression(b)) {
    return same('unary operator', b.operator, (h as typeof b).operator)
  }
  if (ts.isBinaryExpression(b)) {
    return same(
      'binary operator',
      b.operatorToken.kind,
      (h as ts.BinaryExpression).operatorToken.kind,
    )
  }
  if (ts.isVariableDeclarationList(b)) {
    const mask =
      ts.NodeFlags.Const | ts.NodeFlags.Let | ts.NodeFlags.Using | ts.NodeFlags.AwaitUsing
    return same('variable declaration kind (const/let/var)', b.flags & mask, h.flags & mask)
  }
  if (
    ts.isImportClause(b) ||
    ts.isImportSpecifier(b) ||
    ts.isExportDeclaration(b) ||
    ts.isExportSpecifier(b)
  ) {
    return same('type-only modifier', b.isTypeOnly, (h as typeof b).isTypeOnly)
  }
  if (ts.isExportAssignment(b)) {
    return same(
      'export assignment kind',
      Boolean(b.isExportEquals),
      Boolean((h as ts.ExportAssignment).isExportEquals),
    )
  }
  if (
    ts.isCallExpression(b) ||
    ts.isPropertyAccessExpression(b) ||
    ts.isElementAccessExpression(b)
  ) {
    return same(
      'optional chaining (?.)',
      b.questionDotToken?.kind,
      (h as typeof b).questionDotToken?.kind,
    )
  }
  if (ts.isYieldExpression(b)) {
    return same(
      'yield* modifier',
      b.asteriskToken?.kind,
      (h as ts.YieldExpression).asteriskToken?.kind,
    )
  }
  if (ts.isForOfStatement(b)) {
    return same(
      'for-await modifier',
      b.awaitModifier?.kind,
      (h as ts.ForOfStatement).awaitModifier?.kind,
    )
  }
  return undefined
}

function compareNodes(baseIn: ts.Node, headIn: ts.Node, headSf: ts.SourceFile): string | null {
  const b = skipFormatParens(baseIn)
  const h = skipFormatParens(headIn)
  const at = `line ${headSf.getLineAndCharacterOfPosition(h.getStart(headSf)).line + 1}`
  const header = compareNodeHeader(b, h, at)
  if (header !== undefined) return header
  const bk = formatChildren(b)
  const hk = formatChildren(h)
  if (bk.length !== hk.length) {
    return `${at}: AST child count changed in ${kindName(h.kind)} (${bk.length} -> ${hk.length})`
  }
  for (let i = 0; i < bk.length; i += 1) {
    const mismatch = compareNodes(bk[i]!, hk[i]!, headSf)
    if (mismatch) return mismatch
  }
  return null
}

const parseDiagnostics = (sf: ts.SourceFile): readonly ts.Diagnostic[] =>
  (sf as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? []

/** STRICT paren-tolerant AST identity of a formatter-only rewrite (see the header). Fails closed on any doubt. */
export function verifyFormatEquivalentTsAst(
  file: string,
  base: string,
  head: string,
): FormatAstResult {
  if (!TS_FILE_RE.test(file))
    return { ok: false, reason: 'only TypeScript files can be AST-verified' }
  const kind = file.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  const baseSf = ts.createSourceFile(file, base, ts.ScriptTarget.Latest, true, kind)
  const headSf = ts.createSourceFile(file, head, ts.ScriptTarget.Latest, true, kind)
  for (const [side, sf] of [
    ['base', baseSf],
    ['head', headSf],
  ] as const) {
    const n = parseDiagnostics(sf).length
    if (n > 0)
      return { ok: false, reason: `${side} file failed TypeScript parse (${n} diagnostic(s))` }
  }
  const mismatch = compareNodes(baseSf, headSf, headSf)
  return mismatch ? { ok: false, reason: mismatch } : { ok: true }
}
