/**
 * Residual Heuristic (Debt): thin TypeScript / JavaScript bridge onto the polyglot capability-guard assessor
 * (`syntax/capability-guard-facts.ts`) until C61 adds TS / JS to `SyntaxLang`. It lowers only the statement / expression
 * subset the entry-guard assessment reads (if, return, throw and expression statements; identifier, member, call,
 * literal, unary, binary, subscript and closure expressions) onto the C61 IR, everything else to `opaque`
 * (fail closed), then decides through the SAME assessor every polyglot guard uses. Retire it when the TS grammar lowers.
 *
 * Fact: a TS / JS handler whose FIRST statement is `if (!x.accessor) <deny exit>` where `accessor` is a `get` accessor
 * declared exactly once in the walked TS files whose body is one `return` of a single-literal membership call
 * (`this.perms.has('x')`); that literal is the opaque capability token. No accessor, role or permission NAME is read.
 */
import ts from 'typescript-v6'
import { getAccessorBodies } from './cam-guard-getters.ts'
import { LANG_BY_EXT } from './policy-model-extractor-helpers.ts'
import type { RepoSourceFile } from './data-access-obligations.ts'
import {
  entryGuardShape,
  entryAccessorRead,
  provesCapability,
  type HandlerCapabilityApplication,
} from '../syntax/capability-guard-facts.ts'
import type { Expr, Span, Stmt } from '../syntax/polyglot-ir.ts'

const never = (): boolean => false

/** Lowers one TS node subset onto the IR (`sf` gives line / column spans). */
function lowerer(sf: ts.SourceFile): { stmts: (ss: readonly ts.Statement[]) => Stmt[] } {
  const span = (n: ts.Node): Span => {
    const start = n.getStart(sf)
    const a = sf.getLineAndCharacterOfPosition(start)
    const b = sf.getLineAndCharacterOfPosition(n.end)
    return {
      startOffset: start,
      endOffset: n.end,
      startLine: a.line + 1,
      endLine: b.line + 1,
      startCol: a.character + 1,
      endCol: b.character + 1,
    }
  }
  const opaque = (n: ts.Node): Expr & Stmt => ({
    kind: 'opaque',
    grammarType: ts.SyntaxKind[n.kind],
    span: span(n),
  })
  const args = (as: readonly ts.Expression[]) =>
    as.map(a => ({ name: null, spread: ts.isSpreadElement(a), value: expr(a), span: span(a) }))
  const expr = (e: ts.Expression): Expr => {
    const s = span(e)
    if (ts.isParenthesizedExpression(e) || ts.isNonNullExpression(e) || ts.isAwaitExpression(e))
      return expr(e.expression)
    if (ts.isIdentifier(e)) return { kind: 'ident', name: e.text, span: s }
    if (e.kind === ts.SyntaxKind.ThisKeyword) return { kind: 'ident', name: 'this', span: s }
    if (ts.isPropertyAccessExpression(e))
      return { kind: 'member', object: expr(e.expression), property: e.name.text, span: s }
    if (ts.isElementAccessExpression(e))
      return {
        kind: 'index',
        object: expr(e.expression),
        index: expr(e.argumentExpression),
        span: s,
      }
    if (ts.isCallExpression(e))
      return { kind: 'call', callee: expr(e.expression), args: args(e.arguments), span: s }
    if (ts.isNewExpression(e))
      return {
        kind: 'new',
        typeText: e.expression.getText(sf),
        args: args(e.arguments ?? []),
        span: s,
      }
    if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e))
      return { kind: 'string', value: e.text, span: s }
    if (ts.isTemplateExpression(e)) return { kind: 'template', parts: [], span: s }
    if (ts.isNumericLiteral(e)) return { kind: 'number', raw: e.text, span: s }
    if (e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword)
      return { kind: 'bool', value: e.kind === ts.SyntaxKind.TrueKeyword, span: s }
    if (e.kind === ts.SyntaxKind.NullKeyword) return { kind: 'null', span: s }
    if (ts.isPrefixUnaryExpression(e))
      return {
        kind: 'unary',
        op: ts.tokenToString(e.operator) ?? '?',
        operand: expr(e.operand),
        span: s,
      }
    if (ts.isBinaryExpression(e))
      return {
        kind: 'binary',
        op: e.operatorToken.getText(sf),
        left: expr(e.left),
        right: expr(e.right),
        span: s,
      }
    if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) {
      const body = ts.isBlock(e.body)
        ? stmts(e.body.statements)
        : [{ kind: 'return' as const, value: expr(e.body), span: s }]
      return { kind: 'func', params: [], body, span: s }
    }
    return opaque(e)
  }
  const stmt = (st: ts.Statement): Stmt[] => {
    const s = span(st)
    if (ts.isBlock(st)) return stmts(st.statements)
    if (ts.isIfStatement(st)) {
      const otherwise = st.elseStatement ? stmt(st.elseStatement) : []
      return [
        { kind: 'if', test: expr(st.expression), then: stmt(st.thenStatement), otherwise, span: s },
      ]
    }
    if (ts.isReturnStatement(st))
      return [{ kind: 'return', value: st.expression ? expr(st.expression) : null, span: s }]
    if (ts.isThrowStatement(st)) return [{ kind: 'throw', value: expr(st.expression), span: s }]
    if (ts.isExpressionStatement(st)) return [{ kind: 'expr', expr: expr(st.expression), span: s }]
    return [opaque(st)]
  }
  const stmts = (ss: readonly ts.Statement[]): Stmt[] => ss.flatMap(stmt)
  return { stmts }
}

/** Handler-unit shape the adapter reads (`Unit`, structurally). */
export interface TsCapabilityUnit {
  readonly name: string
  readonly file: string
  readonly start: number
}

/** Entry-guard capability facts of TS / JS handler units (one parse per file; accessor index built lazily once). */
export function tsEntryCapabilityApplications<U extends TsCapabilityUnit>(
  units: readonly U[],
  files: readonly RepoSourceFile[],
): Map<U, HandlerCapabilityApplication> {
  const out = new Map<U, HandlerCapabilityApplication>()
  const tsFiles = files.filter(f => LANG_BY_EXT[f.ext] === 'typescript')
  const byRel = new Map(tsFiles.map(f => [f.rel, f]))
  const parsed = new Map<string, ts.SourceFile>()
  const parse = (f: RepoSourceFile): ts.SourceFile => {
    const hit =
      parsed.get(f.rel) ?? ts.createSourceFile(f.rel, f.text, ts.ScriptTarget.Latest, true)
    parsed.set(f.rel, hit)
    return hit
  }
  let accessors: Map<string, Stmt[][]> | undefined
  const accessorBody = (name: string): readonly Stmt[] | null => {
    if (accessors === undefined) {
      accessors = new Map()
      for (const f of tsFiles) {
        if (!f.text.includes('get ')) continue
        const sf = parse(f)
        for (const [k, bodies] of getAccessorBodies(sf))
          accessors.set(k, [
            ...(accessors.get(k) ?? []),
            ...bodies.map(b => lowerer(sf).stmts(b.statements)),
          ])
      }
    }
    const hits = accessors.get(name) ?? []
    return hits.length === 1 ? hits[0]! : null
  }
  for (const u of units) {
    const f = byRel.get(u.file)
    if (f === undefined) continue
    const sf = parse(f)
    let body: ts.Block | undefined
    const visit = (n: ts.Node): void => {
      if (body !== undefined) return
      if (ts.isFunctionLike(n) && 'body' in n && n.body !== undefined && ts.isBlock(n.body)) {
        const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
        if (line === u.start && n.name !== undefined && n.name.getText(sf) === u.name) body = n.body
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
    const first = body?.statements[0]
    if (first === undefined || !ts.isIfStatement(first)) continue
    const lowered = lowerer(sf).stmts([first])
    const accessor = entryAccessorRead(lowered)
    if (accessor === null) continue
    const a = entryGuardShape(lowered, accessorBody(accessor), never)
    if (a.token === null || !provesCapability(a.shape)) continue
    const line = sf.getLineAndCharacterOfPosition(first.getStart(sf)).line + 1
    out.set(u, {
      handler: u.name,
      cls: null,
      fact: {
        kind: 'single_deny_exit_capability',
        guard: accessor,
        token: a.token,
        file: u.file,
        line,
      },
    })
  }
  return out
}
