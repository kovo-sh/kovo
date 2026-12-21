/**
 * Lexical binding primitives over a parsed TypeScript / JavaScript file (parser-only, no TypeChecker): which declaration
 * an identifier names, which parameter (or destructured option) an expression refers to, and what a file exports.
 * Shared by the scripts/static-invariants/ rules that follow values through parameters.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

/** A function whose parameters a value can be injected into. */
export type FunctionLike = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction
/** Parameter `index` of `fn`, or its destructured option / property `key`. */
export interface ParamRef {
  readonly fn: FunctionLike
  readonly index: number
  readonly key: string | null
}

const isFunctionLike = (n: ts.Node): n is FunctionLike =>
  ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n)
export const isFunctionLiteral = (n: ts.Node): n is ts.FunctionExpression | ts.ArrowFunction =>
  ts.isFunctionExpression(n) || ts.isArrowFunction(n)

function bindingNames(name: ts.BindingName, out: ts.Identifier[]): void {
  if (ts.isIdentifier(name)) out.push(name)
  else for (const el of name.elements) if (!ts.isOmittedExpression(el)) bindingNames(el.name, out)
}

function declaredIn(decls: readonly ts.VariableDeclaration[], text: string): ts.Identifier | null {
  for (const d of decls) {
    const ids: ts.Identifier[] = []
    bindingNames(d.name, ids)
    const hit = ids.find(id => id.text === text)
    if (hit) return hit
  }
  return null
}

function declaredInStatements(stmts: readonly ts.Statement[], text: string): ts.Node | null {
  for (const s of stmts) {
    if (ts.isVariableStatement(s)) {
      const hit = declaredIn(s.declarationList.declarations, text)
      if (hit) return hit
    } else if ((ts.isFunctionDeclaration(s) || ts.isClassDeclaration(s)) && s.name?.text === text)
      return s.name
  }
  return null
}

/** The binding identifier `id` refers to: the nearest enclosing declaration of its name (lexical walk). */
export function resolveBinding(id: ts.Identifier): ts.Node | null {
  for (let at: ts.Node | undefined = id.parent; at !== undefined; at = at.parent) {
    let hit: ts.Node | null = null
    if (ts.isFunctionLike(at)) {
      for (const p of at.parameters) {
        const ids: ts.Identifier[] = []
        bindingNames(p.name, ids)
        hit ??= ids.find(n => n.text === id.text) ?? null
      }
    } else if (
      ts.isBlock(at) ||
      ts.isSourceFile(at) ||
      ts.isModuleBlock(at) ||
      ts.isCaseClause(at)
    ) {
      hit = declaredInStatements(at.statements, id.text)
    } else if (
      (ts.isForStatement(at) || ts.isForOfStatement(at) || ts.isForInStatement(at)) &&
      at.initializer &&
      ts.isVariableDeclarationList(at.initializer)
    ) {
      hit = declaredIn(at.initializer.declarations, id.text)
    } else if (ts.isCatchClause(at) && at.variableDeclaration) {
      hit = declaredIn([at.variableDeclaration], id.text)
    }
    if (hit) return hit
  }
  return null
}

const hasExportModifier = (n: ts.Node): boolean =>
  ts.canHaveModifiers(n) &&
  (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)

/** Exported name -> local binding of `sf`'s own exports (`export` modifiers, local `export { a as b }`). */
export function localExports(sf: ts.SourceFile): Map<string, string> {
  const out = new Map<string, string>()
  for (const s of sf.statements) {
    if (ts.isFunctionDeclaration(s) && s.name && hasExportModifier(s))
      out.set(s.name.text, s.name.text)
    else if (ts.isVariableStatement(s) && hasExportModifier(s)) {
      for (const d of s.declarationList.declarations)
        if (ts.isIdentifier(d.name)) out.set(d.name.text, d.name.text)
    } else if (
      ts.isExportDeclaration(s) &&
      !s.moduleSpecifier &&
      s.exportClause &&
      ts.isNamedExports(s.exportClause)
    )
      for (const el of s.exportClause.elements)
        out.set(el.name.text, (el.propertyName ?? el.name).text)
  }
  return out
}

/** The parameter (or option of one) `e` refers to: `isAlive`, `{ isAlive }`, `o.isAlive`, `const a = o.a ?? b`. */
export function paramRef(e: ts.Expression, seen = new Set<ts.Node>()): ParamRef | null {
  const n = unwrapExpression(e)
  if (seen.has(n)) return null
  seen.add(n)
  if (ts.isBinaryExpression(n)) {
    const op = n.operatorToken.kind
    if (op !== ts.SyntaxKind.QuestionQuestionToken && op !== ts.SyntaxKind.BarBarToken) return null
    return paramRef(n.left, seen) ?? paramRef(n.right, seen)
  }
  if (ts.isPropertyAccessExpression(n)) {
    const base = paramRef(n.expression, seen)
    return base !== null && base.key === null ? { ...base, key: n.name.text } : null
  }
  if (!ts.isIdentifier(n)) return null
  const b = resolveBinding(n)
  const holder = b?.parent
  if (holder === undefined) return null
  if (ts.isParameter(holder) && holder.name === b && isFunctionLike(holder.parent))
    return { fn: holder.parent, index: holder.parent.parameters.indexOf(holder), key: null }
  if (ts.isBindingElement(holder) && holder.name === b) {
    const param = holder.parent.parent
    const key = holder.propertyName ?? holder.name
    if (!ts.isObjectBindingPattern(holder.parent) || !ts.isParameter(param)) return null
    if (!isFunctionLike(param.parent) || !(ts.isIdentifier(key) || ts.isStringLiteralLike(key)))
      return null
    return { fn: param.parent, index: param.parent.parameters.indexOf(param), key: key.text }
  }
  if (ts.isVariableDeclaration(holder) && holder.name === b && holder.initializer)
    return paramRef(holder.initializer, seen)
  return null
}

/** Top-level named functions `sf` exports, by exported name. */
export function exportedFns(sf: ts.SourceFile): Map<string, FunctionLike> {
  const locals = new Map<string, FunctionLike>()
  for (const s of sf.statements) {
    if (ts.isFunctionDeclaration(s) && s.name) locals.set(s.name.text, s)
    else if (ts.isVariableStatement(s))
      for (const d of s.declarationList.declarations) {
        const init = d.initializer && unwrapExpression(d.initializer)
        if (ts.isIdentifier(d.name) && init && isFunctionLiteral(init))
          locals.set(d.name.text, init)
      }
  }
  const out = new Map<string, FunctionLike>()
  for (const [as, name] of localExports(sf)) {
    const fn = locals.get(name)
    if (fn) out.set(as, fn)
  }
  return out
}
