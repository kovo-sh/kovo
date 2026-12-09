/**
 * `'use server'` Server Action declarations of ONE JS/TS source (syntax-only `ts.createSourceFile`): the exports of a
 * file-level `'use server'` module plus every inline `'use server'` function body, with 1-based lines. This is the
 * React directive contract itself (the host's Next-Action wire codec input), not a route extractor.
 */
import ts from 'typescript'
import type { RouteIRTruncation } from './route-ir/types.ts'
import { DEFAULT_ROUTE_IR_BUDGET, walkRouteIRFiles } from './route-ir/walker.ts'

export interface ServerActionDeclaration {
  readonly name: string
  readonly line: number
}

function scriptKind(path: string): ts.ScriptKind {
  if (/\.tsx$/.test(path)) return ts.ScriptKind.TSX
  if (/\.[mc]?ts$/.test(path)) return ts.ScriptKind.TS
  return /\.jsx$/.test(path) ? ts.ScriptKind.JSX : ts.ScriptKind.JS
}

/** The statement prologue (leading string-literal expression statements) carries `directive`. */
function hasDirective(stmts: ts.NodeArray<ts.Statement>, directive: string): boolean {
  for (const st of stmts) {
    if (!ts.isExpressionStatement(st) || !ts.isStringLiteral(st.expression)) return false
    if (st.expression.text === directive) return true
  }
  return false
}

const hasModifier = (n: ts.Node, kind: ts.SyntaxKind): boolean =>
  ts.canHaveModifiers(n) && (ts.getModifiers(n) ?? []).some(m => m.kind === kind)

/** Exported binding names (+ declaring node) of a module's top-level statements. */
function exportedBindings(sf: ts.SourceFile): Array<{ name: string; node: ts.Node }> {
  const out: Array<{ name: string; node: ts.Node }> = []
  for (const st of sf.statements) {
    const isExport = hasModifier(st, ts.SyntaxKind.ExportKeyword)
    const isDefault = hasModifier(st, ts.SyntaxKind.DefaultKeyword)
    if (ts.isFunctionDeclaration(st) && isExport) {
      out.push({ name: isDefault ? 'default' : (st.name?.text ?? 'default'), node: st })
    } else if (ts.isVariableStatement(st) && isExport) {
      for (const d of st.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && d.initializer) out.push({ name: d.name.text, node: d })
      }
    } else if (ts.isExportAssignment(st)) {
      out.push({ name: 'default', node: st })
    } else if (
      ts.isExportDeclaration(st) &&
      !st.moduleSpecifier &&
      st.exportClause &&
      ts.isNamedExports(st.exportClause)
    ) {
      for (const el of st.exportClause.elements) out.push({ name: el.name.text, node: el })
    }
  }
  return out
}

/** Binding name of an inline function: its own name, the variable it initializes (through call wrappers), or `default`. */
function functionName(n: ts.FunctionLikeDeclaration, line: number): string {
  if (n.name && (ts.isIdentifier(n.name) || ts.isStringLiteral(n.name))) return n.name.text
  let p: ts.Node = n.parent
  while (ts.isCallExpression(p) || ts.isParenthesizedExpression(p) || ts.isAsExpression(p))
    p = p.parent
  if (ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) return p.name.text
  if (ts.isExportAssignment(p) || hasModifier(n, ts.SyntaxKind.DefaultKeyword)) return 'default'
  return `anon@L${line}`
}

/** Server Action declarations of one source (TypeScript's tolerant parser recovers from syntax errors; never throws). */
export function extractServerActionDeclarations(
  path: string,
  content: string,
): ServerActionDeclaration[] {
  const sf = ts.createSourceFile(path, content, ts.ScriptTarget.Latest, true, scriptKind(path))
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const out: ServerActionDeclaration[] = []
  if (hasDirective(sf.statements, 'use server')) {
    for (const ex of exportedBindings(sf)) out.push({ name: ex.name, line: lineOf(ex.node) })
  }
  const visit = (n: ts.Node): void => {
    const fnLike =
      ts.isFunctionDeclaration(n) ||
      ts.isFunctionExpression(n) ||
      ts.isArrowFunction(n) ||
      ts.isMethodDeclaration(n)
    if (fnLike && n.body && ts.isBlock(n.body) && hasDirective(n.body.statements, 'use server')) {
      out.push({ name: functionName(n, lineOf(n)), line: lineOf(n) })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** One `'use server'` declaration of a repo source (repo-relative POSIX `file`). */
export interface RepoServerActionDeclaration extends ServerActionDeclaration {
  readonly file: string
}

/**
 * Every `'use server'` declaration of the deployed source set (the route-IR walker: gitignore-aware, budgeted,
 * symlinks never followed). Walk ceilings are returned as structured truncation telemetry, never dropped silently.
 */
export function extractRepoServerActionDeclarations(input: {
  readonly root: string
  readonly allowedRelRoots: readonly string[] | null
  readonly signal: AbortSignal
}): {
  readonly declarations: RepoServerActionDeclaration[]
  readonly truncated: readonly RouteIRTruncation[]
} {
  const walk = walkRouteIRFiles(
    input.root,
    'source',
    DEFAULT_ROUTE_IR_BUDGET,
    input.signal,
    input.allowedRelRoots,
  )
  const declarations: RepoServerActionDeclaration[] = []
  for (const f of walk.files) {
    if (!f.content.includes('use server')) continue
    for (const d of extractServerActionDeclarations(f.path, f.content))
      declarations.push({ ...d, file: f.path })
  }
  return { declarations, truncated: walk.truncated }
}
