/**
 * Turn-0 symbol outline for worker briefs (dispatch speedup).
 *
 * `outlineTopLevelSymbols` lists one line per top-level declaration of a leased source file with its exact 1-based
 * line range (`L12-L48 export function foo(a, b)`), from a parser-only AST (`ts.createSourceFile`, no program, no
 * typechecker), so a worker jumps straight to `sed -n 12,48p` instead of a `rg`/`cat` exploration loop. Exported
 * declarations are always listed; non-exported ones only when they declare a function, class, type or enum.
 * Rendering, and the verification command beside it, are turn0-outline-text.mts.
 */
import ts from 'typescript-v6'
import type { OutlineEntry } from './turn0-outline-text.mts'

function modifierPrefix(node: ts.Node): string {
  const mods = ts.canHaveModifiers(node) ? (ts.getModifiers(node) ?? []) : []
  const words: string[] = []
  for (const m of mods) {
    if (m.kind === ts.SyntaxKind.ExportKeyword) words.push('export')
    else if (m.kind === ts.SyntaxKind.DefaultKeyword) words.push('default')
    else if (m.kind === ts.SyntaxKind.DeclareKeyword) words.push('declare')
    else if (m.kind === ts.SyntaxKind.AsyncKeyword) words.push('async')
    else if (m.kind === ts.SyntaxKind.AbstractKeyword) words.push('abstract')
  }
  return words.length ? `${words.join(' ')} ` : ''
}

const isExported = (node: ts.Node): boolean =>
  (ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined)?.some(
    m => m.kind === ts.SyntaxKind.ExportKeyword,
  ) ?? false

/** Parameter names only (`{…}` / `[…]` for destructured ones), so each outline stays one short line. */
function paramList(params: ts.NodeArray<ts.ParameterDeclaration>): string {
  return params
    .map(p => {
      const name = ts.isIdentifier(p.name)
        ? p.name.text
        : ts.isObjectBindingPattern(p.name)
          ? '{…}'
          : '[…]'
      return `${p.dotDotDotToken ? '...' : ''}${name}`
    })
    .join(', ')
}

function collapse(text: string): string {
  return text.replace(/\s+/g, ' ').trim()
}

function signatureOf(stmt: ts.Statement, sf: ts.SourceFile): string | null {
  const prefix = modifierPrefix(stmt)
  const exported = isExported(stmt)
  if (ts.isFunctionDeclaration(stmt)) {
    const name = stmt.name ? ` ${stmt.name.text}` : ''
    return `${prefix}function${stmt.asteriskToken ? '*' : ''}${name}(${paramList(stmt.parameters)})`
  }
  if (ts.isClassDeclaration(stmt)) return `${prefix}class${stmt.name ? ` ${stmt.name.text}` : ''}`
  if (ts.isInterfaceDeclaration(stmt)) return `${prefix}interface ${stmt.name.text}`
  if (ts.isTypeAliasDeclaration(stmt)) return `${prefix}type ${stmt.name.text}`
  if (ts.isEnumDeclaration(stmt)) return `${prefix}enum ${stmt.name.text}`
  if (ts.isModuleDeclaration(stmt)) return exported ? `${prefix}namespace ${stmt.name.text}` : null
  if (ts.isVariableStatement(stmt)) {
    const keyword =
      stmt.declarationList.flags & ts.NodeFlags.Const
        ? 'const'
        : stmt.declarationList.flags & ts.NodeFlags.Let
          ? 'let'
          : 'var'
    const decls = stmt.declarationList.declarations
    const callable = decls.length === 1 ? decls[0]!.initializer : undefined
    const fn =
      callable && (ts.isArrowFunction(callable) || ts.isFunctionExpression(callable))
        ? callable
        : null
    if (!exported && !fn) return null
    const names = decls.map(d =>
      ts.isIdentifier(d.name) ? d.name.text : collapse(d.name.getText(sf)),
    )
    const tail = fn ? ` = ${modifierPrefix(fn)}(${paramList(fn.parameters)}) =>` : ''
    return `${prefix}${keyword} ${names.join(', ')}${tail}`
  }
  if (ts.isExportDeclaration(stmt) || ts.isExportAssignment(stmt)) {
    return ts.isExportAssignment(stmt)
      ? 'export default'
      : collapse(stmt.getText(sf)).replace(/;$/, '')
  }
  return null
}

/** One entry per top-level declaration worth navigating to, in source order, with 1-based inclusive line ranges. */
export function outlineTopLevelSymbols(text: string, fileRel: string): OutlineEntry[] {
  const sf = ts.createSourceFile(fileRel, text, ts.ScriptTarget.Latest, true)
  const entries: OutlineEntry[] = []
  for (const stmt of sf.statements) {
    const signature = signatureOf(stmt, sf)
    if (signature === null) continue
    const startLine = sf.getLineAndCharacterOfPosition(stmt.getStart(sf)).line + 1
    const endLine = sf.getLineAndCharacterOfPosition(stmt.getEnd()).line + 1
    entries.push({ startLine, endLine, signature })
  }
  return entries
}
