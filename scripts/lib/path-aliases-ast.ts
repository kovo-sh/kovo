/**
 * Pure re-export shim detection and declaration AST fingerprinting for the move ledger
 * (split out of `path-aliases.ts`, which re-exports every public symbol here).
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import type TS from 'typescript-v6'

const require = createRequire(import.meta.url)
let loaded: typeof TS | undefined
/** The compiler, loaded on the first parse: most importers only read the move ledger and never parse a file. */
const compiler = (): typeof TS => (loaded ??= require('typescript-v6') as typeof TS)

export interface ReexportShimInspection {
  readonly ok: boolean
  /** Human-readable rejection reason (null when `ok`). */
  readonly reason: string | null
  /** Module specifiers re-exported by the shim (in source order). */
  readonly specifiers: readonly string[]
}

// ---- Pure re-export shim detection ----

function parseTs(filePath: string, text: string): TS.SourceFile {
  const ts = compiler()
  const kind = /\.tsx$/i.test(filePath) ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  return ts.createSourceFile(filePath, text, ts.ScriptTarget.Latest, true, kind)
}

function parseDiagnosticsOf(sf: TS.SourceFile): readonly TS.Diagnostic[] {
  return (sf as unknown as { parseDiagnostics?: readonly TS.Diagnostic[] }).parseDiagnostics ?? []
}

const rejectShim = (reason: string): ReexportShimInspection => ({
  ok: false,
  reason,
  specifiers: [],
})

/** Detailed pure re-export shim inspection of a file on disk (fail closed on any non-re-export content). */
export function inspectReexportShim(filePath: string): ReexportShimInspection {
  if (!existsSync(filePath)) return rejectShim('file does not exist')
  let text: string
  try {
    if (!statSync(filePath).isFile()) return rejectShim('not a regular file')
    text = readFileSync(filePath, 'utf8')
  } catch (err) {
    return rejectShim(`unreadable: ${(err as Error).message}`)
  }
  return inspectReexportShimSource(text, filePath)
}

/** The single pure re-export shim parser (also behind `ts-imports.ts` `reexportShimSpecifiers`). */
export function inspectReexportShimSource(
  text: string,
  filePath = 'module.ts',
): ReexportShimInspection {
  const ts = compiler()
  const sf = parseTs(filePath, text)
  const diags = parseDiagnosticsOf(sf)
  if (diags.length > 0) {
    return rejectShim(
      `syntax error: ${ts.flattenDiagnosticMessageText(diags[0]!.messageText, ' ')}`,
    )
  }
  const specifiers: string[] = []
  let inPrologue = true
  for (const stmt of sf.statements) {
    const line = sf.getLineAndCharacterOfPosition(stmt.getStart(sf)).line + 1
    if (inPrologue && ts.isExpressionStatement(stmt) && ts.isStringLiteral(stmt.expression))
      continue
    inPrologue = false
    if (!ts.isExportDeclaration(stmt)) {
      return rejectShim(`line ${line}: non-re-export statement (${ts.SyntaxKind[stmt.kind]})`)
    }
    if (!stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) {
      return rejectShim(
        `line ${line}: local export without a string-literal 'from' module specifier`,
      )
    }
    if (stmt.attributes)
      return rejectShim(`line ${line}: import attributes are not allowed in a shim`)
    specifiers.push(stmt.moduleSpecifier.text)
  }
  if (specifiers.length === 0) return rejectShim('no re-export statements (empty shim)')
  return { ok: true, reason: null, specifiers }
}

/** True only for an existing, cleanly-parsing file made solely of directive prologues + `export ... from '...'`. */
export function isPureReexportShim(filePath: string): boolean {
  return inspectReexportShim(filePath).ok
}

// ---- Declaration AST fingerprint ----

function declaredNamesOf(stmt: TS.Statement): string[] {
  const ts = compiler()
  const names: string[] = []
  const addBinding = (name: TS.BindingName): void => {
    if (ts.isIdentifier(name)) names.push(name.text)
    else for (const el of name.elements) if (ts.isBindingElement(el)) addBinding(el.name)
  }
  if (
    (ts.isFunctionDeclaration(stmt) ||
      ts.isClassDeclaration(stmt) ||
      ts.isInterfaceDeclaration(stmt) ||
      ts.isTypeAliasDeclaration(stmt) ||
      ts.isEnumDeclaration(stmt)) &&
    stmt.name
  ) {
    names.push(stmt.name.text)
  } else if (ts.isModuleDeclaration(stmt) && ts.isIdentifier(stmt.name)) {
    names.push(stmt.name.text)
  } else if (ts.isVariableStatement(stmt)) {
    for (const d of stmt.declarationList.declarations) addBinding(d.name)
  }
  return names
}

function isDynamicImportCall(node: TS.Node): node is TS.CallExpression {
  const ts = compiler()
  return ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword
}

/** Comment/whitespace/export-modifier/module-specifier-insensitive structural serialization. */
function serializeNode(node: TS.Node, out: string[]): void {
  const ts = compiler()
  if (node.kind === ts.SyntaxKind.ExportKeyword) return
  out.push(`(${ts.SyntaxKind[node.kind]}`)
  if (ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) {
    out.push(`:${node.text}`)
  } else if (ts.isLiteralExpression(node) || ts.isTemplateLiteralToken(node)) {
    out.push(`:${JSON.stringify(node.text)}`)
  } else if (ts.isVariableDeclarationList(node)) {
    out.push(`:flags=${node.flags & ts.NodeFlags.BlockScoped}`)
  } else if (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) {
    out.push(`:op=${ts.SyntaxKind[node.operator]}`)
  } else if (ts.isTypeOperatorNode(node)) {
    out.push(`:op=${ts.SyntaxKind[node.operator]}`)
  } else if (ts.isHeritageClause(node)) {
    out.push(`:tok=${ts.SyntaxKind[node.token]}`)
  } else if (ts.isMetaProperty(node)) {
    out.push(`:kw=${ts.SyntaxKind[node.keywordToken]}`)
  }
  if (isDynamicImportCall(node)) {
    // Module specifier strings change on a move; normalize them out of the fingerprint.
    out.push('(ImportCall')
    for (const arg of node.arguments) {
      if (ts.isStringLiteralLike(arg)) out.push('(ModuleSpecifier)')
      else serializeNode(arg, out)
    }
    out.push(')')
  } else {
    ts.forEachChild(node, child => serializeNode(child, out))
  }
  out.push(')')
}

/**
 * Deterministic SHA-256 over the normalized top-level declaration ASTs of `filePath` (imports and
 * `export ... from` / `export { ... }` lists excluded; comments, whitespace, `export` modifiers and module
 * specifier strings stripped; declaration order-insensitive). With `symbols`, only declarations binding
 * one of those names are included and a missing symbol throws (fail closed).
 */
export function computeDeclarationsAstFingerprint(
  filePath: string,
  symbols?: readonly string[],
): string {
  const ts = compiler()
  if (!existsSync(filePath)) throw new Error(`cannot fingerprint missing file ${filePath}`)
  const text = readFileSync(filePath, 'utf8')
  const sf = parseTs(filePath, text)
  const diags = parseDiagnosticsOf(sf)
  if (diags.length > 0) {
    throw new Error(
      `cannot fingerprint ${filePath}: syntax error (${ts.flattenDiagnosticMessageText(diags[0]!.messageText, ' ')})`,
    )
  }
  const wanted = symbols ? new Set(symbols) : null
  const found = new Set<string>()
  const parts: string[] = []
  for (const stmt of sf.statements) {
    if (
      ts.isImportDeclaration(stmt) ||
      ts.isImportEqualsDeclaration(stmt) ||
      ts.isExportDeclaration(stmt)
    )
      continue
    if (wanted) {
      const names = declaredNamesOf(stmt).filter(n => wanted.has(n))
      if (names.length === 0) continue
      for (const n of names) found.add(n)
    }
    const out: string[] = []
    serializeNode(stmt, out)
    parts.push(out.join(''))
  }
  if (wanted) {
    const missing = [...wanted].filter(s => !found.has(s)).sort()
    if (missing.length > 0)
      throw new Error(`cannot fingerprint ${filePath}: missing symbol(s) ${missing.join(', ')}`)
  }
  parts.sort()
  const hash = createHash('sha256')
  hash.update(`kovo-decl-fp-v1\n${wanted ? [...wanted].sort().join(',') : '*'}\n`)
  for (const p of parts) hash.update(`${p}\n`)
  return hash.digest('hex')
}
