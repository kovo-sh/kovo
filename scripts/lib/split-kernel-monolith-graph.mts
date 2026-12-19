/**
 * Source model + reference graph for `scripts/split-kernel-monolith.mts` (C63-SPLIT-SPEED-A-AST-CODEMOD).
 *
 * Parses a TypeScript monolith into movable top-level declaration units (overloads / merged
 * declarations share one unit), resolves every identifier inside each unit with a single-file
 * `noLib` / `noResolve` checker (exact scoping: shadowed locals never create edges), and orders the
 * Tarjan SCC condensation dependencies-first with source-order tie breaks. Anything the codemod
 * cannot move verbatim throws `SplitError` (fail closed).
 */
import { dirname } from 'node:path'
import ts from 'typescript-v6'

export class SplitError extends Error {}

export interface ImportBinding {
  readonly local: string
  readonly kind: 'default' | 'namespace' | 'named'
  /** Specifier text without a `type` modifier (`a`, `a as b`). */
  readonly nameText: string
  /** Exported name in the source module (`default` for default imports). */
  readonly importedName: string
  readonly typeOnly: boolean
  readonly model: ImportModel
}

export interface ImportModel {
  readonly spec: string
  readonly clauseTypeOnly: boolean
  readonly attributes: string
  readonly bindings: ImportBinding[]
}

export interface StmtSlice {
  readonly index: number
  readonly stmt: ts.Statement
  readonly start: number
  readonly text: string
  readonly blankBefore: boolean
  readonly exported: boolean
}

export interface Unit {
  readonly id: number
  readonly slices: StmtSlice[]
  readonly names: string[]
  typeOnly: boolean
  needsExport: boolean
  bucket: number
}

/** One shim re-export: `exported` is the public name, `local` the name inside `target`. */
interface ShimExport {
  readonly local: string
  readonly exported: string
  readonly typeOnly: boolean
  readonly target: { readonly unit: Unit } | { readonly binding: ImportBinding }
}

export interface SourceModel {
  readonly sf: ts.SourceFile
  readonly header: string
  readonly imports: ImportModel[]
  readonly units: Unit[]
  readonly shimExports: ShimExport[]
  readonly passthrough: string[]
}

// ---------------------------------------------------------------------------------------------
// Source model
// ---------------------------------------------------------------------------------------------

function hasModifier(stmt: ts.Statement, kind: ts.SyntaxKind): boolean {
  return ts.canHaveModifiers(stmt) && (ts.getModifiers(stmt) ?? []).some(m => m.kind === kind)
}

function bindingNames(name: ts.BindingName, out: string[]): void {
  if (ts.isIdentifier(name)) out.push(name.text)
  else for (const el of name.elements) if (ts.isBindingElement(el)) bindingNames(el.name, out)
}

function isTypeOnlyModuleBody(body: ts.ModuleBody | undefined): boolean {
  if (body === undefined) return false
  if (ts.isModuleDeclaration(body)) return isTypeOnlyModuleBody(body.body)
  if (!ts.isModuleBlock(body)) return false
  return body.statements.every(
    s =>
      ts.isInterfaceDeclaration(s) ||
      ts.isTypeAliasDeclaration(s) ||
      (ts.isModuleDeclaration(s) && isTypeOnlyModuleBody(s.body)),
  )
}

/** Declared names + type-only flag of a movable declaration statement; null when not movable. */
function declarationInfo(stmt: ts.Statement): { names: string[]; typeOnly: boolean } | null {
  if (ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt)) {
    return { names: [stmt.name.text], typeOnly: true }
  }
  if (ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) {
    return stmt.name ? { names: [stmt.name.text], typeOnly: false } : null
  }
  if (ts.isEnumDeclaration(stmt)) return { names: [stmt.name.text], typeOnly: false }
  if (ts.isModuleDeclaration(stmt)) {
    if (!ts.isIdentifier(stmt.name) || (stmt.flags & ts.NodeFlags.GlobalAugmentation) !== 0)
      return null
    return { names: [stmt.name.text], typeOnly: isTypeOnlyModuleBody(stmt.body) }
  }
  if (ts.isVariableStatement(stmt)) {
    const names: string[] = []
    for (const d of stmt.declarationList.declarations) bindingNames(d.name, names)
    return { names, typeOnly: false }
  }
  return null
}

function lineOf(sf: ts.SourceFile, node: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
}

function parseImport(stmt: ts.ImportDeclaration, sf: ts.SourceFile): ImportModel {
  const clause = stmt.importClause
  if (!clause)
    throw new SplitError(
      `line ${lineOf(sf, stmt)}: side-effect import cannot be split (module-init effect)`,
    )
  const spec = (stmt.moduleSpecifier as ts.StringLiteral).text
  const clauseTypeOnly = clause.isTypeOnly
  const attributes = stmt.attributes ? ` ${stmt.attributes.getText(sf)}` : ''
  const model: ImportModel = { spec, clauseTypeOnly, attributes, bindings: [] }
  const push = (b: Omit<ImportBinding, 'model'>): void => {
    model.bindings.push({ ...b, model })
  }
  if (clause.name) {
    const local = clause.name.text
    push({
      local,
      kind: 'default',
      nameText: local,
      importedName: 'default',
      typeOnly: clauseTypeOnly,
    })
  }
  const nb = clause.namedBindings
  if (nb && ts.isNamespaceImport(nb)) {
    const local = nb.name.text
    push({ local, kind: 'namespace', nameText: local, importedName: '*', typeOnly: clauseTypeOnly })
  } else if (nb) {
    for (const el of nb.elements) {
      const local = el.name.text
      const importedName = el.propertyName ? el.propertyName.getText(sf) : local
      const nameText = el.propertyName ? `${importedName} as ${local}` : local
      push({
        local,
        kind: 'named',
        nameText,
        importedName,
        typeOnly: clauseTypeOnly || el.isTypeOnly,
      })
    }
  }
  return model
}

function trailingEnd(text: string, pos: number): number {
  let end = pos
  for (const r of ts.getTrailingCommentRanges(text, pos) ?? []) end = r.end
  return end
}

export function buildSourceModel(fileName: string, text: string): SourceModel {
  const sf = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const diags =
    (sf as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? []
  if (diags.length > 0)
    throw new SplitError(`${fileName}: TypeScript parse failed (${diags.length} diagnostic(s))`)
  const imports: ImportModel[] = []
  const units: Unit[] = []
  const unitByName = new Map<string, Unit>()
  const localExports: Array<{ local: string; exported: string; typeOnly: boolean; line: number }> =
    []
  const passthrough: string[] = []
  const first = sf.statements[0]
  const header =
    first && (ts.isImportDeclaration(first) || ts.isExportDeclaration(first))
      ? text.slice(0, first.getStart(sf)).trim()
      : ''
  let prevEnd = 0
  sf.statements.forEach((stmt, index) => {
    const end = trailingEnd(text, stmt.end)
    let start = prevEnd
    while (start < stmt.getStart(sf) && /\s/.test(text[start]!)) start++
    const blankBefore = (text.slice(prevEnd, start).match(/\n/g)?.length ?? 0) >= 2
    const isLast = index === sf.statements.length - 1
    const sliceEnd = isLast ? text.trimEnd().length : end
    prevEnd = end
    const line = lineOf(sf, stmt)
    if (ts.isImportDeclaration(stmt)) return void imports.push(parseImport(stmt, sf))
    if (ts.isImportEqualsDeclaration(stmt)) {
      throw new SplitError(`line ${line}: 'import x = ...' cannot be split verbatim`)
    }
    if (ts.isExportDeclaration(stmt)) {
      if (stmt.moduleSpecifier) return void passthrough.push(stmt.getText(sf))
      const clause = stmt.exportClause
      if (!clause || !ts.isNamedExports(clause))
        throw new SplitError(`line ${line}: unsupported export form`)
      for (const el of clause.elements) {
        const local = el.propertyName ? el.propertyName.getText(sf) : el.name.text
        localExports.push({
          local,
          exported: el.name.text,
          typeOnly: stmt.isTypeOnly || el.isTypeOnly,
          line,
        })
      }
      return
    }
    if (ts.isExportAssignment(stmt) || hasModifier(stmt, ts.SyntaxKind.DefaultKeyword)) {
      throw new SplitError(
        `line ${line}: 'export default' / 'export =' cannot be split into a named shim`,
      )
    }
    if (ts.isEmptyStatement(stmt)) return
    const info = declarationInfo(stmt)
    if (!info) {
      const kind = ts.SyntaxKind[stmt.kind]
      throw new SplitError(
        `line ${line}: top-level ${kind} is not a movable declaration (fail-closed)`,
      )
    }
    const exported = hasModifier(stmt, ts.SyntaxKind.ExportKeyword)
    const slice: StmtSlice = {
      index,
      stmt,
      start,
      text: text.slice(start, sliceEnd),
      blankBefore,
      exported,
    }
    const owners = [...new Set(info.names.map(n => unitByName.get(n)).filter(u => u !== undefined))]
    const unit: Unit = owners[0] ?? {
      ...{
        id: units.length,
        slices: [],
        names: [],
        typeOnly: true,
        needsExport: false,
        bucket: -1,
      },
    }
    if (owners.length === 0) units.push(unit)
    for (const other of owners.slice(1)) {
      unit.slices.push(...other.slices)
      unit.names.push(...other.names)
      unit.typeOnly &&= other.typeOnly
      units.splice(units.indexOf(other), 1)
    }
    unit.slices.push(slice)
    unit.slices.sort((a, b) => a.index - b.index)
    for (const n of info.names) if (!unit.names.includes(n)) unit.names.push(n)
    unit.typeOnly &&= info.typeOnly
    for (const n of unit.names) unitByName.set(n, unit)
  })
  units.forEach((u, i) => ((u as { id: number }).id = i))

  const shimExports: ShimExport[] = []
  for (const u of units) {
    if (!u.slices.some(s => s.exported)) continue
    u.needsExport = true
    for (const n of u.names)
      shimExports.push({ local: n, exported: n, typeOnly: u.typeOnly, target: { unit: u } })
  }
  const bindingByLocal = new Map(imports.flatMap(m => m.bindings.map(b => [b.local, b] as const)))
  for (const le of localExports) {
    const unit = unitByName.get(le.local)
    const binding = bindingByLocal.get(le.local)
    if (unit) {
      unit.needsExport = true
      const typeOnly = le.typeOnly || unit.typeOnly
      shimExports.push({ local: le.local, exported: le.exported, typeOnly, target: { unit } })
    } else if (binding) {
      const typeOnly = le.typeOnly || binding.typeOnly
      shimExports.push({ local: le.local, exported: le.exported, typeOnly, target: { binding } })
    } else {
      throw new SplitError(`line ${le.line}: export list names unknown binding '${le.local}'`)
    }
  }
  return { sf, header, imports, units, shimExports, passthrough }
}

// ---------------------------------------------------------------------------------------------
// Reference graph (single-file checker: exact scoping, no lib / module resolution)
// ---------------------------------------------------------------------------------------------

export interface ReferenceGraph {
  /** from unit id -> to unit id -> referenced names. */
  readonly edges: Map<number, Map<number, Set<string>>>
  /** unit id -> import bindings it references. */
  readonly usedImports: Map<number, Set<ImportBinding>>
}

export function buildReferenceGraph(model: SourceModel, absFile: string): ReferenceGraph {
  const { sf, units, imports } = model
  const owner = new Map<ts.Node, Unit | ImportBinding>()
  const candidates = new Set<string>()
  for (const u of units) {
    for (const n of u.names) candidates.add(n)
    for (const { stmt } of u.slices) {
      if (!ts.isVariableStatement(stmt)) owner.set(stmt, u)
      else {
        const mark = (n: ts.Node): void => {
          if (ts.isVariableDeclaration(n) || ts.isBindingElement(n)) owner.set(n, u)
          if (!ts.isVariableDeclaration(n) || !ts.isIdentifier(n.name)) ts.forEachChild(n, mark)
        }
        for (const d of stmt.declarationList.declarations) mark(d)
      }
    }
  }
  const byLocal = new Map(imports.flatMap(m => m.bindings.map(b => [b.local, b] as const)))
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !stmt.importClause) continue
    const clause = stmt.importClause
    if (clause.name) owner.set(clause, byLocal.get(clause.name.text)!)
    const nb = clause.namedBindings
    if (nb && ts.isNamespaceImport(nb)) owner.set(nb, byLocal.get(nb.name.text)!)
    else if (nb) for (const el of nb.elements) owner.set(el, byLocal.get(el.name.text)!)
  }
  for (const b of byLocal.keys()) candidates.add(b)

  const options: ts.CompilerOptions = {
    ...{ noLib: true, noResolve: true, types: [], noEmit: true, allowImportingTsExtensions: true },
    ...{ target: ts.ScriptTarget.Latest, module: ts.ModuleKind.ESNext },
  }
  const host: ts.CompilerHost = {
    getSourceFile: name => (name === absFile ? sf : undefined),
    getDefaultLibFileName: () => 'lib.d.ts',
    writeFile: () => undefined,
    getCurrentDirectory: () => dirname(absFile),
    getCanonicalFileName: f => f,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n',
    fileExists: name => name === absFile,
    readFile: () => undefined,
  }
  const checker = ts.createProgram({ rootNames: [absFile], options, host }).getTypeChecker()

  const edges = new Map<number, Map<number, Set<string>>>()
  const usedImports = new Map<number, Set<ImportBinding>>()
  for (const u of units) {
    const out = new Map<number, Set<string>>()
    const used = new Set<ImportBinding>()
    const visit = (n: ts.Node): void => {
      if (ts.isIdentifier(n) && candidates.has(n.text)) {
        const parent = n.parent
        const sym =
          ts.isShorthandPropertyAssignment(parent) && parent.name === n
            ? checker.getShorthandAssignmentValueSymbol(parent)
            : checker.getSymbolAtLocation(n)
        for (const decl of sym?.declarations ?? []) {
          const target = owner.get(decl)
          if (target === undefined || target === u) continue
          if ('slices' in target) {
            const names = out.get(target.id) ?? new Set<string>()
            names.add(n.text)
            out.set(target.id, names)
          } else used.add(target)
        }
      }
      ts.forEachChild(n, visit)
    }
    for (const { stmt } of u.slices) visit(stmt)
    edges.set(u.id, out)
    usedImports.set(u.id, used)
  }
  return { edges, usedImports }
}

/** Relative `import()` / `import('…')` types / `import.meta` break verbatim moves across directories. */
export function assertRelocatable(model: SourceModel): void {
  const { sf } = model
  const visit = (n: ts.Node): void => {
    const isRelLit = (e: ts.Node | undefined): boolean =>
      e !== undefined && ts.isStringLiteralLike(e) && e.text.startsWith('.')
    const dynamic =
      ts.isCallExpression(n) &&
      n.expression.kind === ts.SyntaxKind.ImportKeyword &&
      isRelLit(n.arguments[0])
    const typeImport =
      ts.isImportTypeNode(n) && ts.isLiteralTypeNode(n.argument) && isRelLit(n.argument.literal)
    const meta = ts.isMetaProperty(n) && n.keywordToken === ts.SyntaxKind.ImportKeyword
    if (dynamic || typeImport || meta) {
      throw new SplitError(
        `line ${lineOf(sf, n)}: location-relative module reference cannot move to another directory verbatim`,
      )
    }
    ts.forEachChild(n, visit)
  }
  for (const u of model.units) for (const { stmt } of u.slices) visit(stmt)
}

// ---------------------------------------------------------------------------------------------
// SCCs, topological order, packing
// ---------------------------------------------------------------------------------------------

export function tarjan(units: readonly Unit[], edges: ReferenceGraph['edges']): Unit[][] {
  const index = new Map<number, number>()
  const low = new Map<number, number>()
  const onStack = new Set<number>()
  const stack: number[] = []
  const sccs: Unit[][] = []
  let counter = 0
  const strong = (v: number): void => {
    index.set(v, counter)
    low.set(v, counter++)
    stack.push(v)
    onStack.add(v)
    for (const w of [...edges.get(v)!.keys()].sort((a, b) => a - b)) {
      if (!index.has(w)) {
        strong(w)
        low.set(v, Math.min(low.get(v)!, low.get(w)!))
      } else if (onStack.has(w)) low.set(v, Math.min(low.get(v)!, index.get(w)!))
    }
    if (low.get(v) !== index.get(v)) return
    const scc: Unit[] = []
    for (let w = stack.pop()!; ; w = stack.pop()!) {
      onStack.delete(w)
      scc.push(units[w]!)
      if (w === v) break
    }
    sccs.push(scc.sort((a, b) => a.id - b.id))
  }
  for (const u of units) if (!index.has(u.id)) strong(u.id)
  return sccs
}

/** Kahn order over the SCC DAG: dependencies first, ties broken by earliest source position. */
export function topoOrder(sccs: Unit[][], edges: ReferenceGraph['edges']): Unit[][] {
  const sccOf = new Map<number, number>()
  sccs.forEach((scc, i) => scc.forEach(u => sccOf.set(u.id, i)))
  const pending = sccs.map(() => new Set<number>())
  const dependents = sccs.map(() => new Set<number>())
  sccs.forEach((scc, i) => {
    for (const u of scc) {
      for (const to of edges.get(u.id)!.keys()) {
        const j = sccOf.get(to)!
        if (j === i) continue
        pending[i]!.add(j)
        dependents[j]!.add(i)
      }
    }
  })
  const key = (i: number): number => sccs[i]![0]!.id
  const ready = sccs.map((_, i) => i).filter(i => pending[i]!.size === 0)
  const order: Unit[][] = []
  while (ready.length > 0) {
    ready.sort((a, b) => key(a) - key(b))
    const i = ready.shift()!
    order.push(sccs[i]!)
    for (const d of dependents[i]!) {
      pending[d]!.delete(i)
      if (pending[d]!.size === 0) ready.push(d)
    }
  }
  if (order.length !== sccs.length) throw new SplitError('internal: SCC condensation is not a DAG')
  return order
}
