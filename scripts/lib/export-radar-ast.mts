/**
 * TypeScript-compiler-API primitives for the merge-train export radar (scripts/merge-train-export-radar.mts):
 * enumerate a module's exported names, enumerate the (module specifier, imported name) pairs a file consumes,
 * and resolve specifiers with real TS module resolution over a virtual file set (a git tree listing).
 * No regex over source text: every fact comes from the parsed AST or `ts.resolveModuleName`.
 */
import ts from 'typescript'

/** Virtual root the resolver mounts a repo-relative file set under. */
const VROOT = '/__export_radar__'

/** `<spec, name>`: `name` is the imported export (`default` for default imports). */
export type ImportRef = { readonly spec: string; readonly name: string }

export type ModuleExports = {
  /** Names this module declares or re-exports by name. */
  readonly names: ReadonlySet<string>
  /** Specifiers of `export * from '<spec>'` (resolved + expanded by the caller). */
  readonly starSpecs: readonly string[]
}

/** Resolve `spec` imported from repo-relative `importer` to a repo-relative file in the set, else null. */
export type Resolver = (spec: string, importer: string) => string | null

function scriptKind(fileName: string): ts.ScriptKind {
  if (/\.[mc]?tsx?$/.test(fileName))
    return fileName.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  return fileName.endsWith('x') ? ts.ScriptKind.JSX : ts.ScriptKind.JS
}

function parse(text: string, fileName: string): ts.SourceFile {
  return ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, false, scriptKind(fileName))
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
  return Boolean(mods?.some(m => m.kind === kind))
}

function bindingNames(name: ts.BindingName, out: Set<string>): void {
  if (ts.isIdentifier(name)) {
    out.add(name.text)
    return
  }
  for (const el of name.elements) if (!ts.isOmittedExpression(el)) bindingNames(el.name, out)
}

function specText(node: ts.Expression | undefined): string | null {
  return node && ts.isStringLiteral(node) ? node.text : null
}

/** Exported names of one module (declarations, `export {..}`, `export * as ns`, default) + its star specs. */
export function moduleExports(text: string, fileName: string): ModuleExports {
  const names = new Set<string>()
  const starSpecs: string[] = []
  for (const st of parse(text, fileName).statements) {
    if (ts.isExportAssignment(st)) {
      if (!st.isExportEquals) names.add('default')
      continue
    }
    if (ts.isExportDeclaration(st)) {
      const clause = st.exportClause
      const spec = specText(st.moduleSpecifier)
      if (!clause) {
        if (spec !== null) starSpecs.push(spec)
      } else if (ts.isNamespaceExport(clause)) names.add(clause.name.text)
      else for (const el of clause.elements) names.add(el.name.text)
      continue
    }
    if (!hasModifier(st, ts.SyntaxKind.ExportKeyword)) continue
    if (hasModifier(st, ts.SyntaxKind.DefaultKeyword)) {
      names.add('default')
      continue
    }
    if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) bindingNames(d.name, names)
    } else if (
      (ts.isFunctionDeclaration(st) ||
        ts.isClassDeclaration(st) ||
        ts.isInterfaceDeclaration(st) ||
        ts.isTypeAliasDeclaration(st) ||
        ts.isEnumDeclaration(st) ||
        ts.isModuleDeclaration(st)) &&
      st.name &&
      ts.isIdentifier(st.name)
    ) {
      names.add(st.name.text)
    }
  }
  return { names, starSpecs }
}

/**
 * Every `(spec, importedName)` a file consumes: named/default imports (value and type-only), named re-exports,
 * `import x = require()` / namespace imports through their `ns.X` property accesses and `ns.X` type names,
 * and `import('./m').X` type queries. `export * from` is not a by-name consumer and is skipped.
 */
export function importRefs(text: string, fileName: string): ImportRef[] {
  const sf = parse(text, fileName)
  const refs: ImportRef[] = []
  const nsLocals = new Map<string, string>()
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st)) {
      const spec = specText(st.moduleSpecifier)
      const clause = st.importClause
      if (spec === null || !clause) continue
      if (clause.name) refs.push({ spec, name: 'default' })
      const nb = clause.namedBindings
      if (nb && ts.isNamespaceImport(nb)) nsLocals.set(nb.name.text, spec)
      else if (nb)
        for (const el of nb.elements) refs.push({ spec, name: (el.propertyName ?? el.name).text })
    } else if (ts.isExportDeclaration(st)) {
      const spec = specText(st.moduleSpecifier)
      const clause = st.exportClause
      if (spec === null || !clause || !ts.isNamedExports(clause)) continue
      for (const el of clause.elements) refs.push({ spec, name: (el.propertyName ?? el.name).text })
    } else if (
      ts.isImportEqualsDeclaration(st) &&
      ts.isExternalModuleReference(st.moduleReference)
    ) {
      const spec = specText(st.moduleReference.expression)
      if (spec !== null) nsLocals.set(st.name.text, spec)
    }
  }
  const visit = (node: ts.Node): void => {
    if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression)) {
      const spec = nsLocals.get(node.expression.text)
      if (spec !== undefined) refs.push({ spec, name: node.name.text })
    } else if (ts.isQualifiedName(node) && ts.isIdentifier(node.left)) {
      const spec = nsLocals.get(node.left.text)
      if (spec !== undefined) refs.push({ spec, name: node.right.text })
    } else if (ts.isImportTypeNode(node) && node.qualifier) {
      const arg = node.argument
      const spec =
        ts.isLiteralTypeNode(arg) && ts.isStringLiteral(arg.literal) ? arg.literal.text : null
      let q: ts.EntityName = node.qualifier
      while (ts.isQualifiedName(q)) q = q.left
      if (spec !== null) refs.push({ spec, name: q.text })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return refs
}

/** Compiler options from a tsconfig.json text (null = the repo's bundler defaults); parse errors throw. */
export function radarCompilerOptions(tsconfigText: string | null): ts.CompilerOptions {
  const defaults: ts.CompilerOptions = {
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowImportingTsExtensions: true,
    allowJs: true,
  }
  if (tsconfigText === null) return defaults
  const parsed = ts.parseConfigFileTextToJson('tsconfig.json', tsconfigText)
  if (parsed.error)
    throw new Error(
      `tsconfig.json: ${ts.flattenDiagnosticMessageText(parsed.error.messageText, '\n')}`,
    )
  const raw = (parsed.config as { compilerOptions?: unknown } | undefined)?.compilerOptions ?? {}
  const conv = ts.convertCompilerOptionsFromJson(raw, VROOT)
  if (conv.errors.length) {
    const why = conv.errors
      .map(e => ts.flattenDiagnosticMessageText(e.messageText, '\n'))
      .join('; ')
    throw new Error(`tsconfig.json compilerOptions: ${why}`)
  }
  return { ...defaults, ...conv.options, allowJs: true }
}

/** Real TS module resolution over a repo-relative file set (a git tree listing); externals resolve to null. */
export function makeResolver(files: ReadonlySet<string>, options: ts.CompilerOptions): Resolver {
  const dirs = new Set<string>()
  for (const f of files) {
    const parts = f.split('/')
    for (let i = 1; i < parts.length; i++) dirs.add(parts.slice(0, i).join('/'))
  }
  const rel = (p: string): string | null =>
    p === VROOT ? '' : p.startsWith(`${VROOT}/`) ? p.slice(VROOT.length + 1) : null
  const host: ts.ModuleResolutionHost = {
    fileExists: p => {
      const r = rel(p)
      return r !== null && files.has(r)
    },
    readFile: () => undefined,
    directoryExists: p => {
      const r = rel(p)
      return r !== null && (r === '' || dirs.has(r))
    },
    realpath: p => p,
    getCurrentDirectory: () => VROOT,
  }
  const cache = new Map<string, string | null>()
  return (spec, importer) => {
    const key = `${importer}\0${spec}`
    const hit = cache.get(key)
    if (hit !== undefined) return hit
    const res = ts.resolveModuleName(spec, `${VROOT}/${importer}`, options, host).resolvedModule
    const out = res && !res.isExternalLibraryImport ? rel(res.resolvedFileName) : null
    cache.set(key, out)
    return out
  }
}
