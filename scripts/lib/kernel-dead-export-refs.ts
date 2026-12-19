/**
 * Reference-freedom proof for the R3-05 dead-export-deletion exemption (`kernel-emit-equivalence.ts`).
 *
 * Input: the head tree (`src/`, `worker/`, `scripts/`, `tests/` code files) with the kernel file swapped back
 * to its BASE text (= head + the removed declarations, since the rest emits identically). The proof holds only
 * when ALL of these complete:
 *   1. No dynamic access path:
 *      a. nothing namespace-imports the kernel module (`import * as`, `export *`, `export * as`, `import x = require`,
 *         or a literal `import()` / `require()` yielding its namespace object); a specifier that names the kernel
 *         module but does not resolve fails closed;
 *      b. product runtime (`src/`, `worker/`) has NO undischarged computed `import(expr)` / `require(expr)` at all;
 *      c. no file holding a path literal that names the kernel module (a table-driven loader, a `load(rel)` helper
 *         caller) has an undischarged computed load in its own static-import closure.
 *      "Discharged" = registered in `test-impact.ts` `DYNAMIC_IMPORT_RESOLUTIONS` as package-only (`bare`) or as
 *      a `scope` loader whose dirs exclude the kernel file. Data-driven tooling loaders (manifest / readdir)
 *      that never name the file stay out of scope: only product runtime can change kernel behavior.
 *   2. Every named import / re-export of a removed name resolves inside the tree (else references are unknowable).
 *   3. TypeScript language-service `findReferences` over a Program of the kernel file + every file containing a
 *      removed name returns no reference outside the removed declarations themselves.
 */
import { basename, dirname, posix } from 'node:path'
import ts from 'typescript-v6'
import { dynamicImportResolution } from './test-impact.ts'

type Outcome<T> = { ok: true; value: T } | { ok: false; reason: string }

export interface RemovedExport {
  name: string
  /** Base-text offsets of each declaration name (overloads / merged declarations carry several). */
  namePositions: number[]
  /** Base-text `[start, end)` of each removed statement; references inside them are self-references. */
  spans: Array<[number, number]>
}

export interface DeadExportRefsInput {
  kernelFile: string
  kernelBaseText: string
  removed: readonly RemovedExport[]
  /** Repo-relative path -> head text for every in-scope code file. */
  tree: ReadonlyMap<string, string>
}

const VROOT = '/__kovo_head_tree__'
const MODULE_EXT_RE = /\.(?:d\.)?(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i

const scriptKindFor = (rel: string): ts.ScriptKind =>
  /\.tsx$/i.test(rel)
    ? ts.ScriptKind.TSX
    : /\.(?:ts|mts|cts)$/i.test(rel)
      ? ts.ScriptKind.TS
      : /\.jsx$/i.test(rel)
        ? ts.ScriptKind.JSX
        : ts.ScriptKind.JS

const REF_OPTIONS: ts.CompilerOptions = {
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  allowImportingTsExtensions: true,
  allowJs: true,
  jsx: ts.JsxEmit.Preserve,
  noEmit: true,
  noLib: true,
  // Only the root files are loaded; imports between roots still bind through module resolution.
  noResolve: true,
  types: [],
}

class VirtualTree {
  readonly files = new Map<string, string>()
  readonly dirs = new Set<string>([VROOT])
  constructor(input: DeadExportRefsInput) {
    for (const [rel, text] of input.tree) this.add(rel, text)
    this.add(input.kernelFile, input.kernelBaseText)
  }
  private add(rel: string, text: string): void {
    const abs = `${VROOT}/${rel}`
    this.files.set(abs, text)
    for (let d = posix.dirname(abs); d.length > VROOT.length; d = posix.dirname(d)) this.dirs.add(d)
  }
  readonly host: ts.ModuleResolutionHost = {
    fileExists: f => this.files.has(f),
    readFile: f => this.files.get(f),
    directoryExists: d => this.dirs.has(d.replace(/\/$/, '')),
    getCurrentDirectory: () => VROOT,
    realpath: p => p,
  }
  resolve(spec: string, fromRel: string): string | null {
    const r = ts.resolveModuleName(spec, `${VROOT}/${fromRel}`, REF_OPTIONS, this.host)
    const f = r.resolvedModule?.resolvedFileName
    return f && this.files.has(f) ? f.slice(VROOT.length + 1) : null
  }
}

const literalText = (n: ts.Node | undefined): string | null =>
  n && (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) ? n.text : null
const PRODUCT_RUNTIME_RE = /^(?:src|worker)\//
const LOAD_TEXT_RE = /\b(?:import|require)\s*\(|import\.meta\.glob/

interface ModuleScan {
  sf: ts.SourceFile
  /** Specifiers of static imports / re-exports / literal `import()` / `require()` (closure edges). */
  specifiers: Array<{ spec: string; node: ts.Node; namespace: boolean }>
  /** First computed `import(expr)` / `require(expr)` / `import.meta.glob` call, if any. */
  computed: ts.Node | null
  /** Non-specifier string / template chunks (path-literal candidates). */
  literals: string[]
}

function scanModule(rel: string, text: string): ModuleScan {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, scriptKindFor(rel))
  const scan: ModuleScan = { sf, specifiers: [], computed: null, literals: [] }
  const specNodes = new Set<ts.Node>()
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) {
      const spec = literalText(n.moduleSpecifier)
      if (spec !== null && n.moduleSpecifier) {
        specNodes.add(n.moduleSpecifier)
        const nb = ts.isImportDeclaration(n) ? n.importClause?.namedBindings : n.exportClause
        const namespace = ts.isImportDeclaration(n)
          ? !n.importClause?.isTypeOnly && !!nb && ts.isNamespaceImport(nb)
          : !n.isTypeOnly && (!nb || ts.isNamespaceExport(nb))
        scan.specifiers.push({ spec, node: n, namespace })
      }
    } else if (ts.isImportEqualsDeclaration(n) && ts.isExternalModuleReference(n.moduleReference)) {
      const spec = literalText(n.moduleReference.expression)
      if (spec !== null) scan.specifiers.push({ spec, node: n, namespace: true })
      specNodes.add(n.moduleReference.expression)
    } else if (ts.isCallExpression(n)) {
      const callee = n.expression
      const isLoad =
        callee.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(callee) && callee.text === 'require')
      const isGlob =
        ts.isPropertyAccessExpression(callee) &&
        ts.isMetaProperty(callee.expression) &&
        callee.name.text === 'glob'
      const spec = isLoad ? literalText(n.arguments[0]) : null
      if (spec !== null) {
        specNodes.add(n.arguments[0]!)
        scan.specifiers.push({ spec, node: n, namespace: true })
      } else if ((isLoad || isGlob) && !scan.computed) scan.computed = n
    } else if (
      (ts.isStringLiteral(n) ||
        ts.isNoSubstitutionTemplateLiteral(n) ||
        ts.isTemplateLiteralToken(n)) &&
      !specNodes.has(n)
    ) {
      scan.literals.push(n.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return scan
}

/** Step 1: any namespace-shaped or computed access path to the kernel module fails closed. */
function findDynamicAccessPath(input: DeadExportRefsInput, vt: VirtualTree): string | null {
  const k = input.kernelFile
  const stem = basename(k).replace(MODULE_EXT_RE, '')
  const moduleNames = stem === 'index' ? [basename(dirname(k))] : [stem]
  const namesKernel = (spec: string) =>
    moduleNames.includes(basename(spec).replace(MODULE_EXT_RE, ''))
  const isKernelPathLiteral = (t: string) =>
    (t.includes('/') || MODULE_EXT_RE.test(t)) &&
    t.split('/').some(seg => moduleNames.includes(seg.replace(MODULE_EXT_RE, '')))
  const scans = new Map<string, ModuleScan>()
  const scanOf = (rel: string): ModuleScan => {
    let sc = scans.get(rel)
    if (!sc) scans.set(rel, (sc = scanModule(rel, input.tree.get(rel) ?? '')))
    return sc
  }
  const loc = (rel: string, n: ts.Node) => {
    const sf = scanOf(rel).sf
    return `${rel}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`
  }
  const undischarged = (rel: string): ts.Node | null => {
    const node = scanOf(rel).computed
    const res = node ? dynamicImportResolution(rel) : undefined
    if (!node || res?.kind === 'bare') return null
    if (
      res?.kind === 'scope' &&
      !(res.dirs ?? []).some(d => k === d || k.startsWith(`${d.replace(/\/$/, '')}/`))
    )
      return null
    return node
  }
  /** First undischarged computed load in `rel`'s closure (itself + static / literal-load imports in the tree). */
  const closureLoad = (rel: string): string | null => {
    const seen = new Set<string>()
    const stack = [rel]
    while (stack.length) {
      const cur = stack.pop()!
      if (seen.has(cur) || cur === k) continue
      seen.add(cur)
      const node = undischarged(cur)
      if (node) return loc(cur, node)
      for (const { spec } of scanOf(cur).specifiers) {
        const to = vt.resolve(spec, cur)
        if (to !== null) stack.push(to)
      }
    }
    return null
  }
  for (const [rel, text] of input.tree) {
    if (rel === k) continue
    if (PRODUCT_RUNTIME_RE.test(rel) && LOAD_TEXT_RE.test(text)) {
      const node = undischarged(rel)
      if (node) return `${loc(rel, node)}: computed module load in product runtime`
    }
    if (!moduleNames.some(name => text.includes(name))) continue
    const sc = scanOf(rel)
    for (const { spec, node, namespace } of sc.specifiers) {
      const to = vt.resolve(spec, rel)
      if (to === k && namespace)
        return `${loc(rel, node)}: namespace-shaped access to the kernel module ('${spec}')`
      if (to === null && namesKernel(spec))
        return `${loc(rel, node)}: unresolvable specifier '${spec}' names the kernel module`
    }
    if (sc.literals.some(isKernelPathLiteral)) {
      const load = closureLoad(rel)
      if (load)
        return `${rel} names the kernel module path and reaches a computed module load at ${load}`
    }
  }
  return null
}

/** Step 2: a named import / re-export of a removed name must resolve, or its referent is unknowable. */
function findUnresolvedNamedBinding(
  rel: string,
  sf: ts.SourceFile,
  names: ReadonlySet<string>,
  vt: VirtualTree,
): string | null {
  for (const s of sf.statements) {
    const spec =
      ts.isImportDeclaration(s) || ts.isExportDeclaration(s) ? literalText(s.moduleSpecifier) : null
    if (spec === null) continue
    const bindings = ts.isImportDeclaration(s)
      ? s.importClause?.namedBindings
      : (s as ts.ExportDeclaration).exportClause
    if (!bindings || !(ts.isNamedImports(bindings) || ts.isNamedExports(bindings))) continue
    const named = bindings.elements.some(el => names.has((el.propertyName ?? el.name).text))
    if (named && vt.resolve(spec, rel) === null)
      return `${rel}: cannot resolve '${spec}' importing a removed name`
  }
  return null
}

export function verifyDeadExportsUnreferenced(input: DeadExportRefsInput): Outcome<null> {
  if (input.removed.length === 0) return { ok: false, reason: 'no removed exports to resolve' }
  const vt = new VirtualTree(input)
  const dynamic = findDynamicAccessPath(input, vt)
  if (dynamic) return { ok: false, reason: dynamic }

  const names = new Set(input.removed.map(r => r.name))
  const roots = [input.kernelFile]
  for (const [rel, text] of input.tree) {
    if (rel !== input.kernelFile && [...names].some(n => text.includes(n))) roots.push(rel)
  }
  const kernelAbs = `${VROOT}/${input.kernelFile}`
  const lsHost: ts.LanguageServiceHost = {
    fileExists: f => vt.files.has(f),
    readFile: f => vt.files.get(f),
    directoryExists: d => vt.dirs.has(d.replace(/\/$/, '')),
    realpath: p => p,
    getCurrentDirectory: () => VROOT,
    getCompilationSettings: () => REF_OPTIONS,
    getScriptFileNames: () => roots.map(r => `${VROOT}/${r}`),
    getScriptVersion: () => '0',
    getScriptKind: f => scriptKindFor(f),
    getScriptSnapshot: f => {
      const text = vt.files.get(f)
      return text === undefined ? undefined : ts.ScriptSnapshot.fromString(text)
    },
    getDefaultLibFileName: () => `${VROOT}/__no_lib__.d.ts`,
  }
  const ls = ts.createLanguageService(lsHost, ts.createDocumentRegistry())
  try {
    const program = ls.getProgram()
    if (!program) return { ok: false, reason: 'language service produced no program' }
    for (const rel of roots) {
      const sf = program.getSourceFile(`${VROOT}/${rel}`)
      if (!sf) return { ok: false, reason: `${rel}: not loaded into the reference program` }
      if (program.getSyntacticDiagnostics(sf).length)
        return { ok: false, reason: `${rel}: parse errors hide references` }
      const unresolved =
        rel === input.kernelFile ? null : findUnresolvedNamedBinding(rel, sf, names, vt)
      if (unresolved) return { ok: false, reason: unresolved }
    }
    const kernelSf = program.getSourceFile(kernelAbs)!
    const spans = input.removed.flatMap(r => r.spans)
    for (const r of input.removed) {
      for (const pos of r.namePositions) {
        const found = ls.findReferences(kernelAbs, pos)
        if (!found) return { ok: false, reason: `findReferences(${r.name}) did not resolve` }
        for (const ref of found.flatMap(s => s.references)) {
          const start = ref.textSpan.start
          const self = ref.fileName === kernelAbs && spans.some(([a, b]) => start >= a && start < b)
          if (self) continue
          const sf = ref.fileName === kernelAbs ? kernelSf : program.getSourceFile(ref.fileName)
          const line = sf ? sf.getLineAndCharacterOfPosition(start).line + 1 : 0
          return {
            ok: false,
            reason: `${r.name} still referenced at ${ref.fileName.slice(VROOT.length + 1)}:${line}`,
          }
        }
      }
    }
    return { ok: true, value: null }
  } finally {
    ls.dispose()
  }
}
