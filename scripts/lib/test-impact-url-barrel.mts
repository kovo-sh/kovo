/**
 * URL / `pathToFileURL` edge analyzer for the test-impact graph (c89 W0-S6, Move M4 / Edge E8).
 *
 * `scripts/lib/test-impact-graph.ts` marks every file with a non-literal `import(expr)` OPAQUE (the graph lacks an
 * edge there). Most such sites are compile-time constants its regex scanner cannot fold:
 * `new URL('<lit>', import.meta.url)` held in a const, `pathToFileURL(resolve(HERE, '<lit>'))`, local loader helpers
 * (`const lib = rel => import(new URL(rel, import.meta.url).href)`), cache-busting queries. This module folds each
 * site with the parser-only `SpecifierFolder` (`./test-impact-url-fold.mts`) and classifies it fail-closed:
 *
 *   - `module` / `scope` (every code file below a repo directory) / `external` (npm, node builtins, outside repo);
 *   - `caller-supplied`: the module is named by the invoker (an exported function's parameter, `process.argv`,
 *     `workerData`) whose own path literal is already a graph edge — the reviewed `callers` contract of
 *     `DYNAMIC_IMPORT_RESOLUTIONS`, now derived structurally instead of listed by hand;
 *   - `opaque`: any other runtime value (env, I/O, unknown calls). One opaque site keeps the file opaque.
 *
 * Runtime counterpart (shadow coverage / zero-escape audit): `scripts/lib/test-import-trace.mts`.
 */
import { resolve as resolvePath } from 'node:path'
import ts from 'typescript-v6'
import { alts, SpecifierFolder, type SpecifierResolution } from './test-impact-url-fold.mts'

export type { SpecifierResolution } from './test-impact-url-fold.mts'

export interface DynamicSite {
  readonly line: number
  readonly callee: 'import' | 'require' | 'require.resolve' | 'import.meta.resolve'
  readonly resolutions: readonly SpecifierResolution[]
}

export interface FileEdges {
  readonly file: string
  /** Non-literal `import()` / `require()` sites (literal specifiers stay with the regex scanner). */
  readonly dynamicSites: readonly DynamicSite[]
  /** Some dynamic site, or a static relative import, is unresolvable: fail closed. */
  readonly opaque: boolean
}

function dynamicCallee(c: ts.Expression): DynamicSite['callee'] | undefined {
  if (c.kind === ts.SyntaxKind.ImportKeyword) return 'import'
  if (ts.isIdentifier(c) && c.text === 'require') return 'require'
  if (!ts.isPropertyAccessExpression(c) || c.name.text !== 'resolve') return undefined
  if (ts.isIdentifier(c.expression) && c.expression.text === 'require') return 'require.resolve'
  return ts.isMetaProperty(c.expression) ? 'import.meta.resolve' : undefined
}

/** `resolveUrlAndBarrelEdges` of one file, over the tree that `folder` reads. */
export function analyzeFile(folder: SpecifierFolder, file: string): FileEdges {
  const sf = folder.source(file)
  if (!sf) throw new Error(`test-impact-url-barrel: cannot read ${file}`)
  const dynamicSites: DynamicSite[] = []
  let opaque = false
  // Static specifiers resolve exactly; an unresolvable repo-relative one keeps the file opaque.
  for (const s of sf.statements) {
    const typeOnly = ts.isImportDeclaration(s)
      ? s.importClause?.isTypeOnly
      : 'isTypeOnly' in s && s.isTypeOnly
    const spec =
      typeOnly === true
        ? undefined
        : ts.isImportDeclaration(s) || ts.isExportDeclaration(s)
          ? s.moduleSpecifier
          : ts.isImportEqualsDeclaration(s) && ts.isExternalModuleReference(s.moduleReference)
            ? s.moduleReference.expression
            : undefined
    if (spec && ts.isStringLiteral(spec) && folder.classifyExact(file, spec.text).kind === 'opaque')
      opaque = true
  }
  const visit = (n: ts.Node): void => {
    const callee = ts.isCallExpression(n) ? dynamicCallee(n.expression) : undefined
    const arg = ts.isCallExpression(n) ? n.arguments[0] : undefined
    if (callee && arg && !ts.isStringLiteral(arg) && !ts.isNoSubstitutionTemplateLiteral(arg)) {
      const value = alts(folder.siteEnvs(n).map(env => folder.ev(arg, env)))
      const resolutions = folder.classify(file, value)
      if (resolutions.some(r => r.kind === 'opaque')) opaque = true
      dynamicSites.push({
        line: sf.getLineAndCharacterOfPosition(n.getStart()).line + 1,
        callee,
        resolutions,
      })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { file, dynamicSites, opaque }
}

interface Analyzer {
  readonly folder: SpecifierFolder
  readonly edges: Map<string, FileEdges>
}
const analyzers = new Map<string, Analyzer>()

function edgesOf(root: string, file: string): FileEdges {
  const key = resolvePath(root)
  let a = analyzers.get(key)
  if (!a) analyzers.set(key, (a = { folder: new SpecifierFolder(key), edges: new Map() }))
  let e = a.edges.get(file)
  if (!e) a.edges.set(file, (e = analyzeFile(a.folder, file)))
  return e
}

/** Per-file dynamic-import resolutions and static-specifier opacity for repo-relative `files` under `root`. */
export function resolveUrlAndBarrelEdges(
  root: string,
  files: readonly string[],
): ReadonlyMap<string, FileEdges> {
  return new Map(files.map(f => [f, edgesOf(root, f)]))
}
