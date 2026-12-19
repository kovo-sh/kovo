#!/usr/bin/env node
/**
 * URL / `pathToFileURL` / named-barrel edge analyzer for the test-impact graph (c89 W0-S6, Move M4 / Edge E8).
 *
 * `scripts/lib/test-impact.ts` marks every file with a non-literal `import(expr)` OPAQUE (every fast test reaching
 * it always runs). Most such sites are compile-time constants its regex scanner cannot fold:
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
 * Named barrels: `narrowedDependents` answers "which candidates observe a change" through the one symbol-level
 * narrowing engine (`test-impact-barrel-symbols.mts`, also wired into `test-impact.ts`): named imports narrow through
 * declaration-only barrels, facades, and `export *`; namespace imports, dynamic loads, effectful top levels,
 * re-export cycles, and unresolved names fail closed.
 *
 * Runtime counterpart (shadow coverage / zero-escape audit): `scripts/lib/test-import-trace.mts`.
 *
 * CLI (exit 0: no script/src dynamic opaque source remains; 1: some remain):
 *   node scripts/lib/test-impact-url-barrel.mts [--root <dir>] [--json]
 *   node scripts/lib/test-impact-url-barrel.mts [--root <dir>] --changed <file> --candidates <a,b,...> [--base <ref>]
 */
import { resolve as resolvePath } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { buildImportGraph, buildReverseEdges, listFastTests } from './test-impact.ts'
import { type ChangeBase, symbolObservers } from './test-impact-barrel-symbols.mts'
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

function analyzeFile(folder: SpecifierFolder, file: string): FileEdges {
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

/**
 * The `candidates` whose runtime module closure observes `changed` (sorted), narrowed per imported symbol through
 * declaration-only barrels and facades by the one narrowing engine (`test-impact-barrel-symbols.mts`).
 */
export function narrowedDependents(
  root: string,
  candidates: readonly string[],
  changed: string,
  base: ChangeBase,
): string[] {
  const graph = buildImportGraph(root, candidates)
  const observers = symbolObservers(root, graph, [changed], base, new Set([changed]))
  return candidates.filter(c => observers.has(c)).sort()
}

export interface OpaqueSourceAudit {
  /** Files `test-impact.ts` marks opaque for a non-literal dynamic import. */
  readonly opaqueDynamicSources: readonly string[]
  /** Of those, non-test (`scripts/**`, `src/**`, …) files this analyzer still cannot resolve. */
  readonly remainingScriptSources: ReadonlyArray<{
    readonly file: string
    readonly reasons: readonly string[]
  }>
  /** Test-side helpers this analyzer still cannot resolve. */
  readonly remainingTestSources: readonly string[]
  /** Fast tests reaching any opaque file today, and once the resolved dynamic sources stop being opaque. */
  readonly opaqueTestsBefore: number
  readonly opaqueTestsAfter: number
}

/** Rebuild the live `test-impact.ts` graph and report which of its dynamic opaque sources this analyzer resolves. */
export function auditOpaqueSources(root: string): OpaqueSourceAudit {
  const { universe } = listFastTests(root)
  const graph = buildImportGraph(root, universe)
  const { reverse, reverseImport } = buildReverseEdges(graph)
  const fast = new Set(universe)
  const reachedTests = (file: string): string[] => {
    const rev = file.startsWith('tests/') ? reverseImport : reverse
    const seen = new Set([file])
    const queue = [file]
    for (let f = queue.pop(); f !== undefined; f = queue.pop())
      for (const r of rev.get(f) ?? [])
        if (!seen.has(r)) {
          seen.add(r)
          queue.push(r)
        }
    return [...seen].filter(f => fast.has(f))
  }
  const sources = [...graph.opaque].filter(f => graph.dynamicFiles.has(f)).sort()
  const edges = resolveUrlAndBarrelEdges(root, sources)
  const unresolved = new Set(sources.filter(f => edges.get(f)?.opaque !== false))
  const opaqueTests = (files: readonly string[]): number =>
    new Set(files.flatMap(reachedTests)).size
  const reasons = (file: string): string[] =>
    (edges.get(file)?.dynamicSites ?? []).flatMap(s =>
      s.resolutions.flatMap(r => (r.kind === 'opaque' ? [`line ${s.line}: ${r.reason}`] : [])),
    )
  return {
    opaqueDynamicSources: sources,
    remainingScriptSources: [...unresolved]
      .filter(f => !f.startsWith('tests/'))
      .map(file => ({ file, reasons: reasons(file) })),
    remainingTestSources: [...unresolved].filter(f => f.startsWith('tests/')),
    opaqueTestsBefore: opaqueTests([...graph.opaque]),
    opaqueTestsAfter: opaqueTests(
      [...graph.opaque].filter(f => !graph.dynamicFiles.has(f) || unresolved.has(f)),
    ),
  }
}

function main(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      root: { type: 'string' },
      json: { type: 'boolean' },
      changed: { type: 'string' },
      candidates: { type: 'string' },
      base: { type: 'string' },
    },
  })
  const root = resolvePath(values.root ?? resolvePath(fileURLToPath(import.meta.url), '../../..'))
  if (values.changed !== undefined) {
    const candidates = (values.candidates ?? '').split(',').filter(Boolean)
    const base: ChangeBase =
      values.base === undefined ? { kind: 'unknown' } : { kind: 'git', ref: values.base }
    const dependents = narrowedDependents(root, candidates, values.changed, base)
    process.stdout.write(`${JSON.stringify({ changed: values.changed, dependents })}\n`)
    return 0
  }
  const audit = auditOpaqueSources(root)
  if (values.json) process.stdout.write(`${JSON.stringify(audit, null, 2)}\n`)
  else {
    process.stdout.write(
      `test-impact-url-barrel: ${audit.opaqueDynamicSources.length} dynamic opaque sources; ` +
        `${audit.remainingScriptSources.length} script/src + ${audit.remainingTestSources.length} test-side unresolved; ` +
        `opaque tests ${audit.opaqueTestsBefore} -> ${audit.opaqueTestsAfter}\n`,
    )
    for (const r of audit.remainingScriptSources)
      process.stdout.write(`  OPAQUE ${r.file}: ${r.reasons.join('; ')}\n`)
  }
  return audit.remainingScriptSources.length === 0 ? 0 : 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
