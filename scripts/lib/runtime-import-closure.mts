/**
 * The runtime import closure of a repo module, read from syntax alone: static imports and re-exports (type-only ones
 * are erased), literal `import()` / `require()`, `createRequire(...)('<literal>')`, and every non-literal `import(expr)`
 * / `require(expr)` the constant folder of the test-impact graph can resolve (`new URL('./x.mts', import.meta.url).href`,
 * local loader helpers) or its reviewed table bounds (`dynamicImportResolution`). Any other `import(expr)` is an
 * `opaque` edge: it may load any module, so a caller that must prove an absence fails closed on it.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import ts from 'typescript-v6'
import { assertNever } from './merge-infra-verdict.mts'
import { dynamicImportResolution, registryScripts } from './test-impact-opaque.mts'
import { resolveUrlAndBarrelEdges } from './test-impact-url-barrel.mts'
import {
  extractResolvedSourceFileImports,
  loadResolverConfig,
  type ResolvedImportEdge,
  resolveSpecifier,
  toPosix,
} from './ts-imports.ts'

const CODE_RE = /\.[cm]?[jt]sx?$/

/** What the closure reads of a tree (`RepoInvariantContext` is one). */
export interface ModuleView {
  readonly root: string
  files(dirRel: string): readonly string[]
  sourceFile(rel: string): ts.SourceFile
  imports(rel: string): readonly ResolvedImportEdge[]
}

export type RuntimeEdge =
  | { readonly kind: 'module'; readonly target: string; readonly line: number }
  | { readonly kind: 'opaque'; readonly reason: string; readonly line: number }

interface ExpressionSites {
  /** Lines of non-literal `import(expr)` / `require(expr)` calls. */
  readonly nonLiteral: readonly number[]
  /** `createRequire(...)('<specifier>')` calls, which `imports` does not list. */
  readonly required: readonly { readonly specifier: string; readonly line: number }[]
}

function expressionSites(sf: ts.SourceFile): ExpressionSites {
  const nonLiteral: number[] = []
  const required: { specifier: string; line: number }[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const callee = n.expression
      const [arg] = n.arguments
      const inline =
        ts.isCallExpression(callee) &&
        ts.isIdentifier(callee.expression) &&
        callee.expression.text === 'createRequire'
      const loads =
        inline ||
        callee.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(callee) && callee.text === 'require')
      if (loads && arg !== undefined) {
        const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
        if (!ts.isStringLiteralLike(arg)) nonLiteral.push(line)
        else if (inline) required.push({ specifier: arg.text, line })
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { nonLiteral, required }
}

/** The modules the reviewed table lists for `rel`'s non-literal imports (`null`: it bounds none). */
function reviewedTargets(view: ModuleView, rel: string): readonly string[] | null {
  const known = dynamicImportResolution(rel)
  if (known === undefined) return null
  switch (known.kind) {
    case 'bare':
      return []
    case 'scope':
      return known.dirs.flatMap(dir => view.files(dir)).filter(f => known.files.test(f))
    case 'registry':
      return registryScripts(view.root, known).scripts
    case 'callers':
    case 'modules':
      return null // named by a caller, or built at run time: not bounded here
    default:
      return assertNever(known)
  }
}

function nonLiteralEdges(view: ModuleView, rel: string, lines: readonly number[]): RuntimeEdge[] {
  const folded: RuntimeEdge[] = []
  const listed: RuntimeEdge[] = []
  const unresolved: RuntimeEdge[] = []
  const unseen = new Set(lines)
  for (const site of resolveUrlAndBarrelEdges(view.root, [rel]).get(rel)?.dynamicSites ?? []) {
    const { line } = site
    if (site.callee !== 'import' && site.callee !== 'require') continue
    if (site.resolutions.length > 0) unseen.delete(line)
    for (const r of site.resolutions)
      switch (r.kind) {
        case 'module':
          folded.push({ kind: 'module', target: r.target, line })
          break
        case 'scope': // the folder a listing names: the reviewed table may bound it to fewer files
          listed.push(
            ...view.files(r.dir).map(target => ({ kind: 'module', target, line }) as const),
          )
          break
        case 'external':
          break
        case 'caller-supplied':
          unresolved.push({ kind: 'opaque', reason: `named by its caller (${r.via})`, line })
          break
        case 'opaque':
          unresolved.push({ kind: 'opaque', reason: r.reason, line })
          break
        default:
          assertNever(r)
      }
  }
  for (const line of unseen) unresolved.push({ kind: 'opaque', reason: 'not foldable', line })
  const [first] = [...listed, ...unresolved]
  if (first === undefined) return folded
  const reviewed = reviewedTargets(view, rel)
  if (reviewed === null) return [...folded, ...listed, ...unresolved]
  const { line } = first
  return [...folded, ...reviewed.map((target): RuntimeEdge => ({ kind: 'module', target, line }))]
}

/** Every module `rel` may load at run time. */
export function runtimeEdges(view: ModuleView, rel: string): readonly RuntimeEdge[] {
  const out: RuntimeEdge[] = []
  for (const e of view.imports(rel))
    if (e.kind === 'value' && e.resolved !== null)
      out.push({ kind: 'module', target: e.resolved, line: e.line })
  const { nonLiteral, required } = expressionSites(view.sourceFile(rel))
  if (required.length > 0) {
    const config = loadResolverConfig(view.root)
    for (const { specifier, line } of required) {
      const target = resolveSpecifier(specifier, rel, config).resolved
      if (target !== null) out.push({ kind: 'module', target, line })
    }
  }
  if (nonLiteral.length > 0) out.push(...nonLiteralEdges(view, rel, nonLiteral))
  return out
}

/** One thing a closure reaches: a wanted module, or an import that cannot be bounded. */
export type ClosureHit =
  | {
      readonly kind: 'target'
      readonly target: string
      readonly importer: string
      readonly line: number
    }
  | {
      readonly kind: 'opaque'
      readonly importer: string
      readonly line: number
      readonly reason: string
    }

export interface RuntimeClosure {
  /** Every import in the closure of `entries` that loads a wanted module (not walked further) or is opaque, nearest first. */
  hits(entries: readonly string[]): readonly ClosureHit[]
  /** Does the closure of `entry` load a wanted module? */
  reaches(entry: string): boolean
}

/** The closures of one tree, each file read once. `isTarget` names the wanted modules. */
export function runtimeClosure(
  view: ModuleView,
  isTarget: (rel: string) => boolean,
): RuntimeClosure {
  const memo = new Map<string, readonly RuntimeEdge[]>()
  const edgesOf = (rel: string): readonly RuntimeEdge[] => {
    let edges = memo.get(rel)
    if (edges === undefined)
      memo.set(rel, (edges = CODE_RE.test(rel) ? runtimeEdges(view, rel) : []))
    return edges
  }
  /** Modules whose whole closure loads no wanted one. */
  const free = new Set<string>()
  return {
    hits(entries) {
      const seen = new Set(entries)
      const out: ClosureHit[] = []
      for (const importer of seen)
        for (const e of edgesOf(importer)) {
          const at = { importer, line: e.line }
          if (e.kind === 'opaque') out.push({ kind: 'opaque', ...at, reason: e.reason })
          else if (isTarget(e.target)) out.push({ kind: 'target', ...at, target: e.target })
          else seen.add(e.target)
        }
      return out
    },
    reaches(entry) {
      const seen = new Set([entry])
      for (const rel of seen) {
        if (isTarget(rel)) return true
        if (free.has(rel)) continue
        for (const e of edgesOf(rel)) if (e.kind === 'module') seen.add(e.target)
      }
      for (const rel of seen) free.add(rel)
      return false
    },
  }
}

/** The view of a checkout on disk. */
export function diskModuleView(root: string): ModuleView {
  const config = loadResolverConfig(root)
  const sourceFile = (rel: string): ts.SourceFile =>
    ts.createSourceFile(rel, readFileSync(join(root, rel), 'utf8'), ts.ScriptTarget.Latest, true)
  return {
    root,
    sourceFile,
    files: dir =>
      readdirSync(join(root, dir), { recursive: true, withFileTypes: true })
        .filter(e => e.isFile())
        .map(e => toPosix(relative(root, join(e.parentPath, e.name)))),
    imports: rel => extractResolvedSourceFileImports(sourceFile(rel), rel, config),
  }
}
