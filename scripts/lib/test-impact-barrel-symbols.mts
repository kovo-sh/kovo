/**
 * Symbol-level barrel / facade narrowing for the test-impact graph (Test-Suite 10x W2B).
 *
 * The reverse import graph says a consumer of `operation-ir.ts` depends on every codec it imports. At runtime a
 * consumer only observes a change to `c` through (a) a binding whose value is derived from `c`, or (b) evaluating a
 * module whose top level has an effect. This module computes, as a monotone fixpoint over the files that can reach the
 * changed set, which EXPORTED NAMES of each file observe the change and whether EVALUATING it does:
 *
 *   - changed file: every name observes; evaluating it observes unless it and its static import closure are
 *     declaration-only at both the base ref and the head and load the same package sequence (a pure module's
 *     evaluation is unobservable; link integrity of names is tsc's job; an unreadable base text or an unknown base
 *     ref observes);
 *   - declaration-only file (`declarationOnly`: imports, re-exports, functions, types, pure-init consts / classes):
 *     an exported name observes iff its declaration's identifier closure reaches an observing imported binding;
 *     `export { x } from` / `export * from` forward the target's observing names (`export *` of a fully changed
 *     module expands to its structurally resolved export list);
 *   - any other file (side-effectful top level, e.g. every test) observes everything as soon as one of its bindings,
 *     or an evaluated import, observes.
 *
 * Fail closed (the file observes EVERY name as soon as anything it reaches observes): side-effectful top level,
 * `import * as ns` / `export * as ns` / `import x = require()`, any dynamic `import()` / `require()` /
 * `createRequire` / `import.meta.resolve` site, an unresolved or non-module static specifier, a re-export cycle,
 * an `export *` whose export list cannot be resolved, a graph edge the AST does not explain (path refs, regex-only
 * edges), an unreadable file, and an imported name the target does not resolve.
 *
 * Production caller: `scripts/lib/test-impact.ts` (`narrowClosureTests`); `narrowedDependents`
 * (`test-impact-url-barrel.mts`) answers the same question for a candidate list.
 */
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { resolve as resolvePath } from 'node:path'
import ts from 'typescript-v6'
import { isCodeFile, type ImportGraph } from './test-impact-graph.ts'
import { declarationOnly, hasModifier } from './test-impact-module-purity.mts'
import { SpecifierFolder } from './test-impact-url-fold.mts'

interface NamedBinding {
  readonly local: string
  readonly imported: string
}
/** `named` with no bindings: an evaluation-only edge (`import './x'`, every specifier type-only). */
type StaticImport =
  | { readonly kind: 'named'; readonly target: string; readonly bindings: readonly NamedBinding[] }
  | { readonly kind: 'namespace'; readonly target: string }
type StaticReExport =
  | {
      readonly kind: 'named'
      readonly target: string
      readonly pairs: ReadonlyArray<{ readonly exported: string; readonly imported: string }>
    }
  | { readonly kind: 'star'; readonly target: string }
  | { readonly kind: 'star-as'; readonly target: string; readonly exported: string }
/** One top-level statement: the names it declares and every identifier text it mentions (over-approximate). */
interface Unit {
  readonly declares: readonly string[]
  readonly refs: ReadonlySet<string>
}

type Load =
  | { readonly kind: 'module'; readonly target: string }
  | { readonly kind: 'package'; readonly specifier: string }

interface FileFacts {
  readonly text: string
  /** A dynamic load or unresolved specifier: every name observes as soon as anything the file reaches does. */
  readonly coarse: boolean
  /** Static evaluation edges in source order: a repo module, or a non-`node:` package (unknown evaluation effects). */
  readonly loads: readonly Load[]
  readonly declarationOnly: boolean
  readonly imports: readonly StaticImport[]
  readonly reexports: readonly StaticReExport[]
  /** exported name → local binding (`export const`, `export { a as b }`, `export default`). */
  readonly localExports: ReadonlyMap<string, string>
  readonly units: readonly Unit[]
}

const DEFAULT_LOCAL = '*default*'
const UNREADABLE: Omit<FileFacts, 'text'> = {
  coarse: true,
  loads: [],
  declarationOnly: false,
  imports: [],
  reexports: [],
  localExports: new Map(),
  units: [],
}

/** `import(...)`, `require` / `createRequire` (any mention), `import.meta.resolve(...)`: a load AST cannot bind. */
function isDynamicLoad(n: ts.Node): boolean {
  if (ts.isIdentifier(n)) return n.text === 'require' || n.text === 'createRequire'
  if (!ts.isCallExpression(n)) return false
  const c = n.expression
  return (
    c.kind === ts.SyntaxKind.ImportKeyword ||
    (ts.isPropertyAccessExpression(c) &&
      ts.isMetaProperty(c.expression) &&
      c.name.text === 'resolve')
  )
}

function bindingNames(name: ts.BindingName, out: string[]): string[] {
  if (ts.isIdentifier(name)) out.push(name.text)
  else for (const el of name.elements) if (!ts.isOmittedExpression(el)) bindingNames(el.name, out)
  return out
}

function scriptKind(rel: string): ts.ScriptKind {
  if (rel.endsWith('.tsx')) return ts.ScriptKind.TSX
  if (/\.[cm]?ts$/.test(rel)) return ts.ScriptKind.TS
  return rel.endsWith('.jsx') ? ts.ScriptKind.JSX : ts.ScriptKind.JS
}

function analyzeFacts(folder: SpecifierFolder, file: string, text: string): FileFacts {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false, scriptKind(file))
  let coarse = false
  const loads: Load[] = []
  const imports: StaticImport[] = []
  const reexports: StaticReExport[] = []
  const localExports = new Map<string, string>()
  const units: Unit[] = []
  const target = (spec: ts.Expression): string | undefined => {
    if (!ts.isStringLiteral(spec)) {
      coarse = true
      return undefined
    }
    const r = folder.classifyExact(file, spec.text)
    if (r.kind === 'module') {
      loads.push({ kind: 'module', target: r.target })
      return r.target
    }
    if (r.kind !== 'external') coarse = true
    else if (!spec.text.startsWith('node:')) loads.push({ kind: 'package', specifier: spec.text })
    return undefined
  }
  const refsOf = (n: ts.Node): Set<string> => {
    const refs = new Set<string>()
    const visit = (x: ts.Node): void => {
      if (isDynamicLoad(x)) coarse = true
      if (ts.isIdentifier(x)) refs.add(x.text)
      ts.forEachChild(x, visit)
    }
    visit(n)
    return refs
  }
  for (const s of sf.statements) {
    if (ts.isImportDeclaration(s)) {
      const clause = s.importClause
      const t = clause?.isTypeOnly ? undefined : target(s.moduleSpecifier)
      if (!t) continue
      const nb = clause?.namedBindings
      if (nb && ts.isNamespaceImport(nb)) imports.push({ kind: 'namespace', target: t })
      const bindings: NamedBinding[] = clause?.name
        ? [{ local: clause.name.text, imported: 'default' }]
        : []
      if (nb && ts.isNamedImports(nb))
        for (const el of nb.elements)
          if (!el.isTypeOnly)
            bindings.push({ local: el.name.text, imported: (el.propertyName ?? el.name).text })
      imports.push({ kind: 'named', target: t, bindings })
    } else if (ts.isImportEqualsDeclaration(s)) {
      if (s.isTypeOnly) continue
      if (!ts.isExternalModuleReference(s.moduleReference))
        units.push({ declares: [s.name.text], refs: refsOf(s.moduleReference) })
      else {
        const t = target(s.moduleReference.expression)
        if (t) imports.push({ kind: 'namespace', target: t })
      }
    } else if (ts.isExportDeclaration(s)) {
      const ec = s.exportClause
      if (s.isTypeOnly) continue
      if (!s.moduleSpecifier) {
        if (ec && ts.isNamedExports(ec))
          for (const el of ec.elements)
            if (!el.isTypeOnly) localExports.set(el.name.text, (el.propertyName ?? el.name).text)
        continue
      }
      const t = target(s.moduleSpecifier)
      if (!t) continue
      if (!ec) reexports.push({ kind: 'star', target: t })
      else if (ts.isNamespaceExport(ec))
        reexports.push({ kind: 'star-as', target: t, exported: ec.name.text })
      else {
        const pairs = ec.elements
          .filter(el => !el.isTypeOnly)
          .map(el => ({ exported: el.name.text, imported: (el.propertyName ?? el.name).text }))
        reexports.push({ kind: 'named', target: t, pairs })
      }
    } else if (ts.isExportAssignment(s)) {
      units.push({ declares: [DEFAULT_LOCAL], refs: refsOf(s.expression) })
      localExports.set('default', DEFAULT_LOCAL)
    } else {
      const exported = hasModifier(s, ts.SyntaxKind.ExportKeyword)
      const isDefault = exported && hasModifier(s, ts.SyntaxKind.DefaultKeyword)
      const declares: string[] = []
      if (ts.isVariableStatement(s))
        for (const d of s.declarationList.declarations) bindingNames(d.name, declares)
      else if (
        (ts.isFunctionDeclaration(s) ||
          ts.isClassDeclaration(s) ||
          ts.isEnumDeclaration(s) ||
          ts.isInterfaceDeclaration(s) ||
          ts.isTypeAliasDeclaration(s) ||
          ts.isModuleDeclaration(s)) &&
        s.name &&
        ts.isIdentifier(s.name)
      )
        declares.push(s.name.text)
      if (exported && !isDefault) for (const n of declares) localExports.set(n, n)
      if (isDefault) {
        declares.push(DEFAULT_LOCAL)
        localExports.set('default', DEFAULT_LOCAL)
      }
      units.push({ declares, refs: refsOf(s) })
    }
  }
  return {
    text,
    coarse,
    loads,
    declarationOnly: declarationOnly(sf),
    imports,
    reexports,
    localExports,
    units,
  }
}

/** Per-root fact memo, revalidated against the file text (fixture repos rewrite files between calls). */
const factMemo = new Map<string, { folder: SpecifierFolder; facts: Map<string, FileFacts> }>()

/**
 * The pre-change side of a diff. `git`: the changed files were diffed as `ref...HEAD` (plus the working tree), so every
 * diff file's base text is its git object at `merge-base(ref, HEAD)` (`ref` itself when HEAD descends from it); an
 * unresolvable merge base or unreadable object (e.g. a file added since) fails closed. `unknown` (no base ref): every
 * changed module's evaluation observes (fail closed).
 */
export type ChangeBase =
  | { readonly kind: 'git'; readonly ref: string }
  | { readonly kind: 'unknown' }

/** `git` stdout in `cwd`, or `undefined` on any git fault (bad ref, absent object, not a checkout). */
function gitOut(cwd: string, args: readonly string[]): string | undefined {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      maxBuffer: Number.POSITIVE_INFINITY,
      stdio: ['ignore', 'pipe', 'ignore'],
    })
  } catch {
    return undefined // every caller fails closed on `undefined` (the changed module observes)
  }
}

/** The commit a `ref...HEAD` diff starts from, or `undefined` when it does not resolve. */
function mergeBaseOf(root: string, ref: string): string | undefined {
  return (
    gitOut(resolvePath(root), ['merge-base', '--end-of-options', ref, 'HEAD'])?.trim() || undefined
  )
}

/** Facts of `file`'s text at commit `sha`, resolved against the working tree; `undefined` when unreadable. */
function baseFactsOf(root: string, sha: string, file: string): FileFacts | undefined {
  const key = resolvePath(root)
  const text = gitOut(key, ['cat-file', 'blob', '--end-of-options', `${sha}:./${file}`])
  if (text === undefined) return undefined
  let memo = factMemo.get(key)
  if (!memo) factMemo.set(key, (memo = { folder: new SpecifierFolder(key), facts: new Map() }))
  return analyzeFacts(memo.folder, file, text)
}

function factsOf(root: string, file: string): FileFacts {
  const key = resolvePath(root)
  let text: string
  try {
    text = readFileSync(resolvePath(key, file), 'utf8')
  } catch {
    return { text: '', ...UNREADABLE } // unreadable: fail closed (coarse, never narrowed)
  }
  let memo = factMemo.get(key)
  const cached = memo?.facts.get(file)
  if (cached?.text === text) return cached
  // A rewritten file invalidates the folder's resolution cache too: start a fresh memo for this root.
  if (!memo || cached)
    factMemo.set(key, (memo = { folder: new SpecifierFolder(key), facts: new Map() }))
  const facts = analyzeFacts(memo.folder, file, text)
  memo.facts.set(file, facts)
  return facts
}

/** Observing exported names of one file; `all`: every name and its evaluation observe (fail closed). */
type Observed = { readonly kind: 'all' } | { readonly kind: 'names'; readonly names: Set<string> }
type Evaluation = Observed & { readonly evaluated: boolean }
const ALL: Evaluation = { kind: 'all', evaluated: true }
const NONE = (): Evaluation => ({ kind: 'names', names: new Set(), evaluated: false })

/**
 * Every file in `graph` whose runtime view observes a change to `changed` (the changed files themselves included),
 * narrowed through declaration-only barrels and facades per imported symbol. Demand-driven: only files an observing
 * edge reaches are parsed, and a sink (no importer) reaching a fully observing module is decided without parsing.
 * Callers intersect with their own graph-reach selection, so this only ever removes.
 */
export function symbolObservers(
  root: string,
  graph: Pick<ImportGraph, 'forward'>,
  changed: readonly string[],
  base: ChangeBase,
  diff: ReadonlySet<string>,
): Set<string> {
  const reverse = new Map<string, string[]>()
  for (const [from, tos] of graph.forward)
    for (const to of tos.keys()) {
      let list = reverse.get(to)
      if (!list) reverse.set(to, (list = []))
      list.push(from)
    }
  const changedSet = new Set(changed)
  const facts = (f: string): FileFacts => factsOf(root, f)
  const state = new Map<string, Observed>()
  const evalObs = new Set<string>()
  const observesAny = (f: string): boolean => {
    const o = state.get(f)
    return evalObs.has(f) || o?.kind === 'all' || (o !== undefined && o.names.size > 0)
  }
  // Structural export list (`undefined`: unresolvable, e.g. an `export *` cycle or an unreadable target).
  const exportMemo = new Map<string, ReadonlySet<string> | undefined>()
  const exportNames = (f: string, active = new Set<string>()): ReadonlySet<string> | undefined => {
    if (exportMemo.has(f)) return exportMemo.get(f)
    if (active.has(f) || !isCodeFile(f)) return undefined
    active.add(f)
    const x = facts(f)
    const out = new Set(x.localExports.keys())
    let resolved = !x.coarse
    for (const r of x.reexports) {
      if (!resolved) break
      if (r.kind === 'named') for (const p of r.pairs) out.add(p.exported)
      else if (r.kind === 'star-as') out.add(r.exported)
      else {
        const inner = exportNames(r.target, active)
        resolved = inner !== undefined // an unresolvable `export *` target: the export list is unknown
        for (const n of inner ?? []) if (n !== 'default') out.add(n)
      }
    }
    active.delete(f)
    const result = resolved ? out : undefined
    exportMemo.set(f, result)
    return result
  }
  const obsName = (t: string, name: string): boolean => {
    const o = state.get(t)
    if (o?.kind === 'all' || o?.names.has(name)) return true
    // An imported name the target does not resolve fails closed.
    return observesAny(t) && !exportNames(t)?.has(name)
  }
  // Re-export cycles fail closed: `f` reaches itself through `export ... from` edges.
  const cycleMemo = new Map<string, boolean>()
  const onReexportCycle = (f: string): boolean => {
    let hit = cycleMemo.get(f)
    if (hit !== undefined) return hit
    const seen = new Set<string>()
    const walk = facts(f).reexports.map(r => r.target)
    for (let t = walk.pop(); t !== undefined && !hit; t = walk.pop()) {
      hit = t === f
      if (!seen.has(t) && isCodeFile(t)) {
        seen.add(t)
        walk.push(...facts(t).reexports.map(r => r.target))
      }
    }
    cycleMemo.set(f, (hit ??= false))
    return hit
  }
  // A changed module's evaluation is unobservable only when it and its static import closure are declaration-only on
  // BOTH sides of the change: a deleted top-level effect (or a deleted import of an effectful module) leaves a
  // declaration-only head whose base evaluation tests still observed. Base side: a diff file reads its git object at
  // the base ref (unreadable or no base ref: observable); every other file is unchanged. A package's evaluation is
  // opaque but fixed by its install, so the closure may load packages only in the same sequence on both sides
  // (`packages`, depth-first in source order; a module already evaluated is cached, as in ESM).
  const pureEval = (
    f: string,
    side: (f: string) => FileFacts | undefined,
    active: Set<string>,
    packages: string[],
  ): boolean => {
    if (active.has(f)) return true
    active.add(f)
    const x = side(f)
    if (!x || !x.declarationOnly || x.coarse) return false
    return x.loads.every(l =>
      l.kind === 'package'
        ? packages.push(l.specifier) > 0
        : pureEval(l.target, side, active, packages),
    )
  }
  const diffSet = new Set([...diff, ...changed])
  const baseMemo = new Map<string, FileFacts | undefined>()
  let baseSha: { readonly sha: string | undefined } | undefined
  const baseSide = (f: string): FileFacts | undefined => {
    if (!diffSet.has(f)) return facts(f)
    if (base.kind === 'unknown') return undefined
    baseSha ??= { sha: mergeBaseOf(root, base.ref) }
    if (baseSha.sha === undefined) return undefined
    if (!baseMemo.has(f)) baseMemo.set(f, baseFactsOf(root, baseSha.sha, f))
    return baseMemo.get(f)
  }
  const pureChange = (c: string): boolean => {
    const head: string[] = []
    const prev: string[] = []
    return (
      pureEval(c, facts, new Set(), head) &&
      pureEval(c, baseSide, new Set(), prev) &&
      head.length === prev.length &&
      head.every((p, i) => p === prev[i])
    )
  }
  for (const c of changed) {
    state.set(c, { kind: 'all' })
    if (!isCodeFile(c) || !pureChange(c)) evalObs.add(c)
  }
  const evaluate = (f: string): Evaluation => {
    const edges = [...(graph.forward.get(f) ?? [])].filter(([t]) => observesAny(t))
    if (edges.length === 0) return NONE()
    if (!isCodeFile(f)) return ALL
    const sink = (reverse.get(f) ?? []).length === 0
    if (sink && edges.some(([t]) => evalObs.has(t) || state.get(t)?.kind === 'all')) return ALL
    const x = facts(f)
    const explained = new Set([...x.imports, ...x.reexports].map(i => i.target))
    // A path ref, regex-only edge, or dynamic load of an observing module cannot be narrowed.
    if (x.coarse || edges.some(([t, kind]) => kind !== 'import' || !explained.has(t))) return ALL
    let evaluated = false
    const observing = new Set<string>()
    for (const imp of x.imports) {
      if (!observesAny(imp.target)) continue
      if (evalObs.has(imp.target)) evaluated = true
      if (imp.kind === 'namespace') return ALL
      for (const b of imp.bindings) if (obsName(imp.target, b.imported)) observing.add(b.local)
    }
    const names = new Set<string>()
    for (const r of x.reexports) {
      if (!observesAny(r.target)) continue
      if (evalObs.has(r.target)) evaluated = true
      if (r.kind === 'star-as' || onReexportCycle(f)) return ALL
      if (r.kind === 'named') {
        for (const p of r.pairs) if (obsName(r.target, p.imported)) names.add(p.exported)
        continue
      }
      const o = state.get(r.target)
      const forwarded = o?.kind === 'all' ? exportNames(r.target) : o?.names
      if (!forwarded) return ALL // `export *` of a fully observing module with no resolvable export list
      for (const n of forwarded) if (n !== 'default') names.add(n)
    }
    if (!x.declarationOnly && (observing.size > 0 || evaluated || names.size > 0)) return ALL
    // Local identifier closure: a declaration mentioning an observing binding observes too (fixpoint).
    for (let before = -1; before !== observing.size;) {
      before = observing.size
      for (const u of x.units)
        if ([...u.refs].some(r => observing.has(r))) for (const n of u.declares) observing.add(n)
    }
    for (const [exported, local] of x.localExports) if (observing.has(local)) names.add(exported)
    return { kind: 'names', names, evaluated }
  }
  const queue: string[] = []
  const queued = new Set<string>()
  const enqueueImporters = (f: string): void => {
    for (const r of reverse.get(f) ?? [])
      if (!changedSet.has(r) && !queued.has(r)) {
        queued.add(r)
        queue.push(r)
      }
  }
  for (const c of changed) enqueueImporters(c)
  for (let i = 0; i < queue.length; i++) {
    const f = queue[i]
    queued.delete(f)
    const next = evaluate(f)
    const prev = state.get(f)
    const grew =
      (next.evaluated && !evalObs.has(f)) ||
      (next.kind === 'all'
        ? prev?.kind !== 'all'
        : prev?.kind !== 'all' && [...next.names].some(n => !prev?.names.has(n)))
    if (!grew) continue
    if (next.evaluated) evalObs.add(f)
    state.set(f, next.kind === 'all' ? { kind: 'all' } : { kind: 'names', names: next.names })
    enqueueImporters(f)
  }
  return new Set([...changed, ...[...state.keys()].filter(observesAny)])
}

/**
 * The test-impact wiring hook: `reach(seeds)` is the selector's graph reach (distributive over a seed union). Only the
 * reach of changed, scanned code seeds is narrowed to symbol observers; every other seed (data, shell entry, deleted
 * ghost, directory root, guard, kernel manifest) keeps its full reach. Never adds a file to `reach(seeds)`.
 */
export function narrowClosureTests(
  root: string,
  graph: Pick<ImportGraph, 'forward'>,
  changed: readonly string[],
  base: ChangeBase,
  seeds: ReadonlySet<string>,
  reach: (seeds: ReadonlySet<string>) => ReadonlySet<string>,
): Set<string> {
  const changedSet = new Set(changed)
  const code = new Set(
    [...seeds].filter(s => changedSet.has(s) && isCodeFile(s) && graph.forward.has(s)),
  )
  if (code.size === 0) return new Set(reach(seeds))
  const observers = symbolObservers(root, graph, [...code], base, changedSet)
  const kept = new Set(reach(new Set([...seeds].filter(s => !code.has(s)))))
  for (const f of reach(code)) if (observers.has(f)) kept.add(f)
  return kept
}
