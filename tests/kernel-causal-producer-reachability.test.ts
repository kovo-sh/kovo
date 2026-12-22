/**
 * Every registered causal effect / premise module under `src/server/kernel/causal/` must be reachable from a
 * production producer under `src/server/verify/coding-prove/` — a kernel module nothing in the prove layer can feed
 * is dead verification surface (it can never CONFIRM a live finding, only pass its own unit tests).
 *
 * Reachability is a symbol-resolved static import graph built from per-file `ts.createSourceFile` parses (no
 * `ts.createProgram`): an import of `X` from a barrel (`kernel/index.ts`, `adapters/index.ts`, ...) is followed through
 * its `export { X } from` / `export * from` chain to the file that defines `X`, so a barrel never makes every module it
 * re-exports reachable. Walks start at every non-test `coding-prove/**` file and follow kernel-internal edges. The
 * generated kind-keyed registry (`effects/generated-effects-index.ts`) is NOT traversed: reaching the dispatcher only
 * proves that *some* claim can be evaluated, never that a producer emits this module's `kind`.
 *
 * `UNWIRED_ALLOWLIST` is shrink-only: an entry that gains a live `coding-prove/` path fails until it is deleted, and a
 * new registered module with no producer path fails immediately.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import test from 'node:test'
import ts from 'typescript-v6'

const ROOT = resolve(import.meta.dirname, '..')
const CAUSAL = 'src/server/kernel/causal'
const PROVE = 'src/server/verify/coding-prove'
const KERNEL = 'src/server/kernel/'
/**
 * Kind/family-keyed dispatchers. Reaching one proves only that SOME claim can be evaluated, never that a producer emits
 * this module's `kind`/`family`, so the walk never traverses out of them (traversing would make every module they
 * switch over trivially "reachable").
 */
const DISPATCH_HUBS: ReadonlySet<string> = new Set([
  `${CAUSAL}/effects/generated-effects-index.ts`,
  `${CAUSAL}/evaluator.ts`,
  `${CAUSAL}/adapters/causal-request-sealer.ts`,
])

/**
 * Shrink-only: registered modules with no static `coding-prove/` producer path on `main` at `1a2de06fbe` (each is
 * reached only through a dispatch hub above). Delete an entry the moment its producer lands; never add one.
 * (`wire-role-dominance-premise.ts` is NOT here: `oracles/intra_tenant_rbac.projector.ts` reaches it through
 * `kernel/oracles/intra-tenant-rbac-primitives.ts` -> `rbac-dynamic-premise-eval.ts`.)
 */
const UNWIRED_ALLOWLIST: ReadonlySet<string> = new Set([
  `${CAUSAL}/db-row-insert-stage.ts`,
  `${CAUSAL}/effects/exported-artifact-read-effect.ts`,
  `${CAUSAL}/effects/retained-read-effect.ts`,
  `${CAUSAL}/effects/tenancy-canary-effect.ts`,
])

type ImportEdge = { readonly spec: string; readonly names: 'all' | readonly string[] }
type ReExport = { readonly spec: string; readonly names: 'all' | ReadonlyMap<string, string> }
type Parsed = {
  readonly imports: readonly ImportEdge[]
  readonly reExports: readonly ReExport[]
  readonly localExports: ReadonlySet<string>
}

const rel = (abs: string): string => relative(ROOT, abs).split('\\').join('/')

const walkTs = (dir: string): string[] =>
  readdirSync(join(ROOT, dir), { withFileTypes: true }).flatMap(e =>
    e.isDirectory()
      ? walkTs(`${dir}/${e.name}`)
      : e.name.endsWith('.ts')
        ? [`${dir}/${e.name}`]
        : [],
  )

const isTestFile = (file: string): boolean =>
  /\.test\.ts$/.test(file) || file.split('/').includes('__tests__')

const resolveSpec = (from: string, spec: string): string | null => {
  if (!spec.startsWith('.')) return null
  const abs = resolve(ROOT, dirname(from), spec)
  for (const candidate of [abs, `${abs}.ts`, join(abs, 'index.ts')])
    if (existsSync(candidate) && statSync(candidate).isFile()) return rel(candidate)
  return null
}

const parsedCache = new Map<string, Parsed>()
const parse = (file: string): Parsed => {
  const hit = parsedCache.get(file)
  if (hit) return hit
  const sf = ts.createSourceFile(
    file,
    readFileSync(join(ROOT, file), 'utf8'),
    ts.ScriptTarget.Latest,
    false,
  )
  const imports: ImportEdge[] = []
  const reExports: ReExport[] = []
  const localExports = new Set<string>()
  const hasExport = (n: ts.Node): boolean =>
    ts.canHaveModifiers(n) &&
    (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)
  const visitDynamic = (n: ts.Node): void => {
    if (
      ts.isCallExpression(n) &&
      n.expression.kind === ts.SyntaxKind.ImportKeyword &&
      n.arguments[0] &&
      ts.isStringLiteral(n.arguments[0])
    )
      imports.push({ spec: n.arguments[0].text, names: 'all' })
    ts.forEachChild(n, visitDynamic)
  }
  // `import { a as b } from './x'; export { b }` re-exports `a` from `./x` (local name -> its import origin).
  const importedBindings = new Map<
    string,
    { readonly spec: string; readonly name: string | null }
  >()
  const localReExports: { readonly exported: string; readonly local: string }[] = []
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier)) {
      const spec = st.moduleSpecifier.text
      const clause = st.importClause
      const bindings = clause?.namedBindings
      if (clause?.name) importedBindings.set(clause.name.text, { spec, name: 'default' })
      if (bindings && ts.isNamespaceImport(bindings))
        importedBindings.set(bindings.name.text, { spec, name: null })
      else
        for (const e of bindings?.elements ?? [])
          importedBindings.set(e.name.text, { spec, name: (e.propertyName ?? e.name).text })
      const names =
        !clause || clause.name || (bindings && ts.isNamespaceImport(bindings))
          ? 'all'
          : (bindings?.elements.map(e => (e.propertyName ?? e.name).text) ?? [])
      imports.push({ spec, names })
    } else if (
      ts.isExportDeclaration(st) &&
      !st.moduleSpecifier &&
      st.exportClause &&
      ts.isNamedExports(st.exportClause)
    ) {
      for (const e of st.exportClause.elements)
        localReExports.push({ exported: e.name.text, local: (e.propertyName ?? e.name).text })
    } else if (
      ts.isExportDeclaration(st) &&
      st.moduleSpecifier &&
      ts.isStringLiteral(st.moduleSpecifier)
    ) {
      const clause = st.exportClause
      if (!clause || ts.isNamespaceExport(clause))
        reExports.push({ spec: st.moduleSpecifier.text, names: 'all' })
      else
        reExports.push({
          spec: st.moduleSpecifier.text,
          names: new Map(clause.elements.map(e => [e.name.text, (e.propertyName ?? e.name).text])),
        })
    } else if (hasExport(st)) {
      if (ts.isVariableStatement(st))
        for (const d of st.declarationList.declarations) {
          if (ts.isIdentifier(d.name)) localExports.add(d.name.text)
        }
      else if ('name' in st && st.name && ts.isIdentifier(st.name as ts.Node))
        localExports.add((st.name as ts.Identifier).text)
    }
  }
  for (const { exported, local } of localReExports) {
    const origin = importedBindings.get(local)
    if (!origin) localExports.add(exported)
    else if (origin.name === null) localExports.add(exported) // `import * as ns; export { ns }`: the barrel owns it
    else reExports.push({ spec: origin.spec, names: new Map([[exported, origin.name]]) })
  }
  visitDynamic(sf)
  const parsed: Parsed = { imports, reExports, localExports }
  parsedCache.set(file, parsed)
  return parsed
}

/** Files that define `name` as seen through `file`'s export surface (follows re-export chains). */
const definersOf = (file: string, name: string, seen = new Set<string>()): string[] => {
  const key = `${file}#${name}`
  if (seen.has(key)) return []
  seen.add(key)
  const p = parse(file)
  if (p.localExports.has(name)) return [file]
  const out: string[] = []
  for (const re of p.reExports) {
    const target = resolveSpec(file, re.spec)
    if (!target) continue
    if (re.names === 'all') out.push(...definersOf(target, name, seen))
    else {
      const original = re.names.get(name)
      if (original !== undefined) out.push(...definersOf(target, original, seen))
    }
  }
  return out
}

/** Kernel files one hop from `file`, symbol-resolved through barrels. */
const kernelEdges = (file: string): string[] => {
  const out = new Set<string>()
  for (const edge of parse(file).imports) {
    const target = resolveSpec(file, edge.spec)
    if (!target || !target.startsWith(KERNEL)) continue
    if (edge.names === 'all') out.add(target)
    else
      for (const name of edge.names) {
        const defs = definersOf(target, name)
        // An unresolvable name (e.g. a `declare` re-shape) fails toward reachability of the imported file itself.
        for (const d of defs.length ? defs : [target]) out.add(d)
      }
  }
  return [...out]
}

/** BFS from every production `coding-prove/` file; returns each reached kernel file's predecessor. */
const reachFromProve = (): ReadonlyMap<string, string> => {
  const parent = new Map<string, string>()
  const queue = walkTs(PROVE).filter(f => !isTestFile(f))
  for (const f of queue) parent.set(f, '')
  while (queue.length) {
    const f = queue.shift() as string
    if (DISPATCH_HUBS.has(f)) continue
    for (const next of kernelEdges(f)) {
      if (parent.has(next)) continue
      parent.set(next, f)
      queue.push(next)
    }
  }
  return parent
}

const registeredModules = (): string[] => [
  ...readdirSync(join(ROOT, CAUSAL, 'effects'))
    .filter(f => f.endsWith('-effect.ts'))
    .map(f => `${CAUSAL}/effects/${f}`),
  ...readdirSync(join(ROOT, CAUSAL))
    .filter(f => f.endsWith('-premise.ts') || f === 'db-row-insert-stage.ts')
    .map(f => `${CAUSAL}/${f}`),
]

const chain = (parent: ReadonlyMap<string, string>, file: string): string => {
  const hops: string[] = []
  for (let c: string | undefined = file; c; c = parent.get(c)) hops.push(c)
  return hops.join(' <- ')
}

test('every registered causal effect/premise module has a production coding-prove producer path', () => {
  const parent = reachFromProve()
  const modules = registeredModules()
  assert.ok(
    modules.length > 0,
    'expected registered causal effect/premise modules under src/server/kernel/causal',
  )
  const newlyUnwired = modules.filter(m => !parent.has(m) && !UNWIRED_ALLOWLIST.has(m))
  assert.deepEqual(
    newlyUnwired,
    [],
    `kernel causal modules with no static producer path from ${PROVE}/** (wire a producer; the allowlist is shrink-only)`,
  )
})

test('the unwired allowlist is shrink-only: every entry still exists and still lacks a producer path', () => {
  const parent = reachFromProve()
  const modules = new Set(registeredModules())
  for (const entry of UNWIRED_ALLOWLIST) {
    assert.ok(
      modules.has(entry),
      `${entry} is no longer a registered module: delete it from UNWIRED_ALLOWLIST`,
    )
    assert.ok(
      !parent.has(entry),
      `${entry} now has a live producer path (${chain(parent, entry)}): delete it from UNWIRED_ALLOWLIST`,
    )
  }
})

test('dispatch hubs exist, are reached, and never forward reachability', () => {
  const parent = reachFromProve()
  for (const hub of DISPATCH_HUBS) {
    assert.ok(existsSync(join(ROOT, hub)), `${hub} no longer exists: delete it from DISPATCH_HUBS`)
    assert.ok(
      parent.has(hub),
      `${hub} is no longer reached from ${PROVE}: delete it from DISPATCH_HUBS`,
    )
  }
  for (const [file, from] of parent)
    assert.ok(!DISPATCH_HUBS.has(from), `${file} was reached through dispatch hub ${from}`)
})

test('a barrel import resolves to the defining file, not to every module the barrel re-exports', () => {
  const barrel = 'src/server/kernel/index.ts'
  assert.ok(parse(barrel).reExports.length > 0, `${barrel} is expected to be a re-export barrel`)
  const viaBarrel = walkTs(PROVE)
    .filter(f => !isTestFile(f))
    .flatMap(f => parse(f).imports.filter(e => resolveSpec(f, e.spec) === barrel))
    .flatMap(e => (e.names === 'all' ? [] : e.names))
  assert.ok(viaBarrel.length > 0, `expected ${PROVE} to import named symbols from ${barrel}`)
  for (const name of viaBarrel) {
    const defs = definersOf(barrel, name)
    assert.ok(defs.length > 0, `${name} (imported from ${barrel}) resolves to a defining file`)
    assert.ok(
      !defs.includes(barrel) || parse(barrel).localExports.has(name),
      `${name} resolved past the barrel`,
    )
  }
})
