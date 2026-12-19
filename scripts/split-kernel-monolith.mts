#!/usr/bin/env node
/**
 * split-kernel-monolith — deterministic `$0` TS-AST codemod for pure verbatim `Kernel-move:` splits
 * (C63-SPLIT-SPEED-A-AST-CODEMOD).
 *
 *   node scripts/split-kernel-monolith.mts <sourceFile> --target-dir <dir> --prefix <prefix>
 *     --milestone <c63-w1z> [--max-lines 700] [--plan <plan.json>] [--wave W5] [--root <dir>]
 *     [--dry-run | --write]
 *
 * Algorithm (zero LLM, zero heuristics):
 *   1. Parse `<sourceFile>` with `typescript-v6`; collect top-level imports, local export lists,
 *      pass-through re-exports and declaration units (overloads / merged declarations share a unit).
 *   2. Resolve every identifier inside each unit with a single-file `noLib` / `noResolve` checker,
 *      so shadowed locals never create edges, and build the unit -> unit / unit -> import graph.
 *   3. Tarjan SCCs -> Kahn topological order (dependencies first, ties by source order) -> greedy
 *      packing into buckets of `<= --max-lines`. A single SCC larger than the budget keeps its own
 *      bucket verbatim (`oversized`). Every dependency lands in an earlier-or-same bucket, so the
 *      bucket import graph is a DAG by construction (re-asserted before emission). Module-init
 *      effect units are chained in source order (ordering-only edges) and the shim requests every
 *      bucket in ascending order, so ES-module evaluation replays the effects 1-for-1.
 *   4. Each bucket copies its declarations VERBATIM from the source slice (leading comments
 *      included); the only edit is an inserted `export ` keyword where a later bucket or the shim
 *      needs the binding. Imports are filtered to the bindings the bucket references, with relative
 *      specifiers rebased from the source directory to `--target-dir`.
 *   5. `<sourceFile>` becomes a pure re-export shim; `scripts/path-moves.d/<prefix>.json` records the
 *      1:N split (`liveShimUntil: <milestone>`), validated by `parseMoveLedger`.
 *   6. Before anything is written, `verifyKernelMoveAst` must accept base (monolith) -> head (shim +
 *      buckets) as a pure declaration move; any violation fails closed (exit 2).
 *
 * `--dry-run` (default) prints the JSON bucket summary without writing; `--write` emits all files and
 * refuses to overwrite existing bucket / ledger files. Inputs the codemod cannot move verbatim
 * (side-effect imports, top-level statements, `export default`, `import x = require()`, global
 * augmentations, relative dynamic imports / `import.meta` when the directory changes) fail closed.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, posix, relative, resolve } from 'node:path'
import ts from 'typescript-v6'
import {
  formatKernelMoveViolations,
  isModuleInitEffectStatement,
  verifyKernelMoveAst,
} from './lib/kernel-move-ast.ts'
import type { KernelMoveFilePair } from './lib/kernel-move-ast.ts'
import { inspectReexportShimSource, parseMoveLedger } from './lib/path-aliases.ts'
import type { PathMoveEntry } from './lib/path-aliases.ts'
import {
  assertRelocatable,
  buildReferenceGraph,
  buildSourceModel,
  SplitError,
  tarjan,
  topoOrder,
} from './lib/split-kernel-monolith-graph.mts'
import type {
  ImportBinding,
  ImportModel,
  ReferenceGraph,
  SourceModel,
  StmtSlice,
  Unit,
} from './lib/split-kernel-monolith-graph.mts'

const PRINT_WIDTH = 100
const MILESTONE_RE = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)+$/
const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/
const WAVE_RE = /^W\d+(?:-[A-Z][A-Z0-9]*)?$/
const LEDGER_DROP_IN_DIR = 'scripts/path-moves.d'

interface CliOptions {
  source: string
  targetDir: string
  prefix: string
  milestone: string
  maxLines: number
  plan: string | null
  wave: string
  root: string
  write: boolean
}

interface BucketModel {
  readonly index: number
  readonly units: Unit[]
  readonly sccCount: number
  oversized: boolean
  name: string
  rel: string
  text: string
  lines: number
  dependsOn: number[]
  internalEdges: number
  crossEdgesOut: number
}

// ---------------------------------------------------------------------------------------------
// CLI parsing
// ---------------------------------------------------------------------------------------------

function parseArgs(argv: readonly string[]): CliOptions {
  const o: CliOptions = {
    ...{ source: '', targetDir: '', prefix: '', milestone: '', maxLines: 700, plan: null },
    ...{ wave: 'W5', root: process.cwd(), write: false },
  }
  let dryRun = false
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    const value = (): string => {
      const v = argv[++i]
      if (v === undefined || v.startsWith('--')) throw new SplitError(`${arg} requires a value`)
      return v
    }
    if (arg === '--target-dir') o.targetDir = value()
    else if (arg === '--prefix') o.prefix = value()
    else if (arg === '--milestone') o.milestone = value()
    else if (arg === '--max-lines') o.maxLines = Number(value())
    else if (arg === '--plan') o.plan = value()
    else if (arg === '--wave') o.wave = value()
    else if (arg === '--root') o.root = resolve(value())
    else if (arg === '--dry-run') dryRun = true
    else if (arg === '--write') o.write = true
    else if (arg.startsWith('--')) throw new SplitError(`unknown flag ${arg}`)
    else if (o.source) throw new SplitError(`unexpected extra positional argument '${arg}'`)
    else o.source = arg
  }
  if (!o.source) throw new SplitError('missing <sourceFile>')
  if (!o.targetDir) throw new SplitError('missing --target-dir <dir>')
  if (!SLUG_RE.test(o.prefix))
    throw new SplitError(`--prefix must be kebab-case (got '${o.prefix}')`)
  if (!MILESTONE_RE.test(o.milestone)) {
    throw new SplitError(
      `--milestone must be a kebab-case milestone id like c63-w1z (got '${o.milestone}')`,
    )
  }
  if (!Number.isInteger(o.maxLines) || o.maxLines < 20) {
    throw new SplitError('--max-lines must be an integer >= 20')
  }
  if (!WAVE_RE.test(o.wave))
    throw new SplitError(`--wave must look like W5 or W4-D (got '${o.wave}')`)
  if (dryRun && o.write) throw new SplitError('--dry-run and --write are mutually exclusive')
  return o
}

function repoRel(root: string, abs: string, label: string): string {
  const rel = relative(root, abs).split('\\').join('/')
  if (rel === '' || rel.startsWith('../') || rel === '..' || isAbsolute(rel)) {
    throw new SplitError(`${label} '${abs}' must live inside --root '${root}'`)
  }
  return rel
}

const countLines = (s: string): number => s.split('\n').length

function unitLines(u: Unit): number {
  return u.slices.reduce((n, s) => n + countLines(s.text) + 1, 0)
}

/**
 * Ordering-only edges chaining every module-init-effect unit to the previous one in source order.
 * Topo order, packing, and the ascending shim request order then make the ES-module DFS post-order
 * of the buckets replay the monolith's effects 1-for-1 (no import is emitted for these edges).
 */
function effectOrderEdges(
  model: SourceModel,
  edges: ReferenceGraph['edges'],
): ReferenceGraph['edges'] {
  const out: ReferenceGraph['edges'] = new Map([...edges].map(([id, m]) => [id, new Map(m)]))
  let prev: Unit | null = null
  for (const u of model.units) {
    if (!u.slices.some(sl => isModuleInitEffectStatement(sl.stmt))) continue
    if (prev && !out.get(u.id)!.has(prev.id)) out.get(u.id)!.set(prev.id, new Set())
    prev = u
  }
  return out
}

function pack(order: Unit[][], budget: number): Array<{ units: Unit[]; sccCount: number }> {
  const buckets: Array<{ units: Unit[]; sccCount: number; lines: number }> = []
  for (const scc of order) {
    const lines = scc.reduce((n, u) => n + unitLines(u), 0)
    const cur = buckets.at(-1)
    if (cur && cur.lines + lines <= budget) {
      cur.units.push(...scc)
      cur.sccCount++
      cur.lines += lines
    } else buckets.push({ units: [...scc], sccCount: 1, lines })
  }
  return buckets.map(b => ({ units: b.units.sort((x, y) => x.id - y.id), sccCount: b.sccCount }))
}

// ---------------------------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------------------------

function braceList(prefix: string, items: readonly string[], suffix: string): string {
  const one = `${prefix}{ ${items.join(', ')} }${suffix}`
  if (one.length <= PRINT_WIDTH) return one
  return `${prefix}{\n${items.map(i => `  ${i},\n`).join('')}}${suffix}`
}

function rebaseSpec(spec: string, fromDir: string, toDir: string): string {
  if (spec !== '.' && spec !== '..' && !spec.startsWith('./') && !spec.startsWith('../'))
    return spec
  if (fromDir === toDir) return spec
  const rel = posix.relative(toDir, posix.join(fromDir, spec))
  return rel.startsWith('.') ? rel : `./${rel}`
}

function renderImport(m: ImportModel, used: readonly ImportBinding[], spec: string): string {
  const def = used.find(b => b.kind === 'default')
  const ns = used.find(b => b.kind === 'namespace')
  const named = used.filter(b => b.kind === 'named')
  const clauseType = m.clauseTypeOnly || (!def && !ns && named.every(b => b.typeOnly))
  const kw = clauseType ? 'import type ' : 'import '
  const from = ` from '${spec}'${m.attributes}`
  const heads = [def?.local, ns ? `* as ${ns.local}` : undefined].filter(h => h !== undefined)
  if (named.length === 0) return `${kw}${heads.join(', ')}${from}`
  const items = named.map(b => (clauseType || !b.typeOnly ? b.nameText : `type ${b.nameText}`))
  return braceList(`${kw}${heads.map(h => `${h}, `).join('')}`, items, from)
}

function renderSlice(s: StmtSlice, sf: ts.SourceFile, addExport: boolean): string {
  if (!addExport || s.exported) return s.text
  const at = s.stmt.getStart(sf) - s.start
  return `${s.text.slice(0, at)}export ${s.text.slice(at)}`
}

interface RenderContext {
  readonly model: SourceModel
  readonly graph: ReferenceGraph
  readonly buckets: BucketModel[]
  readonly sourceDir: string
  readonly targetDir: string
  readonly ext: string
}

function renderBucket(b: BucketModel, ctx: RenderContext): void {
  const { model, graph } = ctx
  const used = new Set<ImportBinding>()
  const cross = new Map<number, Map<string, boolean>>()
  b.internalEdges = 0
  b.crossEdgesOut = 0
  for (const u of b.units) {
    for (const ib of graph.usedImports.get(u.id)!) used.add(ib)
    for (const [to, names] of graph.edges.get(u.id)!) {
      const target = model.units[to]!
      if (target.bucket === b.index) {
        b.internalEdges++
        continue
      }
      if (target.bucket > b.index)
        throw new SplitError('internal: bucket DAG violated (forward edge)')
      b.crossEdgesOut++
      const list = cross.get(target.bucket) ?? new Map<string, boolean>()
      for (const n of names) list.set(n, target.typeOnly)
      cross.set(target.bucket, list)
    }
  }
  const lines: string[] = []
  for (const m of model.imports) {
    const mine = m.bindings.filter(x => used.has(x))
    if (mine.length > 0)
      lines.push(renderImport(m, mine, rebaseSpec(m.spec, ctx.sourceDir, ctx.targetDir)))
  }
  b.dependsOn = [...cross.keys()].sort((x, y) => x - y)
  for (const dep of b.dependsOn) {
    const names = [...cross.get(dep)!.entries()]
    const allTypes = names.every(([, t]) => t)
    const items = names.map(([n, t]) => (t && !allTypes ? `type ${n}` : n))
    const from = ` from './${ctx.buckets[dep]!.name}${ctx.ext}'`
    lines.push(braceList(allTypes ? 'import type ' : 'import ', items, from))
  }
  const body: string[] = []
  let prevIndex = -2
  for (const s of b.units
    .flatMap(u => u.slices.map(sl => ({ sl, u })))
    .sort((x, y) => x.sl.index - y.sl.index)) {
    const sep =
      body.length === 0 ? '' : s.sl.index === prevIndex + 1 && !s.sl.blankBefore ? '\n' : '\n\n'
    body.push(sep, renderSlice(s.sl, model.sf, s.u.needsExport))
    prevIndex = s.sl.index
  }
  b.text = `${lines.length > 0 ? `${lines.join('\n')}\n\n` : ''}${body.join('')}\n`
  b.lines = countLines(b.text) - 1
}

function renderShim(ctx: RenderContext, sourceBase: string, milestone: string): string {
  const groups = new Map<string, { values: string[]; types: string[] }>()
  const add = (spec: string, item: string, typeOnly: boolean): void => {
    const g = groups.get(spec) ?? { values: [], types: [] }
    ;(typeOnly ? g.types : g.values).push(item)
    groups.set(spec, g)
  }
  // Request every bucket first, in ascending order (even export-less ones, via `export {} from`):
  // each bucket only imports earlier buckets, so ES evaluation runs bucket 1..k in order.
  const bucketSpec = (b: BucketModel): string => {
    const dest = posix.relative(ctx.sourceDir, posix.join(ctx.targetDir, b.name))
    return `${dest.startsWith('.') ? dest : `./${dest}`}${ctx.ext}`
  }
  for (const b of ctx.buckets) groups.set(bucketSpec(b), { values: [], types: [] })
  const nsLines: string[] = []
  for (const e of ctx.model.shimExports) {
    const item = e.local === e.exported ? e.local : `${e.local} as ${e.exported}`
    if ('unit' in e.target) {
      add(bucketSpec(ctx.buckets[e.target.unit.bucket]!), item, e.typeOnly)
      continue
    }
    const b = e.target.binding
    const kw = e.typeOnly ? 'export type' : 'export'
    if (b.kind === 'namespace') nsLines.push(`${kw} * as ${e.exported} from '${b.model.spec}'`)
    else
      add(
        b.model.spec,
        b.importedName === e.exported ? e.exported : `${b.importedName} as ${e.exported}`,
        e.typeOnly,
      )
  }
  const out: string[] = []
  if (ctx.model.header) out.push(ctx.model.header)
  out.push(
    `// Live re-export shim of the verbatim ${sourceBase} split (liveShimUntil ${milestone}).`,
  )
  for (const [spec, g] of groups) {
    if (g.values.length > 0) out.push(braceList('export ', g.values, ` from '${spec}'`))
    if (g.types.length > 0) out.push(braceList('export type ', g.types, ` from '${spec}'`))
    if (g.values.length === 0 && g.types.length === 0) out.push(`export {} from '${spec}'`)
  }
  out.push(...nsLines, ...ctx.model.passthrough)
  return `${out.join('\n')}\n`
}

// ---------------------------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------------------------

function loadPlanNames(planPath: string, root: string, expected: number): string[] {
  const abs = resolve(root, planPath)
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(abs, 'utf8'))
  } catch (err) {
    throw new SplitError(
      `--plan ${planPath}: unreadable or invalid JSON (${(err as Error).message})`,
    )
  }
  const names = (raw as { bucketNames?: unknown } | null)?.bucketNames
  if (!Array.isArray(names) || names.some(n => typeof n !== 'string' || !SLUG_RE.test(n))) {
    throw new SplitError(`--plan ${planPath}: expected {"bucketNames": [<kebab-case>, ...]}`)
  }
  if (names.length !== expected) {
    throw new SplitError(
      `--plan ${planPath}: ${names.length} bucketNames for ${expected} buckets (run --dry-run first)`,
    )
  }
  if (new Set(names).size !== names.length)
    throw new SplitError(`--plan ${planPath}: duplicate bucketNames`)
  return names as string[]
}

function main(argv: readonly string[]): number {
  const t0 = performance.now()
  const opts = parseArgs(argv)
  const sourceAbs = resolve(opts.root, opts.source)
  const sourceRel = repoRel(opts.root, sourceAbs, 'sourceFile')
  const targetRelDir = repoRel(opts.root, resolve(opts.root, opts.targetDir), '--target-dir')
  if (!existsSync(sourceAbs)) throw new SplitError(`sourceFile '${sourceRel}' does not exist`)
  if (!/\.(?:ts|mts|cts)$/.test(sourceRel))
    throw new SplitError('sourceFile must be a .ts/.mts/.cts module')
  const original = readFileSync(sourceAbs, 'utf8')
  const model = buildSourceModel(sourceRel, original)
  if (model.units.length === 0)
    throw new SplitError(`${sourceRel}: no movable top-level declarations`)
  const sourceDir = posix.dirname(sourceRel)
  if (sourceDir !== targetRelDir) assertRelocatable(model)
  const graph = buildReferenceGraph(model, sourceAbs)
  const orderEdges = effectOrderEdges(model, graph.edges)
  const order = topoOrder(tarjan(model.units, orderEdges), orderEdges)
  const ext = model.imports.some(m => m.spec.startsWith('.') && m.spec.endsWith('.js'))
    ? '.js'
    : '.ts'

  let reserve = 0
  let buckets: BucketModel[] = []
  for (;;) {
    buckets = pack(order, opts.maxLines - reserve).map((p, index) => ({
      ...{ index, units: p.units, sccCount: p.sccCount, oversized: false, name: String(index + 1) },
      ...{ rel: '', text: '', lines: 0, dependsOn: [], internalEdges: 0, crossEdgesOut: 0 },
    }))
    for (const b of buckets) for (const u of b.units) u.bucket = b.index
    for (const u of model.units) {
      const shimmed = model.shimExports.some(e => 'unit' in e.target && e.target.unit === u)
      const crossRef = model.units.some(
        o => o.bucket !== u.bucket && graph.edges.get(o.id)!.has(u.id),
      )
      u.needsExport = shimmed || crossRef
    }
    const names = opts.plan ? loadPlanNames(opts.plan, opts.root, buckets.length) : null
    for (const b of buckets) {
      b.name = `${opts.prefix}-${names ? names[b.index]! : b.name}`
      b.rel = posix.join(targetRelDir, `${b.name}.ts`)
    }
    const ctx: RenderContext = { model, graph, buckets, sourceDir, targetDir: targetRelDir, ext }
    for (const b of buckets) renderBucket(b, ctx)
    for (const b of buckets) b.oversized = b.sccCount === 1 && b.lines > opts.maxLines
    const overflow = Math.max(
      0,
      ...buckets.filter(b => !b.oversized).map(b => b.lines - opts.maxLines),
    )
    if (overflow === 0) break
    reserve += overflow
    if (reserve >= opts.maxLines)
      throw new SplitError('import overhead exceeds --max-lines; raise --max-lines')
  }
  const ctx: RenderContext = { model, graph, buckets, sourceDir, targetDir: targetRelDir, ext }
  const shimText = renderShim(ctx, posix.basename(sourceRel), opts.milestone)
  const shimCheck = inspectReexportShimSource(shimText, sourceRel)
  if (!shimCheck.ok)
    throw new SplitError(`generated shim is not a pure re-export shim: ${shimCheck.reason}`)
  if (buckets.some(b => b.rel === sourceRel))
    throw new SplitError('a bucket file would overwrite the sourceFile')

  const files = new Map<string, KernelMoveFilePair>([
    [sourceRel, { base: original, head: shimText }],
  ])
  for (const b of buckets) files.set(b.rel, { base: null, head: b.text })
  const verdict = verifyKernelMoveAst({
    files,
    baseKernelFiles: new Set(),
    headKernelFiles: new Set(),
  })
  // The verifier is the authority: a plan it rejects (e.g. an effectful top-level initializer,
  // which may never change files under `Kernel-move:`) is reported by --dry-run, refused by --write.
  const violations = formatKernelMoveViolations(verdict)
  if (opts.write && !verdict.ok) {
    throw new SplitError(
      `AST identity check failed (nothing written):\n  ${violations.join('\n  ')}`,
    )
  }

  const ledgerRel = posix.join(LEDGER_DROP_IN_DIR, `${opts.prefix}.json`)
  const moves: PathMoveEntry[] = buckets.map(b => {
    const symbols = model.shimExports.flatMap(e =>
      'unit' in e.target && e.target.unit.bucket === b.index ? [e.local] : [],
    )
    return {
      ...{
        from: sourceRel,
        to: b.rel,
        wave: opts.wave,
        shimExpiresWave: opts.wave,
        kind: 'split' as const,
      },
      ...{
        liveShimUntil: opts.milestone,
        ...(symbols.length > 0 ? { symbols: [...new Set(symbols)] } : {}),
      },
    }
  })
  const ledger = parseMoveLedger({ version: 1, moves }, ledgerRel)

  if (opts.write) {
    for (const rel of [...buckets.map(b => b.rel), ledgerRel]) {
      if (existsSync(resolve(opts.root, rel)))
        throw new SplitError(`refusing to overwrite existing ${rel}`)
    }
    const emit = (rel: string, text: string): void => {
      mkdirSync(dirname(resolve(opts.root, rel)), { recursive: true })
      writeFileSync(resolve(opts.root, rel), text)
    }
    for (const b of buckets) emit(b.rel, b.text)
    emit(sourceRel, shimText)
    emit(ledgerRel, `${JSON.stringify(ledger, null, 2)}\n`)
  }

  const edgeCount = [...graph.edges.values()].reduce((n, m) => n + m.size, 0)
  const summary = {
    ...{ mode: opts.write ? 'write' : 'dry-run', source: sourceRel, targetDir: targetRelDir },
    ...{ prefix: opts.prefix, milestone: opts.milestone, maxLines: opts.maxLines },
    ...{ declarations: model.units.length, sccs: order.length, edges: edgeCount, acyclic: true },
    crossBucketEdges: buckets.reduce((n, b) => n + b.crossEdgesOut, 0),
    writable: verdict.ok,
    astIdentity: {
      ok: verdict.ok,
      movedDeclarations: verdict.movedDeclarations.length,
      violations,
    },
    buckets: buckets.map(b => ({
      ...{ file: b.rel, lines: b.lines, declarations: b.units.length, sccs: b.sccCount },
      ...{ oversized: b.oversized, exports: b.units.filter(u => u.needsExport).length },
      ...{ dependsOn: b.dependsOn.map(d => buckets[d]!.rel), internalEdges: b.internalEdges },
      crossEdgesOut: b.crossEdgesOut,
    })),
    shim: { file: sourceRel, lines: countLines(shimText) - 1, reexports: model.shimExports.length },
    ledger: { file: ledgerRel, entries: ledger.moves.length },
    elapsedMs: Math.round(performance.now() - t0),
  }
  process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`)
  if (!verdict.ok) {
    process.stderr.write(
      `split-kernel-monolith: plan is NOT writable (${violations.length} AST-identity violation(s))\n`,
    )
  }
  return 0
}

if (import.meta.main) {
  try {
    process.exit(main(process.argv.slice(2)))
  } catch (err) {
    if (!(err instanceof SplitError)) throw err
    process.stderr.write(`split-kernel-monolith: ${err.message}\n`)
    process.exit(2)
  }
}
