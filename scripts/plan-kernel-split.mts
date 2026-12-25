#!/usr/bin/env node
/**
 * `$0` TS-AST split planner for pure `Kernel-move:` monolith splits (C63-SPLIT-ACCEL-1).
 *
 * Parses one file (syntax only, no `ts.Program`), builds the intra-file declaration dependency graph (value AND type
 * references, because `scripts/lib/file-scc.ts` counts type-only edges too), collapses intra-file declaration SCCs, and
 * packs the condensation in dependency-first order into target modules of at most `--max-lines` lines. Packing
 * contiguous runs of a topological order makes every module import only earlier modules, so the plan is acyclic by
 * construction (re-checked before output). A declaration SCC larger than the budget (e.g. a 1,460-line
 * `verifyReceipt`) stays intact in its own `oversized` module: a pure move never splits a declaration.
 *
 * Name-based references over-approximate (a shadowed local still links), which only merges more, never yields a cycle.
 *
 * Usage: node scripts/plan-kernel-split.mts <file.ts> --max-lines <n> [--format json|md]
 */
import { readFileSync } from 'node:fs'
import { relative, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import './lib/script-beacon.mts' // [stale-watch]

interface Unit {
  readonly id: number
  readonly names: readonly string[]
  readonly kind: string
  readonly exported: boolean
  readonly startLine: number
  readonly endLine: number
  readonly node: ts.Statement
}

interface PlannedModule {
  readonly index: number
  readonly lines: number
  readonly oversized: boolean
  readonly declarations: ReadonlyArray<
    Pick<Unit, 'names' | 'kind' | 'exported' | 'startLine' | 'endLine'>
  >
  readonly dependsOn: readonly number[]
  readonly imports: readonly string[]
}

const usage =
  'usage: node scripts/plan-kernel-split.mts <file.ts> --max-lines <n> [--format json|md]\n'

function declaredNames(stmt: ts.Statement): string[] {
  if (ts.isVariableStatement(stmt)) {
    const out: string[] = []
    const collect = (name: ts.BindingName): void => {
      if (ts.isIdentifier(name)) out.push(name.text)
      else for (const el of name.elements) if (!ts.isOmittedExpression(el)) collect(el.name)
    }
    for (const decl of stmt.declarationList.declarations) collect(decl.name)
    return out
  }
  const named = stmt as ts.Statement & { name?: ts.Node }
  return named.name && ts.isIdentifier(named.name) ? [named.name.text] : []
}

/** Identifier is a reference (not a member/property key or a declaration's own name). */
function isReference(id: ts.Identifier): boolean {
  const p = id.parent
  if (ts.isPropertyAccessExpression(p) && p.name === id) return false
  if (ts.isQualifiedName(p) && p.right === id) return false
  if (
    (ts.isPropertyAssignment(p) || ts.isPropertySignature(p) || ts.isPropertyDeclaration(p)) &&
    p.name === id
  )
    return false
  if (
    (ts.isMethodDeclaration(p) ||
      ts.isMethodSignature(p) ||
      ts.isGetAccessor(p) ||
      ts.isSetAccessor(p)) &&
    p.name === id
  )
    return false
  if (ts.isEnumMember(p) && p.name === id) return false
  if (ts.isBindingElement(p) && p.propertyName === id) return false
  return true
}

function referencedNames(node: ts.Node): Set<string> {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && isReference(n)) out.add(n.text)
    else if (ts.isShorthandPropertyAssignment(n)) out.add(n.name.text)
    ts.forEachChild(n, visit)
  }
  visit(node)
  return out
}

/** Tarjan SCCs; emitted dependency-first (every SCC after all SCCs it reaches). Iterative DFS frames. */
function sccsDependencyFirst(count: number, edges: ReadonlyArray<ReadonlySet<number>>): number[][] {
  let next = 0
  const index = new Array<number>(count).fill(-1)
  const low = new Array<number>(count).fill(0)
  const onStack = new Array<boolean>(count).fill(false)
  const stack: number[] = []
  const out: number[][] = []
  for (let root = 0; root < count; root += 1) {
    if (index[root] !== -1) continue
    const frames: Array<{ v: number; it: Iterator<number> }> = []
    const enter = (v: number): void => {
      index[v] = low[v] = next++
      stack.push(v)
      onStack[v] = true
      frames.push({ v, it: [...edges[v]!].sort((a, b) => a - b)[Symbol.iterator]() })
    }
    enter(root)
    while (frames.length > 0) {
      const frame = frames[frames.length - 1]!
      const step = frame.it.next()
      if (!step.done) {
        const w = step.value
        if (index[w] === -1) enter(w)
        else if (onStack[w]) low[frame.v] = Math.min(low[frame.v]!, index[w]!)
        continue
      }
      frames.pop()
      const parent = frames[frames.length - 1]
      if (parent) low[parent.v] = Math.min(low[parent.v]!, low[frame.v]!)
      if (low[frame.v] !== index[frame.v]) continue
      const members: number[] = []
      let w: number
      do {
        w = stack.pop()!
        onStack[w] = false
        members.push(w)
      } while (w !== frame.v)
      out.push(members.sort((a, b) => a - b))
    }
  }
  return out
}

function plan(filePath: string, maxLines: number) {
  const started = performance.now()
  const text = readFileSync(filePath, 'utf8')
  const sf = ts.createSourceFile(filePath, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const lineOf = (pos: number): number => sf.getLineAndCharacterOfPosition(pos).line + 1

  const importOwner = new Map<string, string>()
  const shimStatements: string[] = []
  const units: Unit[] = []
  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) || ts.isImportEqualsDeclaration(stmt)) {
      const spec =
        ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)
          ? stmt.moduleSpecifier.text
          : '<import=>'
      const clause = ts.isImportDeclaration(stmt) ? stmt.importClause : undefined
      if (ts.isImportEqualsDeclaration(stmt)) importOwner.set(stmt.name.text, spec)
      if (clause?.name) importOwner.set(clause.name.text, spec)
      const bindings = clause?.namedBindings
      if (bindings && ts.isNamespaceImport(bindings)) importOwner.set(bindings.name.text, spec)
      else if (bindings) for (const el of bindings.elements) importOwner.set(el.name.text, spec)
      continue
    }
    if (ts.isExportDeclaration(stmt) || ts.isExportAssignment(stmt)) {
      shimStatements.push(`L${lineOf(stmt.getStart(sf))}: ${stmt.getText(sf).split('\n')[0]}`)
      continue
    }
    const mods = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined
    const names = declaredNames(stmt)
    units.push({
      id: units.length,
      names: names.length > 0 ? names : [`<statement@${lineOf(stmt.getStart(sf))}>`],
      kind: ts.SyntaxKind[stmt.kind],
      exported: mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) ?? false,
      startLine: lineOf(stmt.getStart(sf, true)),
      endLine: lineOf(stmt.getEnd()),
      node: stmt,
    })
  }

  const ownerOf = new Map<string, number>()
  for (const u of units) for (const n of u.names) if (!ownerOf.has(n)) ownerOf.set(n, u.id)
  const edges = units.map(() => new Set<number>())
  const importsOf = units.map(() => new Set<string>())
  for (const u of units) {
    for (const name of referencedNames(u.node)) {
      const target = ownerOf.get(name)
      if (target !== undefined && target !== u.id) edges[u.id]!.add(target)
      const spec = importOwner.get(name)
      if (spec !== undefined) importsOf[u.id]!.add(spec)
    }
  }

  const lines = (u: Unit): number => u.endLine - u.startLine + 1
  const sccs = sccsDependencyFirst(units.length, edges)
  const moduleOf = new Array<number>(units.length).fill(-1)
  const groups: Array<{ units: number[]; lines: number; oversized: boolean }> = []
  for (const scc of sccs) {
    const size = scc.reduce((sum, id) => sum + lines(units[id]!), 0)
    const open = groups[groups.length - 1]
    if (size > maxLines) groups.push({ units: [...scc], lines: size, oversized: true })
    else if (open && !open.oversized && open.lines + size <= maxLines) {
      open.units.push(...scc)
      open.lines += size
    } else groups.push({ units: [...scc], lines: size, oversized: false })
  }
  groups.forEach((g, i) => g.units.forEach(id => (moduleOf[id] = i)))

  const modules: PlannedModule[] = groups.map((g, index) => {
    const deps = new Set<number>()
    const imports = new Set<string>()
    for (const id of g.units) {
      for (const t of edges[id]!) if (moduleOf[t] !== index) deps.add(moduleOf[t]!)
      for (const spec of importsOf[id]!) imports.add(spec)
    }
    const declarations = [...g.units]
      .sort((a, b) => a - b)
      .map(id => {
        const { names, kind, exported, startLine, endLine } = units[id]!
        return { names, kind, exported, startLine, endLine }
      })
    return {
      index,
      lines: g.lines,
      oversized: g.oversized,
      declarations,
      dependsOn: [...deps].sort((a, b) => a - b),
      imports: [...imports].sort(),
    }
  })
  // Fail closed if the packing ever produced a back-edge (contiguous dependency-first runs must only point backwards).
  const acyclic = modules.every(m => m.dependsOn.every(d => d < m.index))
  return {
    file: relative(process.cwd(), filePath).replaceAll('\\', '/'),
    maxLines,
    totalLines: sf.getLineAndCharacterOfPosition(sf.getEnd()).line + 1,
    declarationCount: units.length,
    acyclic,
    intraFileSccs: sccs.filter(s => s.length > 1).map(s => s.map(id => units[id]!.names.join(','))),
    oversized: modules
      .filter(m => m.oversized)
      .map(m => ({ module: m.index, lines: m.lines, names: m.declarations.flatMap(d => d.names) })),
    shimStatements,
    modules,
    elapsedMs: Math.round(performance.now() - started),
  }
}

type Plan = ReturnType<typeof plan>

function markdown(p: Plan): string {
  const out = [
    `# Split plan: \`${p.file}\``,
    '',
    `${p.totalLines} lines, ${p.declarationCount} declarations -> ${p.modules.length} modules (max ${p.maxLines} lines); acyclic: ${p.acyclic}.`,
    '',
  ]
  for (const o of p.oversized)
    out.push(
      `- oversized (stays intact): module ${o.module}, ${o.lines} lines: ${o.names.join(', ')}`,
    )
  for (const m of p.modules) {
    out.push('', `## Module ${m.index} (${m.lines} lines${m.oversized ? ', oversized' : ''})`, '')
    out.push(`- depends on: ${m.dependsOn.length > 0 ? m.dependsOn.join(', ') : 'none'}`)
    out.push(`- imports: ${m.imports.length > 0 ? m.imports.join(', ') : 'none'}`)
    for (const d of m.declarations)
      out.push(
        `- L${d.startLine}-${d.endLine} ${d.exported ? 'export ' : ''}${d.kind} ${d.names.join(', ')}`,
      )
  }
  return `${out.join('\n')}\n`
}

function main(argv: string[]): number {
  let parsed
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        'max-lines': { type: 'string' },
        format: { type: 'string' },
        help: { type: 'boolean', short: 'h' },
      },
    })
  } catch (err) {
    process.stderr.write(`error: ${err instanceof Error ? err.message : String(err)}\n${usage}`)
    return 2
  }
  const { values, positionals } = parsed
  if (values.help) {
    process.stdout.write(usage)
    return 0
  }
  const maxLines = Number(values['max-lines'])
  const format = values.format ?? 'json'
  if (
    positionals.length !== 1 ||
    !Number.isInteger(maxLines) ||
    maxLines < 1 ||
    (format !== 'json' && format !== 'md')
  ) {
    process.stderr.write(usage)
    return 2
  }
  const result = plan(resolve(positionals[0]!), maxLines)
  process.stdout.write(format === 'md' ? markdown(result) : `${JSON.stringify(result, null, 2)}\n`)
  return result.acyclic ? 0 : 1
}

process.exit(main(process.argv.slice(2)))
