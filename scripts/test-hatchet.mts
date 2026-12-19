#!/usr/bin/env node
/**
 * SYSTEMATIC-HATCHET: cut flaky or slow PURE-TOOLING tests without touching any other byte.
 *
 *   node scripts/test-hatchet.mts delete --file tests/x.test.ts [--case "<full test name>"]... [--root <dir>]
 *
 * No `--case`: the file is deleted. With cases: exactly those `test()` / `it()` / `describe()` / `suite()` /
 * `<t>.test()` call statements are removed (a full name joins the enclosing call names with ` > `, e.g.
 * `group > case`), then, to a fixpoint, every whole top-level declaration or import whose names only removed nodes
 * referenced. Every kept statement keeps its bytes.
 *
 * Refusals (exit 1, first reason on stderr; `hatchetRefusal`): the file is not a pure tooling test
 * (test-execution-tiers.mts `isPureToolingTest`: no product, kernel, safety-gate or opaque reach), or its closure
 * reaches a script the gate runs as a static check (the registry's own `static_check` sites, read through the
 * import graph's `registry` resolution of `scripts/run-static-checks.ts`). An unknown or ambiguous `--case` refuses.
 * The merge train's deletion-only lane (merge-batch-docs-lane.mts) re-applies the same rules and `isDeletionOnlyEdit`.
 */
import { readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { isPureToolingTest } from './lib/test-execution-tiers.mts'
import { dynamicImportResolution, registryScripts } from './lib/test-impact-opaque.mts'
import { importGraphSession, type ImportGraphSession } from './lib/test-impact.ts'
import { normalizeTestRelPath } from './test-tiers.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const TEST_FILE_RE = /^tests\/.+\.test\.ts$/
const TEST_CALLEES: ReadonlySet<string> = new Set(['test', 'it', 'describe', 'suite'])

/** The scripts the gate's static-check registry can run (the import graph's own `registry` resolution). */
export function gateStaticCheckScripts(root: string): readonly string[] {
  const r = dynamicImportResolution('scripts/run-static-checks.ts')
  if (r?.kind !== 'registry')
    throw new Error('scripts/run-static-checks.ts has no registry resolution')
  return registryScripts(root, r).scripts.filter(s => s.startsWith('scripts/'))
}

/** Every file `file`'s import / spawn / read / repo-guard closure reaches (itself included). */
export function closureOf(root: string, file: string, graphs: ImportGraphSession): Set<string> {
  const graph = graphs.graph(root, [file], false, new Set(), graphs.guards(root).edges)
  const reached = new Set([file])
  const stack = [file]
  while (stack.length > 0) {
    for (const to of (graph.forward.get(stack.pop()!) ?? new Map()).keys()) {
      if (reached.has(to)) continue
      reached.add(to)
      stack.push(to)
    }
  }
  return reached
}

/** Why `file` (as it is in `root`) may not be cut, or null. `checks`: gateStaticCheckScripts(root). */
export function hatchetRefusal(
  root: string,
  file: string,
  ctx: { readonly graphs: ImportGraphSession; readonly checks: readonly string[] },
): string | null {
  const test = normalizeTestRelPath(file)
  if (!TEST_FILE_RE.test(test)) return `${test} is not a tests/**/*.test.ts file`
  if (!isPureToolingTest(test, { root, graphs: ctx.graphs }))
    return `${test} is not a pure tooling test (isPureToolingTest: product, kernel, safety-gate or opaque reach)`
  const reached = closureOf(root, test, ctx.graphs)
  const check = ctx.checks.find(c => reached.has(c))
  return check ? `${test} reaches gate static check ${check}` : null
}

/** The callee name of a test-call statement (`test`, `describe.skip`, `t.test`), or null. */
function testCallOf(stmt: ts.Statement): ts.CallExpression | null {
  if (!ts.isExpressionStatement(stmt)) return null
  const e = ts.isAwaitExpression(stmt.expression) ? stmt.expression.expression : stmt.expression
  if (!ts.isCallExpression(e)) return null
  const callee = e.expression
  if (ts.isIdentifier(callee)) return TEST_CALLEES.has(callee.text) ? e : null
  if (!ts.isPropertyAccessExpression(callee)) return null
  const root = callee.expression
  if (ts.isIdentifier(root) && TEST_CALLEES.has(root.text)) return e // test.skip, describe.only
  return callee.name.text === 'test' ? e : null // t.test subtests
}

const callName = (call: ts.CallExpression): string | null => {
  const a = call.arguments[0]
  return a && (ts.isStringLiteral(a) || ts.isNoSubstitutionTemplateLiteral(a)) ? a.text : null
}

/** The block body of a test call's callback (last function argument), or null. */
function callbackBody(call: ts.CallExpression): ts.Block | null {
  const fn = call.arguments[call.arguments.length - 1]
  if (!fn || !(ts.isArrowFunction(fn) || ts.isFunctionExpression(fn))) return null
  return ts.isBlock(fn.body) ? fn.body : null
}

/** Every test-call statement with its full name, depth-first through callback bodies. */
function testCalls(
  stmts: readonly ts.Statement[],
  prefix: readonly string[],
): { readonly stmt: ts.Statement; readonly name: string }[] {
  const out: { stmt: ts.Statement; name: string }[] = []
  for (const stmt of stmts) {
    const call = testCallOf(stmt)
    if (!call) continue
    const own = callName(call)
    if (own === null) continue
    const chain = [...prefix, own]
    out.push({ stmt, name: chain.join(' > ') })
    const body = callbackBody(call)
    if (body) out.push(...testCalls(body.statements, chain))
  }
  return out
}

const parse = (file: string, text: string): ts.SourceFile =>
  ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)

/** Names a top-level statement declares (empty: nothing it could orphan, e.g. a side-effect import). */
function declaredNames(stmt: ts.Statement): ts.Identifier[] {
  const mods = ts.canHaveModifiers(stmt) ? (ts.getModifiers(stmt) ?? []) : []
  if (mods.some(m => m.kind === ts.SyntaxKind.ExportKeyword)) return []
  if (ts.isImportDeclaration(stmt)) {
    const c = stmt.importClause
    if (!c) return []
    const names = c.name ? [c.name] : []
    const b = c.namedBindings
    if (b && ts.isNamespaceImport(b)) names.push(b.name)
    if (b && ts.isNamedImports(b)) names.push(...b.elements.map(e => e.name))
    return names
  }
  if (ts.isVariableStatement(stmt)) {
    const out: ts.Identifier[] = []
    const bind = (n: ts.BindingName): void => {
      if (ts.isIdentifier(n)) out.push(n)
      else for (const el of n.elements) if (!ts.isOmittedExpression(el)) bind(el.name)
    }
    for (const d of stmt.declarationList.declarations) bind(d.name)
    return out
  }
  if (
    (ts.isFunctionDeclaration(stmt) ||
      ts.isClassDeclaration(stmt) ||
      ts.isInterfaceDeclaration(stmt) ||
      ts.isTypeAliasDeclaration(stmt) ||
      ts.isEnumDeclaration(stmt)) &&
    stmt.name
  )
    return [stmt.name]
  return []
}

/** Identifier occurrences per name inside `node`, skipping the identifiers in `skip`. */
function countIds(node: ts.Node, skip: ReadonlySet<ts.Node>, into: Map<string, number>): void {
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && !skip.has(n)) into.set(n.text, (into.get(n.text) ?? 0) + 1)
    ts.forEachChild(n, visit)
  }
  visit(node)
}

/**
 * Byte ranges the removed statements take, one per run of consecutive removed siblings. A run after a kept sibling
 * takes its full range (leading trivia: the blank line and comments before it). A leading run starts at its first
 * line (a block's run also takes its leading comments; a file's keeps them: the header) and takes the blank lines
 * after it, so neither leaves a blank line behind.
 */
function removalRanges(sf: ts.SourceFile, removed: ReadonlySet<ts.Statement>): [number, number][] {
  const text = sf.text
  const lists = new Set<readonly ts.Statement[]>()
  for (const r of removed)
    lists.add(ts.isSourceFile(r.parent) ? r.parent.statements : (r.parent as ts.Block).statements)
  const out: [number, number][] = []
  for (const list of lists) {
    for (let i = 0; i < list.length; i++) {
      if (!removed.has(list[i]!)) continue
      let j = i
      while (j + 1 < list.length && removed.has(list[j + 1]!)) j++
      const first = list[i]!
      const end = list[j]!.getEnd()
      if (i > 0) out.push([first.getFullStart(), end])
      else {
        const comments = ts.isSourceFile(first.parent)
          ? []
          : (ts.getLeadingCommentRanges(text, first.getFullStart()) ?? [])
        const start = comments[0]?.pos ?? first.getStart(sf)
        const lineStart = text.lastIndexOf('\n', start - 1) + 1
        let to = end
        for (let nl = text.indexOf('\n', to); ; nl = text.indexOf('\n', to)) {
          const line = text.slice(to, nl < 0 ? text.length : nl + 1)
          if (line.trim() !== '' || line === '') break
          to += line.length
        }
        out.push([text.slice(lineStart, start).trim() === '' ? lineStart : start, to])
      }
      i = j
    }
  }
  return out.sort((a, b) => b[0] - a[0])
}

export type CaseDeletion =
  | { readonly kind: 'ok'; readonly text: string; readonly removed: readonly string[] }
  | { readonly kind: 'refused'; readonly reason: string }

/** `text` without the named test-call statements and the top-level declarations only they used. */
export function deleteTestCases(
  file: string,
  text: string,
  cases: readonly string[],
): CaseDeletion {
  const sf = parse(file, text)
  const calls = testCalls(sf.statements, [])
  const removed = new Set<ts.Statement>()
  for (const name of cases) {
    const hits = calls.filter(c => c.name === name)
    if (hits.length !== 1)
      return {
        kind: 'refused',
        reason: `${file}: case "${name}" matches ${hits.length} test calls (known: ${calls.map(c => JSON.stringify(c.name)).join(', ')})`,
      }
    removed.add(hits[0]!.stmt)
  }
  const isRemoved = (n: ts.Node): boolean => {
    for (let p: ts.Node | undefined = n; p; p = p.parent)
      if (removed.has(p as ts.Statement)) return true
    return false
  }
  const helpers: string[] = []
  for (let changed = true; changed;) {
    changed = false
    for (const stmt of sf.statements) {
      if (removed.has(stmt)) continue
      const names = declaredNames(stmt)
      if (names.length === 0) continue
      const own = new Set<ts.Node>(names)
      const kept = new Map<string, number>()
      const gone = new Map<string, number>()
      for (const other of sf.statements) {
        if (other === stmt) continue // self-references (recursion) never keep a declaration alive
        countIds(other, own, removed.has(other) ? gone : kept)
      }
      // Nested removed calls sit inside kept statements: move their counts from `kept` to `gone`.
      for (const r of removed) {
        if (!sf.statements.includes(r) && !isRemoved(r.parent)) {
          const nested = new Map<string, number>()
          countIds(r, own, nested)
          for (const [k, v] of nested) {
            kept.set(k, (kept.get(k) ?? 0) - v)
            gone.set(k, (gone.get(k) ?? 0) + v)
          }
        }
      }
      const unused = names.every(n => (kept.get(n.text) ?? 0) === 0)
      if (unused && names.some(n => (gone.get(n.text) ?? 0) > 0)) {
        removed.add(stmt)
        helpers.push(names.map(n => n.text).join(','))
        changed = true
      }
    }
  }
  const outer = new Set([...removed].filter(s => !isRemoved(s.parent)))
  let out = text
  for (const [from, to] of removalRanges(sf, outer)) out = out.slice(0, from) + out.slice(to)
  return { kind: 'ok', text: out, removed: [...cases, ...helpers] }
}

/**
 * Is `head` exactly `base` with whole top-level statements and/or test-call statements (at any depth inside a kept
 * test call's callback) removed? Statement texts compare byte for byte; a kept test call may differ only inside its
 * callback body, and only by such removals. A head that does not parse cleanly is never deletion-only.
 */
export function isDeletionOnlyEdit(file: string, base: string, head: string): boolean {
  const syntax =
    ts.transpileModule(head, { fileName: file, reportDiagnostics: true }).diagnostics ?? []
  if (syntax.length > 0) return false
  const b = parse(file, base)
  const h = parse(file, head)
  return sameModuloRemovals(b, h, b.statements, h.statements, true)
}

function sameModuloRemovals(
  bsf: ts.SourceFile,
  hsf: ts.SourceFile,
  bs: readonly ts.Statement[],
  hs: readonly ts.Statement[],
  topLevel: boolean,
): boolean {
  let j = 0
  for (const s of bs) {
    const hj = hs[j]
    if (hj && s.getText(bsf) === hj.getText(hsf)) {
      j++
      continue
    }
    const bc = testCallOf(s)
    const hc = hj ? testCallOf(hj) : null
    if (bc && hc && sameCallShell(bsf, hsf, bc, hc)) {
      const bb = callbackBody(bc)!
      const hb = callbackBody(hc)!
      if (!sameModuloRemovals(bsf, hsf, bb.statements, hb.statements, false)) return false
      j++
      continue
    }
    if (!topLevel && !bc) return false // nested: only test calls may go
  }
  return j === hs.length
}

/** Same test call outside its callback body (callee, name, options, parameters). */
function sameCallShell(
  bsf: ts.SourceFile,
  hsf: ts.SourceFile,
  b: ts.CallExpression,
  h: ts.CallExpression,
): boolean {
  const bb = callbackBody(b)
  const hb = callbackBody(h)
  if (!bb || !hb) return false
  const outside = (sf: ts.SourceFile, stmt: ts.Node, body: ts.Block) =>
    sf.text.slice(stmt.getStart(sf), body.getStart(sf)) +
    sf.text.slice(body.getEnd(), stmt.getEnd())
  return outside(bsf, b, bb) === outside(hsf, h, hb)
}

function parseArgs(argv: readonly string[]): { file: string; cases: string[]; root: string } {
  if (argv[0] !== 'delete')
    throw new Error('usage: test-hatchet.mts delete --file <tests/x.test.ts> [--case <name>]...')
  let file = ''
  let root = REPO_ROOT
  const cases: string[] = []
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]
    const v = argv[i + 1]
    if (v === undefined) throw new Error(`${a} needs a value`)
    if (a === '--file') file = v
    else if (a === '--case') cases.push(v)
    else if (a === '--root') root = resolve(v)
    else throw new Error(`unknown argument ${a}`)
    i++
  }
  if (!file) throw new Error('--file is required')
  return { file: normalizeTestRelPath(file), cases, root }
}

export function main(argv: readonly string[]): number {
  let args: ReturnType<typeof parseArgs>
  try {
    args = parseArgs(argv)
  } catch (err) {
    process.stderr.write(`test-hatchet: ${(err as Error).message}\n`)
    return 2
  }
  const { root, file, cases } = args
  const refusal = hatchetRefusal(root, file, {
    graphs: importGraphSession(),
    checks: gateStaticCheckScripts(root),
  })
  if (refusal) {
    process.stderr.write(`test-hatchet: REFUSED ${refusal}\n`)
    return 1
  }
  const abs = resolve(root, file)
  if (cases.length === 0) {
    rmSync(abs)
    process.stdout.write(`${JSON.stringify({ ok: true, file, deleted: 'file' })}\n`)
    return 0
  }
  const r = deleteTestCases(file, readFileSync(abs, 'utf8'), cases)
  if (r.kind === 'refused') {
    process.stderr.write(`test-hatchet: REFUSED ${r.reason}\n`)
    return 1
  }
  writeFileSync(abs, r.text)
  process.stdout.write(`${JSON.stringify({ ok: true, file, deleted: r.removed })}\n`)
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main(process.argv.slice(2))
