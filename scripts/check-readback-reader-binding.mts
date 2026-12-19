/**
 * check-readback-reader-binding — parser-only (<2s) AST guard for the QA-A0D3863D2 failure class: a persistence /
 * removal readback delta in `src/server/oracle-invariants.ts` that diffs two principals' views (two readers of a
 * session-scoped route differ by construction) or a create's own-path read against an unrelated earlier object.
 *
 * Fails closed (exit 1) unless:
 *   1. `matchReaderBoundReadbackPair` is declared exactly once, with a required `readerPrincipal` parameter (no `?`,
 *      no default, no rest) that its body passes to `sameImpactPrincipal` (the binding is real, not a name);
 *   2. every function that selects a readback pair (`probeReadbackPair` / `boundReadbackPair`) or diffs one
 *      (`stateDelta` / `probeDelta` / `probePairViews`) also calls `matchReaderBoundReadbackPair` (only the pure diff
 *      helpers in `DIFF_HELPERS` are exempt: they receive an already bound pair);
 *   3. no raw before/after reader comparison survives outside the primitive: neither a `sameImpactPrincipal(before,
 *      after)` call nor an `===` / `!==` between `actor` chains of a before-read and an after-read.
 *
 * Conserved live-shim split: when `oracle-invariants.ts` is a validated `liveShimUntil` split (`scripts/path-moves.json` +
 * `path-moves.d/`; a pure re-export shim of its targets), the guard scans the whole split group as one module: the
 * primitive must be declared exactly once across the shim + its targets, and rules 2-3 hold in every target.
 *
 *   node scripts/check-readback-reader-binding.mts [--json] [--root <dir>]
 */
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { liveShimGroupFiles, loadLiveShimPooling } from './lib/path-aliases.ts'

const TAG = 'check-readback-reader-binding'
const TARGET = 'src/server/oracle-invariants.ts'
const PRIMITIVE = 'matchReaderBoundReadbackPair'
const READER_PARAM = 'readerPrincipal'
const PRINCIPAL_EQ = 'sameImpactPrincipal'
/** Readback-pair selectors and delta sinks: a function calling one must route its pair through the primitive. */
const PAIR_CALLS: ReadonlySet<string> = new Set([
  'probeReadbackPair',
  'boundReadbackPair',
  'stateDelta',
  'probeDelta',
  'probePairViews',
])
/** Pure diff helpers: they take an already reader-bound pair from their caller, which rule 2 checks instead. */
const DIFF_HELPERS: ReadonlyMap<string, string> = new Map([
  ['stateDelta', 'the field diff itself'],
  ['probeDelta', 'the probe-object diff of a pair findPersistence already bound'],
])

interface ReaderBindingViolation {
  readonly file: string
  readonly rule: 'primitive' | 'unrouted_pair' | 'raw_reader_comparison'
  readonly line: number
  readonly detail: string
}

const calleeName = (call: ts.CallExpression): string | null =>
  ts.isIdentifier(call.expression) ? call.expression.text : null

function walk(node: ts.Node, visit: (n: ts.Node) => void): void {
  visit(node)
  ts.forEachChild(node, child => walk(child, visit))
}

/** Top-level named functions: declarations and `const x = (..) => ..` / `function` expressions. */
function topLevelFunctions(sf: ts.SourceFile): Array<{ name: string; node: ts.Node }> {
  const out: Array<{ name: string; node: ts.Node }> = []
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name && st.body)
      out.push({ name: st.name.text, node: st })
    if (!ts.isVariableStatement(st)) continue
    for (const d of st.declarationList.declarations) {
      const init = d.initializer
      if (
        ts.isIdentifier(d.name) &&
        init &&
        (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
      )
        out.push({ name: d.name.text, node: init })
    }
  }
  return out
}

/** `x.before`, `persistence.before?.actor.handle`, `rbBefore` -> the pair side the expression reads, else null. */
function pairSide(expr: ts.Expression, sf: ts.SourceFile): 'before' | 'after' | null {
  const segments = expr.getText(sf).split(/[.?!()[\]\s]+/)
  const before = segments.some(s => /^(?:rb)?before(?:read)?$/i.test(s))
  const after = segments.some(s => /^(?:rb)?after(?:read)?$/i.test(s))
  return before === after ? null : before ? 'before' : 'after'
}

const mentionsActor = (expr: ts.Expression, sf: ts.SourceFile): boolean =>
  /\.actor\b/.test(expr.getText(sf))

interface ModuleFunction {
  readonly name: string
  readonly node: ts.Node
  readonly file: string
  readonly sf: ts.SourceFile
}

/** Judge `TARGET` (or its whole validated live-shim split group, scanned as one module). */
function checkReaderBinding(
  modules: ReadonlyArray<{ readonly file: string; readonly source: string }>,
): ReaderBindingViolation[] {
  const violations: ReaderBindingViolation[] = []
  const fns: ModuleFunction[] = modules.flatMap(({ file, source }) => {
    const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true)
    return topLevelFunctions(sf).map(f => ({ ...f, file, sf }))
  })
  const primitives = fns.filter(f => f.name === PRIMITIVE)
  if (primitives.length !== 1)
    violations.push({
      file: TARGET,
      rule: 'primitive',
      line: 1,
      detail: `${PRIMITIVE} must be declared exactly once (found ${primitives.length})`,
    })
  if (primitives.length === 1) violations.push(...checkPrimitive(primitives[0]!))
  for (const fn of fns) violations.push(...checkCaller(fn))
  return violations
}

/** Rule 1: the primitive takes a required reader and binds both reads to it. */
function checkPrimitive({ node: primitive, file, sf }: ModuleFunction): ReaderBindingViolation[] {
  const violations: ReaderBindingViolation[] = []
  const lineOf = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  if (ts.isFunctionDeclaration(primitive) || ts.isArrowFunction(primitive)) {
    const param = primitive.parameters.find(
      p => ts.isIdentifier(p.name) && p.name.text === READER_PARAM,
    )
    if (!param || param.questionToken || param.initializer || param.dotDotDotToken)
      violations.push({
        file,
        rule: 'primitive',
        line: lineOf(primitive),
        detail: `${PRIMITIVE} must take a required \`${READER_PARAM}\` parameter`,
      })
    let binds = false
    walk(primitive, n => {
      if (!ts.isCallExpression(n) || calleeName(n) !== PRINCIPAL_EQ) return
      binds ||= n.arguments.some(a => ts.isIdentifier(a) && a.text === READER_PARAM)
    })
    if (!binds)
      violations.push({
        file,
        rule: 'primitive',
        line: lineOf(primitive),
        detail: `${PRIMITIVE} must bind both reads to \`${READER_PARAM}\` via ${PRINCIPAL_EQ}`,
      })
  }
  return violations
}

/** Rules 2-3 for one top-level function. */
function checkCaller(fn: ModuleFunction): ReaderBindingViolation[] {
  const { file, sf } = fn
  const violations: ReaderBindingViolation[] = []
  const lineOf = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  if (fn.name === PRIMITIVE) return violations
  const pairCalls: string[] = []
  let routed = false
  walk(fn.node, n => {
    if (ts.isCallExpression(n)) {
      const name = calleeName(n)
      if (name === PRIMITIVE) routed = true
      else if (name && PAIR_CALLS.has(name)) pairCalls.push(name)
      if (name === PRINCIPAL_EQ && n.arguments.length === 2) {
        const sides = n.arguments.map(a => pairSide(a, sf))
        if (sides.includes('before') && sides.includes('after'))
          violations.push({
            file,
            rule: 'raw_reader_comparison',
            line: lineOf(n),
            detail: `${fn.name}: raw ${PRINCIPAL_EQ}(before, after); route the pair through ${PRIMITIVE}`,
          })
      }
    }
    if (
      ts.isBinaryExpression(n) &&
      [
        ts.SyntaxKind.EqualsEqualsEqualsToken,
        ts.SyntaxKind.ExclamationEqualsEqualsToken,
        ts.SyntaxKind.EqualsEqualsToken,
        ts.SyntaxKind.ExclamationEqualsToken,
      ].includes(n.operatorToken.kind) &&
      mentionsActor(n.left, sf) &&
      mentionsActor(n.right, sf)
    ) {
      const sides = [pairSide(n.left, sf), pairSide(n.right, sf)]
      if (sides.includes('before') && sides.includes('after'))
        violations.push({
          file,
          rule: 'raw_reader_comparison',
          line: lineOf(n),
          detail: `${fn.name}: raw before/after actor comparison; route the pair through ${PRIMITIVE}`,
        })
    }
  })
  if (pairCalls.length > 0 && !routed && !DIFF_HELPERS.has(fn.name))
    violations.push({
      file,
      rule: 'unrouted_pair',
      line: lineOf(fn.node),
      detail: `${fn.name} selects/diffs a readback pair (${[...new Set(pairCalls)].join(', ')}) without ${PRIMITIVE}`,
    })
  return violations
}

export function main(argv: readonly string[]): number {
  let json = false
  let root = join(fileURLToPath(import.meta.url), '..', '..')
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--json') json = true
    else if (arg === '--root' && argv[i + 1]) root = resolve(argv[++i]!)
    else {
      process.stderr.write(`${TAG}: unknown argument '${arg}' (usage: [--json] [--root <dir>])\n`)
      return 2
    }
  }
  const started = Date.now()
  let modules: Array<{ file: string; source: string }>
  try {
    // A validated live-shim split of TARGET is scanned as one module (the shim + every split target).
    const files = liveShimGroupFiles(TARGET, loadLiveShimPooling(root))
    modules = files.map(file => ({ file, source: readFileSync(join(root, file), 'utf8') }))
  } catch (error) {
    process.stderr.write(`${TAG}: cannot read ${TARGET} (${(error as Error).message})\n`)
    return 2
  }
  const violations = checkReaderBinding(modules)
  const ok = violations.length === 0
  const files = modules.map(m => m.file)
  if (json) {
    process.stdout.write(
      `${JSON.stringify({ ok, file: TARGET, files, violations, durationMs: Date.now() - started })}\n`,
    )
  } else {
    for (const v of violations)
      process.stderr.write(`${TAG}: ${v.file}:${v.line} [${v.rule}] ${v.detail}\n`)
    process.stdout.write(
      `${TAG}: ${ok ? 'PASS' : 'FAIL'} (${violations.length} violation(s), ${Date.now() - started}ms)\n`,
    )
  }
  return ok ? 0 : 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
