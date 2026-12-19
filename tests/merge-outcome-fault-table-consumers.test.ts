/**
 * Every consumer of the merge outcome (pass | violation | infra_fault) routes through the ONE fault-kind table in
 * scripts/lib/merge-infra-verdict.mts (faultClass + RETRY_BUDGET), never its own per-site rule.
 *
 * Walks every scripts/ module (AST, comments ignored). A module consumes the outcome when it names the
 * `'infra_fault'` literal (branch / construct / type) or imports the outcome surface from the primitive. Each
 * consumer must import a table entry point; outside faultOutcome nothing builds an `{ kind: 'infra_fault', fault }`
 * outcome by hand; and the entry points themselves reach faultClass.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { PRIMITIVE, scriptFiles } from './helpers/merge-infra-verdict-scan.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PRIMITIVE_PATH = `scripts/lib/${PRIMITIVE}`

/** Table entry points: each one decides through faultClass (asserted below). */
const TABLE_ENTRIES = new Set([
  'faultClass',
  'faultOutcome',
  'settleRow',
  'outcomeExitCode',
  'reviewOutcome',
  'gateResultOutcome',
])
/** Outcome surface: importing any of these makes a module a consumer. */
const OUTCOME_SURFACE = new Set([
  ...TABLE_ENTRIES,
  'MergeOutcome',
  'FaultOutcome',
  'FaultKind',
  'FaultClass',
  'RowSettlement',
  'KernelReviewResult',
  'RETRY_BUDGET',
])
/** The sites QA cycle 03aad72e4 found handling the outcome per site (anti-vacuity: they must be detected). */
const KNOWN_CONSUMERS = [
  'scripts/lib/merge-train-queue.mjs',
  'scripts/lib/merge-batch-publish.mts',
  'scripts/recall-merge-sweeper.mjs',
  'scripts/lib/merge-train-kernel-review.mts',
  'scripts/merge-batch.mjs',
]

type Scan = {
  readonly consumer: boolean
  readonly tableImports: readonly string[]
  /** Hand-built `{ kind: 'infra_fault', fault }` literals (enclosing function name). */
  readonly handBuilt: readonly string[]
}

const isInfraLiteral = (n: ts.Node) =>
  (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && n.text === 'infra_fault'

function enclosingFn(n: ts.Node): string {
  for (let p: ts.Node | undefined = n.parent; p; p = p.parent)
    if ((ts.isFunctionDeclaration(p) || ts.isMethodDeclaration(p)) && p.name)
      return p.name.getText()
  return '<module>'
}

function scan(rel: string): Scan {
  const src = readFileSync(join(ROOT, rel), 'utf8')
  const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true)
  let consumer = false
  const tableImports: string[] = []
  const handBuilt: string[] = []
  const visit = (n: ts.Node): void => {
    if (
      ts.isImportDeclaration(n) &&
      ts.isStringLiteral(n.moduleSpecifier) &&
      n.moduleSpecifier.text.endsWith(`/${PRIMITIVE}`)
    ) {
      const named = n.importClause?.namedBindings
      if (named && ts.isNamedImports(named))
        for (const el of named.elements) {
          const name = (el.propertyName ?? el.name).text
          if (OUTCOME_SURFACE.has(name)) consumer = true
          if (TABLE_ENTRIES.has(name)) tableImports.push(name)
        }
    }
    if (isInfraLiteral(n)) consumer = true
    if (ts.isObjectLiteralExpression(n)) {
      const props = new Map(
        n.properties
          .filter(ts.isPropertyAssignment)
          .map(p => [p.name.getText(sf), p.initializer] as const),
      )
      const kind = props.get('kind')
      const hasFault = n.properties.some(p => p.name?.getText(sf) === 'fault')
      if (kind && isInfraLiteral(kind) && hasFault) handBuilt.push(enclosingFn(n))
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { consumer, tableImports, handBuilt }
}

const files = scriptFiles(ROOT)
const scans = new Map(files.map(f => [f, scan(f)]))

test('every consumer of the merge outcome imports a fault-kind table entry point', () => {
  const consumers = files.filter(f => f !== PRIMITIVE_PATH && scans.get(f)!.consumer)
  for (const known of KNOWN_CONSUMERS)
    assert.ok(consumers.includes(known), `${known} is no longer detected as a consumer`)
  const unrouted = consumers.filter(f => scans.get(f)!.tableImports.length === 0)
  assert.deepEqual(
    unrouted,
    [],
    'these modules consume pass | violation | infra_fault without the merge-infra-verdict table ' +
      '(import faultClass / faultOutcome / settleRow / outcomeExitCode / reviewOutcome / gateResultOutcome)',
  )
})

test('only faultOutcome builds an infra_fault outcome (no per-site fault classification)', () => {
  const hits = [...scans].flatMap(([f, s]) => s.handBuilt.map(fn => `${f}::${fn}`))
  assert.deepEqual(hits, [`${PRIMITIVE_PATH}::faultOutcome`])
})

test('each table entry point reaches faultClass inside the primitive', () => {
  const src = readFileSync(join(ROOT, PRIMITIVE_PATH), 'utf8')
  const sf = ts.createSourceFile(PRIMITIVE_PATH, src, ts.ScriptTarget.Latest, true)
  const calls = new Map<string, Set<string>>()
  for (const st of sf.statements) {
    if (!ts.isFunctionDeclaration(st) || !st.name) continue
    const called = new Set<string>()
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) called.add(n.expression.text)
      ts.forEachChild(n, visit)
    }
    visit(st)
    calls.set(st.name.text, called)
  }
  const reaches = (fn: string, seen = new Set<string>()): boolean => {
    if (fn === 'faultClass') return true
    if (seen.has(fn)) return false
    seen.add(fn)
    return [...(calls.get(fn) ?? [])].some(c => reaches(c, seen))
  }
  for (const entry of TABLE_ENTRIES) {
    assert.ok(calls.has(entry), `${entry} is not a function of ${PRIMITIVE_PATH}`)
    assert.ok(reaches(entry), `${entry} decides without faultClass`)
  }
})
