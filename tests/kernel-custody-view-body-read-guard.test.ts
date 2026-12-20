/**
 * Kernel custody-view body-read guard (lossy-body class, 3rd recurrence: QA 77b38ef76 custody view, then
 * `boundary-witness`). Parser-only AST scan of `src/server/kernel/oracles/**` and `src/server/kernel/causal/**`:
 *
 * 1. Raw response-body reads: no oracle / causal module reads `.responseBody` (property access, element access, or a
 *    destructuring binding) off an exchange. Response bodies are read only through the sealed `FactCustodyView` /
 *    `evidence-view/` seam, which keeps a body held only pre-parsed (`pre_parsed_lossy`) distinct from no body.
 *    Writes (`{ ...f, responseBody: x }` object literals, interface members) are not reads. Allowlist: empty.
 * 2. Lossy-to-empty folds: no hand-rolled `rawBodyText` reading folds `pre_parsed_lossy` into the no-body reading — a
 *    conditional testing `'pre_parsed_lossy'` with a `''` branch, a disjunction testing both `'envelope_absent'` and
 *    `'pre_parsed_lossy'`, or `responseText(..) ?? ''` / `|| ''` reading the custody view's fail-closed `null` as an
 *    empty body. Exact shrink-only allowlist (`file::enclosingFn` -> count): every entry is an out-of-lease oracle
 *    awaiting the same `FactCustodyView` migration; a migrated site must be dropped from the list, and no site may enter.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const SCAN_DIRS = ['oracles', 'causal'].map(d => join(ROOT, 'src', 'server', 'kernel', d))
/** C111: oracle helpers extracted into `kernel/support/` keep the oracle-tier scan (relocation is not an escape). */
const C111_EXTRACTED_SUPPORT = [
  'rbac-wire-premise-kit.ts',
  'tenancy-context-helpers.ts',
  'tenancy-grant-scalars.ts',
  'tenancy-grant-scope-helpers.ts',
  'tenancy-types.ts',
  'tenancy-visibility-helpers.ts',
  'tenancy-window-soundness.ts',
  'tenancy-wire-primitives.ts',
].map(f => join(ROOT, 'src', 'server', 'kernel', 'support', f))
const LOSSY = 'pre_parsed_lossy'
const ABSENT = 'envelope_absent'

type Counts = Record<string, number>

/** Raw `.responseBody` reads outside the custody seam: none are sanctioned. */
const RAW_RESPONSE_BODY_READ_ALLOWLIST: Counts = {}

/**
 * Lossy-to-empty folds still awaiting the `FactCustodyView` migration (shrink-only; each fold reads a pre-parsed-only
 * response as no body, or the view's fail-closed `null` as an empty body).
 */
const LOSSY_TO_EMPTY_FOLD_ALLOWLIST: Counts = {
  // Follow-up: out-of-lease tenancy / RLS oracles with the same `rawBodyText(.., 'response')` fold.
  'src/server/kernel/oracles/field-scope-rls.ts::sealedResponseText': 1,
  'src/server/kernel/oracles/tenancy-control-audience.ts::sealedResponseText': 1,
  // WRU Gap 1: moved verbatim out of the tenancy-peer-unauth.ts live shim.
  'src/server/kernel/oracles/missing-authentication-unauth-tokens.ts::unissuedCapabilityGap': 1,
  // C95-S4: moved verbatim out of the tenancy-secondary-fk.ts live shim.
  'src/server/kernel/oracles/tenancy-secondary-fk-primitives.ts::responseCanaryPresence': 1,
  // `responseJson` is read first, so the lossy arm is unreachable here; `''` is its documented "no state" sentinel.
  'src/server/kernel/support/rbac-wire-premise-kit.ts::serializedState': 1,
  // Moved verbatim from oracles/tenancy-location-id.ts; the same `rawBodyText(.., 'response')` fold awaits migration.
  'src/server/kernel/support/tenancy-wire-primitives.ts::sealedBodies': 1,
}

function listTsFiles(dir: string): string[] {
  const out: string[] = []
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const abs = join(dir, ent.name)
    if (ent.isDirectory()) out.push(...listTsFiles(abs))
    else if (ent.isFile() && ent.name.endsWith('.ts') && !ent.name.endsWith('.d.ts')) out.push(abs)
  }
  return out.sort()
}

function nodeName(n: ts.Node): string | undefined {
  if (
    (ts.isFunctionDeclaration(n) ||
      ts.isMethodDeclaration(n) ||
      ts.isVariableDeclaration(n) ||
      ts.isPropertyAssignment(n)) &&
    n.name !== undefined &&
    (ts.isIdentifier(n.name) || ts.isStringLiteral(n.name))
  )
    return n.name.text
  return undefined
}

/** The enclosing named function (a variable / property counts only when its initializer is a function). */
function enclosingFn(node: ts.Node): string {
  for (let cur = node.parent; cur !== undefined; cur = cur.parent) {
    const name = nodeName(cur)
    if (name === undefined) continue
    if (ts.isVariableDeclaration(cur) || ts.isPropertyAssignment(cur)) {
      const init = cur.initializer
      if (init === undefined) continue
      let fn = false
      for (let up = node.parent; up !== undefined && up !== cur; up = up.parent)
        if (ts.isArrowFunction(up) || ts.isFunctionExpression(up)) fn = true
      if (!fn) continue
    }
    return name
  }
  return '<module>'
}

function strip(e: ts.Expression): ts.Expression {
  let cur = e
  while (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isNonNullExpression(cur))
    cur = cur.expression
  return cur
}

const isLiteral = (e: ts.Expression, text: string): boolean => {
  const s = strip(e)
  return (ts.isStringLiteral(s) || ts.isNoSubstitutionTemplateLiteral(s)) && s.text === text
}

/** Every string literal under `n`. */
function literals(n: ts.Node): Set<string> {
  const out = new Set<string>()
  const walk = (c: ts.Node): void => {
    if (ts.isStringLiteral(c) || ts.isNoSubstitutionTemplateLiteral(c)) out.add(c.text)
    ts.forEachChild(c, walk)
  }
  walk(n)
  return out
}

const isOr = (n: ts.Node): n is ts.BinaryExpression =>
  ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.BarBarToken

/** `.responseText(..)` call, optionally followed by a `?.trim()`-style member call chain. */
function isResponseTextCall(e: ts.Expression): boolean {
  let cur = strip(e)
  while (ts.isCallExpression(cur)) {
    const callee = strip(cur.expression)
    if (!ts.isPropertyAccessExpression(callee)) return false
    if (callee.name.text === 'responseText') return true
    cur = strip(callee.expression)
  }
  return false
}

interface Sites {
  readonly rawReads: Counts
  readonly lossyFolds: Counts
}

function bump(counts: Counts, key: string): void {
  counts[key] = (counts[key] ?? 0) + 1
}

function scanSource(rel: string, text: string): Sites {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const rawReads: Counts = {}
  const lossyFolds: Counts = {}
  const key = (n: ts.Node): string => `${rel}::${enclosingFn(n)}`
  const visit = (n: ts.Node): void => {
    if (ts.isPropertyAccessExpression(n) && n.name.text === 'responseBody') bump(rawReads, key(n))
    if (ts.isElementAccessExpression(n) && isLiteral(n.argumentExpression, 'responseBody'))
      bump(rawReads, key(n))
    if (
      ts.isBindingElement(n) &&
      ts.isObjectBindingPattern(n.parent) &&
      ((n.propertyName !== undefined &&
        (ts.isIdentifier(n.propertyName) || ts.isStringLiteral(n.propertyName)) &&
        n.propertyName.text === 'responseBody') ||
        (n.propertyName === undefined && ts.isIdentifier(n.name) && n.name.text === 'responseBody'))
    )
      bump(rawReads, key(n))
    if (
      ts.isConditionalExpression(n) &&
      literals(n.condition).has(LOSSY) &&
      (isLiteral(n.whenTrue, '') || isLiteral(n.whenFalse, ''))
    )
      bump(lossyFolds, key(n))
    else if (isOr(n) && !isOr(n.parent)) {
      const lits = literals(n)
      // Outermost disjunction only (one count per chain); a conditional above already counted its `''` fold.
      const counted =
        ts.isConditionalExpression(n.parent) &&
        n.parent.condition === n &&
        (isLiteral(n.parent.whenTrue, '') || isLiteral(n.parent.whenFalse, ''))
      if (lits.has(LOSSY) && lits.has(ABSENT) && !counted) bump(lossyFolds, key(n))
    }
    if (
      ts.isBinaryExpression(n) &&
      (n.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
        n.operatorToken.kind === ts.SyntaxKind.BarBarToken) &&
      isResponseTextCall(n.left) &&
      isLiteral(n.right, '')
    )
      bump(lossyFolds, key(n))
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { rawReads, lossyFolds }
}

function scanKernel(): Sites {
  const rawReads: Counts = {}
  const lossyFolds: Counts = {}
  for (const abs of [...SCAN_DIRS.flatMap(listTsFiles), ...C111_EXTRACTED_SUPPORT]) {
    const rel = relative(ROOT, abs).split('\\').join('/')
    const s = scanSource(rel, readFileSync(abs, 'utf8'))
    for (const [k, v] of Object.entries(s.rawReads)) rawReads[k] = (rawReads[k] ?? 0) + v
    for (const [k, v] of Object.entries(s.lossyFolds)) lossyFolds[k] = (lossyFolds[k] ?? 0) + v
  }
  return { rawReads, lossyFolds }
}

const sorted = (c: Counts): Counts =>
  Object.fromEntries(Object.entries(c).sort(([a], [b]) => a.localeCompare(b)))

describe('kernel custody-view body-read guard', () => {
  const sites = scanKernel()

  it('no oracle or causal module reads a raw .responseBody outside the custody view', () => {
    assert.deepEqual(
      sorted(sites.rawReads),
      sorted(RAW_RESPONSE_BODY_READ_ALLOWLIST),
      'read response bodies through sealFactCustodyView(..).responsePayload / responseText, never .responseBody',
    )
  })

  it('lossy-to-empty folds match the shrink-only allowlist exactly (no new site; migrated sites are dropped)', () => {
    const extra = Object.entries(sites.lossyFolds).filter(
      ([k, v]) => v > (LOSSY_TO_EMPTY_FOLD_ALLOWLIST[k] ?? 0),
    )
    assert.deepEqual(
      extra,
      [],
      'a pre_parsed_lossy body (or the custody view null) must fail closed, never read as an empty body',
    )
    const stale = Object.entries(LOSSY_TO_EMPTY_FOLD_ALLOWLIST).filter(
      ([k, v]) => (sites.lossyFolds[k] ?? 0) < v,
    )
    assert.deepEqual(stale, [], 'shrink LOSSY_TO_EMPTY_FOLD_ALLOWLIST: these sites were migrated')
  })

  it('boundary-witness has no lossy-to-empty fold and no raw body read', () => {
    const bw = 'src/server/kernel/oracles/boundary-witness.ts::'
    const hits = [...Object.keys(sites.rawReads), ...Object.keys(sites.lossyFolds)].filter(k =>
      k.startsWith(bw),
    )
    assert.deepEqual(hits, [])
  })

  it('the scanner flags each fold shape and raw read, and ignores writes and the custody-view seam', () => {
    const src = [
      "const a = (t: T) => t.suffix === 'envelope_absent' || t.suffix === 'pre_parsed_lossy' ? '' : null",
      "function b(t: T) { return t.suffix === 'pre_parsed_lossy' ? '' : null }",
      "function c(t: T) { if (t.suffix === 'envelope_absent' || t.suffix === 'pre_parsed_lossy') return 'absent' }",
      "function d(v: V, f: F) { return v.responseText(f)?.trim() ?? '' }",
      'function e(f: F) { return f.responseBody }',
      "function g(f: F) { return f['responseBody'] }",
      'function h({ responseBody }: F) { return responseBody }',
      'function i(f: F) { const { responseBody: raw } = f; return raw }',
      'function ok1(f: F) { return { ...f, responseBody: null } }',
      'function ok2(v: V, f: F) { return v.responseText(f) ?? null }',
      "function ok3(t: T) { return t.suffix === 'envelope_absent' ? '' : null }",
      'interface ok4 { readonly responseBody: string | null }',
    ].join('\n')
    const s = scanSource('x.ts', src)
    assert.deepEqual(sorted(s.lossyFolds), {
      'x.ts::a': 1,
      'x.ts::b': 1,
      'x.ts::c': 1,
      'x.ts::d': 1,
    })
    assert.deepEqual(sorted(s.rawReads), { 'x.ts::e': 1, 'x.ts::g': 1, 'x.ts::h': 1, 'x.ts::i': 1 })
  })
})
