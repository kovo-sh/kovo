/**
 * BAN-ARBITRARY-CAPS (c): no invented anti-bloat ceilings in `tests/**` or `scripts/**` (`.agents/rules/runtime-caps.md`
 * item 1). One parser-only AST pass over the shared context flags three shapes:
 *
 *   - `CAP-NAME` — a declared binding whose name is an anti-bloat ceiling (`*_BYTE_BUDGET`, `*_MAX_TOKENS`,
 *     `*_LINE_CEILING`, `*_LOC_BUDGET`, `*_DTS_MAX_BYTES`, `BRIEF_MAX_BYTES`, `MAX_COMMITTED_CASSETTES`,
 *     `MAX_CASSETTE_BYTES`; in `tests/**` also any `*_MAX_BYTES` / `*_MAX_LINES` / `*_MAX_MS`), unless its initializer
 *     reads a constant imported from the registered budgets (`src/server/run-safety-budgets.ts`,
 *     `src/server/core/budgets/**`) or the name is a hard platform limit (`PLATFORM_BEDROCK`). Imported names are
 *     never declarations here, so `import { X_MAX_BYTES } from '…/run-safety-budgets.ts'` always passes.
 *   - `LOC-CEILING` — a `.split('\n').length` value (directly or through a `const`) compared with `<`/`<=`/`>`/`>=`
 *     against a numeric constant, in `tests/**` or `scripts/static-invariants/**`.
 *   - `WALL-CLOCK-CEILING` — in `tests/**`, an assertion that a `performance.now()` / `Date.now()` /
 *     `process.cpuUsage()` / `process.threadCpuUsage()` / `process.hrtime()` elapsed value stays under a numeric constant (`assert(x < N)`,
 *     `assert.ok(N >= x)`, `expect(x).toBeLessThan(N)`), outside the calibrated `checkPerfBudget` /
 *     `checkShardBudget` helpers. Lower bounds (`elapsed >= delay`) are timer contracts and pass.
 *
 * Values are tracked through arithmetic and `Math.*` / `Number(..)` only (never into other calls), so a clock read
 * passed as an argument never taints an unrelated result.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

/** Hard external limits (22 KiB `AGENTS.md`, 45 KB / 800-line `read_file`, Linux `ARG_MAX` / `sun_path`). */
const PLATFORM_BEDROCK: ReadonlySet<string> = new Set([
  'MAX_AGENTS_MD_BYTES',
  'MAX_SKILL_READ_BYTES',
  'MAX_SKILL_READ_LINES',
  'EXEC_ARG_MAX_BYTES',
  'MAX_UNIX_SOCKET_PATH_BYTES',
])
/**
 * Shrink-only (zero new entries): a hit is exempt only when its line, or the contiguous `//` comment block directly
 * above it, carries `// kovo-cap: <id>` with an id listed here; every id must still exempt >= 1 hit (a stale id is a
 * violation, so the set only shrinks).
 *   - `physical:WARM_FARM_CASSETTE_FILE_BYTES`: `MAX_CASSETTE_BYTES` bounds the `readFileSync` of one pinned cassette
 *     (an OOM guard, not repo bloat);
 *   - `timer-contract:OOB_DRAIN_CANCELLED_ROUND`: pins "a cancelled round never waits out the drain window" against
 *     the window constant under test, not a machine-speed budget.
 */
const SHRINK_ONLY_GUARD_IDS: readonly string[] = [
  'physical:WARM_FARM_CASSETTE_FILE_BYTES',
  'timer-contract:OOB_DRAIN_CANCELLED_ROUND',
]
const GUARD_ANNOTATION = /kovo-cap:\s*([a-z-]+:[A-Za-z][\w.:-]*)/
/** The calibrated timing helpers: the only `tests/**` files that may compare elapsed time to a number. */
const CALIBRATED_TIMING_HELPERS: ReadonlySet<string> = new Set([
  'tests/helpers/perf-budget.ts',
  'tests/helpers/shard-cpu-budget.ts',
])
const ANY_SCOPE_CAP_NAME =
  /(?:_BYTE_BUDGET|_MAX_TOKENS|_LINE_CEILING|_LOC_BUDGET|_DTS_MAX_BYTES)$|^(?:BRIEF_MAX_BYTES|MAX_COMMITTED_CASSETTES|MAX_CASSETTE_BYTES)$/
const TESTS_CAP_NAME = /(?:^|_)MAX_(?:BYTES|LINES|MS)$/
/**
 * Raw-text prefilters (supersets of each AST rule's seed, never a verdict): a file that cannot hit is never parsed.
 * A banned name must appear verbatim; a LOC seed needs a literal `\n` split; an elapsed delta needs two clock reads
 * or a `cpuUsage(prev)` / `hrtime(prev)` call.
 */
const CAP_NAME_TEXT =
  /_BYTE_BUDGET|_MAX_TOKENS|_LINE_CEILING|_LOC_BUDGET|_DTS_MAX_BYTES|BRIEF_MAX_BYTES|MAX_COMMITTED_CASSETTES|MAX_CASSETTE_BYTES/
const TESTS_CAP_NAME_TEXT = /MAX_(?:BYTES|LINES|MS)\b/
const NEWLINE_SPLIT_TEXT = /\.split\(\s*['"`/][^'"`/\n]*\\n/
const CLOCK_READ_TEXT = /\b(?:Date\.now|performance\.now|cpuUsage|threadCpuUsage|hrtime)\b/g
const DELTA_CLOCK_TEXT = /\b(?:cpuUsage|threadCpuUsage|hrtime)\(\s*[^\s)]/
const SOURCE_FILE = /\.(?:[cm]?[jt]s|tsx)$/
const DECLARATION_FILE = /\.d\.[cm]?ts$/
const REGISTERED_BUDGET_MODULE = /(?:^|\/)run-safety-budgets(?:\.ts)?$|(?:^|\/)core\/budgets\//
const VALUE_PASSTHROUGH_CALLS: ReadonlySet<string> = new Set([
  'Number',
  'Math.round',
  'Math.floor',
  'Math.ceil',
  'Math.trunc',
  'Math.abs',
  'Math.max',
  'Math.min',
])
const CLOCK_CALLS: ReadonlySet<string> = new Set([
  'performance.now',
  'Date.now',
  'process.cpuUsage',
  'process.threadCpuUsage',
  'process.hrtime',
  'process.hrtime.bigint',
])
const ASSERT_CALLEES = /^(?:assert|(?:[\w$.]+\.)?(?:ok|assert|isTrue))$/
const UPPER_BOUND_MATCHERS: ReadonlySet<string> = new Set(['toBeLessThan', 'toBeLessThanOrEqual'])
const RELATIONAL: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
])
const ARITHMETIC: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.PlusToken,
  ts.SyntaxKind.MinusToken,
  ts.SyntaxKind.AsteriskToken,
  ts.SyntaxKind.SlashToken,
  ts.SyntaxKind.AsteriskAsteriskToken,
  ts.SyntaxKind.PercentToken,
])

export type CapRule = 'CAP-NAME' | 'LOC-CEILING' | 'WALL-CLOCK-CEILING'

export interface CapHit {
  readonly rel: string
  readonly line: number
  readonly rule: CapRule
  /** The declared name (`CAP-NAME`) or the flagged expression's source text. */
  readonly text: string
  /** The `kovo-cap: <id>` annotation on the hit's line or the comment block above it (`null` = none). */
  readonly guardId: string | null
}

const REMEDY: Readonly<Record<CapRule, string>> = {
  'CAP-NAME':
    'an invented anti-bloat ceiling; import a registered budget or assert a structural invariant',
  'LOC-CEILING': 'caps a line count; pin a structural invariant instead',
  'WALL-CLOCK-CEILING':
    'is an uncalibrated wall-clock ceiling; use checkPerfBudget / checkShardBudget',
}

/** The file's scope for each rule (`null` = not scanned at all). */
export interface CapScanScope {
  readonly capNames: readonly RegExp[]
  readonly capNameText: readonly RegExp[]
  readonly locCeiling: boolean
  readonly wallClock: boolean
}

export function capScanScope(rel: string): CapScanScope | null {
  if (!SOURCE_FILE.test(rel) || DECLARATION_FILE.test(rel)) return null
  if (rel.startsWith('tests/'))
    return {
      capNames: [ANY_SCOPE_CAP_NAME, TESTS_CAP_NAME],
      capNameText: [CAP_NAME_TEXT, TESTS_CAP_NAME_TEXT],
      locCeiling: true,
      wallClock: !CALIBRATED_TIMING_HELPERS.has(rel),
    }
  if (rel.startsWith('scripts/'))
    return {
      capNames: [ANY_SCOPE_CAP_NAME],
      capNameText: [CAP_NAME_TEXT],
      locCeiling: rel.startsWith('scripts/static-invariants/'),
      wallClock: false,
    }
  return null
}

const calleeText = (e: ts.Expression): string | null => {
  const u = unwrapExpression(e)
  if (ts.isIdentifier(u)) return u.text
  if (ts.isPropertyAccessExpression(u)) {
    const head = calleeText(u.expression)
    return head === null ? null : `${head}.${u.name.text}`
  }
  return null
}

const isNewlineSplitLength = (e: ts.Expression): boolean => {
  if (!ts.isPropertyAccessExpression(e) || e.name.text !== 'length') return false
  const call = unwrapExpression(e.expression)
  if (!ts.isCallExpression(call) || !ts.isPropertyAccessExpression(call.expression)) return false
  if (call.expression.name.text !== 'split' || call.arguments.length === 0) return false
  const sep = unwrapExpression(call.arguments[0]!)
  if (ts.isStringLiteralLike(sep)) return sep.text.includes('\n')
  return ts.isRegularExpressionLiteral(sep) && sep.text.includes('\\n')
}

const isClockCall = (e: ts.Expression): boolean =>
  ts.isCallExpression(e) && CLOCK_CALLS.has(calleeText(e.expression) ?? '')

/** Per-file binding facts: banned-name candidates plus the value classifiers built over same-file `const`s. */
interface FileBindings {
  readonly decls: readonly ts.VariableDeclaration[]
  readonly budgetImports: ReadonlySet<string>
  /** A numeric literal, or arithmetic over literals and same-file numeric `const`s. */
  isNumericConst(e: ts.Expression): boolean
  /** Derived the same way from an elapsed delta: clock minus clock, or `process.cpuUsage(prev)` / `hrtime(prev)`. */
  isElapsed(e: ts.Expression): boolean
  /** Derived the same way from a `.split('\n').length`. */
  isLoc(e: ts.Expression): boolean
}

function collectBindings(sf: ts.SourceFile): FileBindings {
  const budgetImports = new Set<string>()
  const decls: ts.VariableDeclaration[] = []
  /** `decls` plus `const { user, system } = …` patterns, in source order. */
  const inits: ts.VariableDeclaration[] = []
  const visit = (node: ts.Node): void => {
    if (
      ts.isImportDeclaration(node) &&
      ts.isStringLiteral(node.moduleSpecifier) &&
      REGISTERED_BUDGET_MODULE.test(node.moduleSpecifier.text)
    ) {
      const clause = node.importClause
      if (clause?.name) budgetImports.add(clause.name.text)
      const nb = clause?.namedBindings
      if (nb && ts.isNamespaceImport(nb)) budgetImports.add(nb.name.text)
      if (nb && ts.isNamedImports(nb)) for (const el of nb.elements) budgetImports.add(el.name.text)
    }
    if (ts.isVariableDeclaration(node) && node.initializer) {
      inits.push(node)
      if (ts.isIdentifier(node.name)) decls.push(node)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  const numericConsts = new Set<string>()
  const clockDerived = new Set<string>()
  const elapsedDerived = new Set<string>()
  const locDerived = new Set<string>()
  const isNumericConst = (e: ts.Expression): boolean => {
    const u = unwrapExpression(e)
    if (ts.isNumericLiteral(u) || ts.isBigIntLiteral(u)) return true
    if (ts.isIdentifier(u)) return numericConsts.has(u.text)
    if (ts.isPrefixUnaryExpression(u)) return isNumericConst(u.operand)
    return (
      ts.isBinaryExpression(u) &&
      ARITHMETIC.has(u.operatorToken.kind) &&
      isNumericConst(u.left) &&
      isNumericConst(u.right)
    )
  }
  const derivedFrom = (seed: (e: ts.Expression) => boolean, names: ReadonlySet<string>) => {
    const walk = (e: ts.Expression): boolean => {
      const u = unwrapExpression(e)
      if (seed(u)) return true
      if (ts.isIdentifier(u)) return names.has(u.text)
      if (ts.isAwaitExpression(u)) return walk(u.expression)
      if (ts.isPrefixUnaryExpression(u)) return walk(u.operand)
      if (ts.isBinaryExpression(u))
        return ARITHMETIC.has(u.operatorToken.kind) && (walk(u.left) || walk(u.right))
      if (ts.isPropertyAccessExpression(u) || ts.isElementAccessExpression(u))
        return walk(u.expression)
      if (ts.isCallExpression(u)) {
        if (VALUE_PASSTHROUGH_CALLS.has(calleeText(u.expression) ?? ''))
          return u.arguments.some(walk)
        if (ts.isPropertyAccessExpression(u.expression) && u.expression.name.text === 'toFixed')
          return walk(u.expression.expression)
      }
      return false
    }
    return walk
  }
  const isClock = derivedFrom(isClockCall, clockDerived)
  const isElapsedSeed = (e: ts.Expression): boolean =>
    (ts.isBinaryExpression(e) &&
      e.operatorToken.kind === ts.SyntaxKind.MinusToken &&
      isClock(e.left) &&
      isClock(e.right)) ||
    (isClockCall(e) && (e as ts.CallExpression).arguments.length > 0)
  const isElapsed = derivedFrom(isElapsedSeed, elapsedDerived)
  const isLoc = derivedFrom(isNewlineSplitLength, locDerived)
  // One pass in source order: a `const` / `let` is read only after its declaration (TDZ), so a chain resolves.
  for (const d of inits) {
    const init = d.initializer!
    if (!ts.isIdentifier(d.name)) {
      // `const { user, system } = process.cpuUsage(prev)`: each part carries the clock value.
      for (const el of d.name.elements) {
        if (ts.isOmittedExpression(el) || !ts.isIdentifier(el.name)) continue
        if (isClock(init)) clockDerived.add(el.name.text)
        if (isElapsed(init)) elapsedDerived.add(el.name.text)
      }
      continue
    }
    const name = d.name.text
    if ((ts.getCombinedNodeFlags(d) & ts.NodeFlags.Const) !== 0 && isNumericConst(init))
      numericConsts.add(name)
    if (isClock(init)) clockDerived.add(name)
    if (isElapsed(init)) elapsedDerived.add(name)
    if (isLoc(init)) locDerived.add(name)
  }
  return { decls, budgetImports, isNumericConst, isElapsed, isLoc }
}

/** The constant side's name when it is a bedrock identifier (never a ceiling under this rule). */
const isBedrockOperand = (e: ts.Expression): boolean => {
  const u = unwrapExpression(e)
  return ts.isIdentifier(u) && PLATFORM_BEDROCK.has(u.text)
}

/** Where a comparison's verdict lands: an assertion's argument, an `if` condition, or anywhere else. */
type ComparisonSite = 'assertion' | 'if-guard' | 'other'

/** Walks up through parens and `&&` / `||` to the comparison's consuming site. */
function comparisonSite(bin: ts.Node): ComparisonSite {
  let cur: ts.Node = bin
  for (;;) {
    const p = cur.parent
    if (
      ts.isParenthesizedExpression(p) ||
      (ts.isBinaryExpression(p) &&
        (p.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
          p.operatorToken.kind === ts.SyntaxKind.BarBarToken))
    )
      cur = p
    else if (ts.isCallExpression(p) && p.arguments.includes(cur as ts.Expression)) {
      const callee = calleeText(p.expression)
      return callee !== null && ASSERT_CALLEES.test(callee) ? 'assertion' : 'other'
    } else return ts.isIfStatement(p) && p.expression === cur ? 'if-guard' : 'other'
  }
}

/**
 * Invented-cap hits in one parsed `tests/**` / `scripts/**` file. A ceiling is the measured value on the small side
 * of an asserted comparison (`assert.ok(n <= N)`) or on the big side of an `if` guard (`if (n > N) fail(..)`); the
 * opposite directions are floors (`assert.ok(n > 7000)` proves a fixture is big enough) and pass.
 */
export function scanInventedCaps(rel: string, sf: ts.SourceFile): CapHit[] {
  const scope = capScanScope(rel)
  if (scope === null) return []
  const b = collectBindings(sf)
  const out: CapHit[] = []
  const starts = sf.getLineStarts()
  const lineText = (i: number): string => sf.text.slice(starts[i], starts[i + 1] ?? sf.text.length)
  const guardIdAt = (line: number): string | null => {
    for (let i = line; i >= 0; i -= 1) {
      const text = lineText(i)
      if (i < line && !text.trimStart().startsWith('//')) return null
      const m = GUARD_ANNOTATION.exec(text)
      if (m) return m[1]!
    }
    return null
  }
  const hit = (n: ts.Node, rule: CapRule, text: string): void => {
    const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line
    out.push({ rel, rule, text, line: line + 1, guardId: guardIdAt(line) })
  }
  const ceilingOperand = (e: ts.Expression): boolean => b.isNumericConst(e) && !isBedrockOperand(e)

  for (const d of b.decls) {
    const name = (d.name as ts.Identifier).text
    if (PLATFORM_BEDROCK.has(name) || !scope.capNames.some(re => re.test(name))) continue
    let readsBudget = false
    const probe = (n: ts.Node): void => {
      if (ts.isIdentifier(n) && b.budgetImports.has(n.text)) readsBudget = true
      else ts.forEachChild(n, probe)
    }
    probe(d.initializer!)
    if (!readsBudget) hit(d, 'CAP-NAME', name)
  }

  const visit = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node) && RELATIONAL.has(node.operatorToken.kind)) {
      const kind = node.operatorToken.kind
      const leftIsSmaller =
        kind === ts.SyntaxKind.LessThanToken || kind === ts.SyntaxKind.LessThanEqualsToken
      const [small, big] = leftIsSmaller ? [node.left, node.right] : [node.right, node.left]
      const site = comparisonSite(node)
      const [measured, bound] =
        site === 'assertion' ? [small, big] : site === 'if-guard' ? [big, small] : [null, null]
      if (measured !== null && bound !== null && ceilingOperand(bound)) {
        if (scope.locCeiling && b.isLoc(measured)) hit(node, 'LOC-CEILING', node.getText(sf))
        if (scope.wallClock && site === 'assertion' && b.isElapsed(measured))
          hit(node, 'WALL-CLOCK-CEILING', node.getText(sf))
      }
    }
    if (
      scope.wallClock &&
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      UPPER_BOUND_MATCHERS.has(node.expression.name.text) &&
      node.arguments.length === 1 &&
      ceilingOperand(node.arguments[0]!)
    ) {
      const subject = unwrapExpression(node.expression.expression)
      if (
        ts.isCallExpression(subject) &&
        calleeText(subject.expression) === 'expect' &&
        subject.arguments.length > 0 &&
        b.isElapsed(subject.arguments[0]!)
      )
        hit(node, 'WALL-CLOCK-CEILING', node.getText(sf))
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Whether `text` can hold any hit under `scope` (cheap raw-text gate before the parse). */
function mayHit(scope: CapScanScope, text: string): boolean {
  return (
    scope.capNameText.some(re => re.test(text)) ||
    (scope.locCeiling && NEWLINE_SPLIT_TEXT.test(text)) ||
    (scope.wallClock &&
      ((text.match(CLOCK_READ_TEXT)?.length ?? 0) >= 2 || DELTA_CLOCK_TEXT.test(text)))
  )
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const used = new Set<string>()
  for (const root of ['tests', 'scripts']) {
    if (!ctx.exists(root)) continue
    for (const rel of ctx.files(root)) {
      const scope = capScanScope(rel)
      if (scope === null || !mayHit(scope, ctx.read(rel))) continue
      const hits = ctx.scan(import.meta.url, 'caps', rel, (_rel, _text, sf) =>
        scanInventedCaps(rel, sf()),
      )
      for (const h of hits) {
        if (h.guardId !== null && SHRINK_ONLY_GUARD_IDS.includes(h.guardId)) used.add(h.guardId)
        else out.push(`${h.rel}:${h.line}: ${h.rule} \`${h.text}\` ${REMEDY[h.rule]}`)
      }
    }
  }
  for (const id of SHRINK_ONLY_GUARD_IDS)
    if (!used.has(id))
      out.push(`stale SHRINK_ONLY_GUARD_IDS entry \`${id}\` exempts no hit; delete it`)
  return out
}

export const invariant: RepoInvariant = {
  id: 'no-invented-test-script-caps',
  description:
    'tests/** and scripts/** declare no anti-bloat byte/token/LOC/cassette ceilings and assert no raw LOC or wall-clock ceilings',
  check,
  fixtures: {
    clean: {
      'scripts/replay.mjs':
        'export const MAX_CASSETTE_BYTES = 32 << 20 // kovo-cap: physical:WARM_FARM_CASSETTE_FILE_BYTES\n',
      'tests/helpers/caps-clean.ts': [
        "import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../src/server/run-safety-budgets.ts'",
        'const MAX_AGENTS_MD_BYTES = 22 * 1024',
        'const BODY_MAX_BYTES = BROKER_RESPONSE_BODY_HARD_MAX_BYTES',
        "const lines = doc.split('\\n').length",
        'assert.ok(lines <= MAX_SKILL_READ_LINES)',
        'assert.ok(lines > 7000)',
        'const t0 = performance.now()',
        'assert.ok(performance.now() - t0 >= 50)',
        "checkPerfBudget({ name: 'x', observedMs: performance.now() - t0 })",
        'const DRAIN_MS = 1_500',
        '// kovo-cap: timer-contract:OOB_DRAIN_CANCELLED_ROUND',
        'assert.ok(Date.now() - t0 < DRAIN_MS / 2)',
        '',
      ].join('\n'),
    },
    violating: {
      'tests/helpers/caps-violating.ts': [
        'const CORE_BYTE_BUDGET = 3000',
        "assert.ok(src.split('\\n').length <= 600)",
        'const t0 = Date.now()',
        '// kovo-cap: timer-contract:UNLISTED_ID',
        'assert.ok(Date.now() - t0 < 2000)',
        '',
      ].join('\n'),
    },
  },
}
