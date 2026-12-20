/**
 * DESIGN-JAM-META-V2 (c): no vacuous clean-twin / negative-control FP pins in `tests/**\/*.test.ts`.
 *
 * A clean-twin case is a `test` / `it` call whose title, or an enclosing `describe` title, names a clean twin or a
 * negative control. One parser-only pass over the shared context flags two shapes:
 *
 *   - `VACUOUS-REJECT` — the case asserts `confirmed` is false (`assert.equal(x.confirmed, false)`,
 *     `expect(x.confirmed).toBe(false)`, `assert.ok(!x.confirmed)`, ...) but proves neither (a) WHY it rejected — a
 *     same-case assertion over a `reasonCode` / `failedStage` / `reason` value that is not a generic harness
 *     misuse/setup code (`script_error`, `no_auth_jar_opened`, `unbuildable_receipt`, `sandbox_api_misuse`) — nor
 *     (b) that the harness confirms at all: a `confirmed` true assertion somewhere in the same file (the paired
 *     vulnerable twin). A bare `confirmed === false` passes just as well when the harness never builds.
 *   - `PARKED-CONTROL` — `.skip` / `.todo` (or a `{ skip }` / `{ todo }` option) on a clean-twin case or describe: a
 *     parked negative control hides a live false positive behind a green suite.
 *   - `PARKED-LOOPBACK-TP` — the same parking on ANY `test` / `it` / `describe` in a top-level `tests/dj-*.test.ts`
 *     or `tests/*loopback*.test.ts` suite: a parked loopback TP hides a recall gap behind a green suite. A reason
 *     bound to a file-level `const` (`todo: TP_BLOCKER`) parks just as unconditionally as an inline literal.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const TEST_FILE = /\.test\.ts$/
/** Design-Jam and loopback suites (top level of `tests/`): every parked case there is flagged, not only twins. */
const LOOPBACK_TP_FILE = /^tests\/(dj-[^/]*|[^/]*loopback[^/]*)\.test\.ts$/
/** Raw-text prefilter (a superset of the title seed, never a verdict): a file that cannot hit is never parsed. */
const CLEAN_TWIN_TEXT = /clean[\s_-]?twin|negative[\s_-]?control/i
const CASE_CALLEES: ReadonlySet<string> = new Set(['test', 'it'])
const SUITE_CALLEES: ReadonlySet<string> = new Set(['describe', 'suite'])
const PARKED_MODIFIERS: ReadonlySet<string> = new Set(['skip', 'todo'])
const REASON_KEYS: ReadonlySet<string> = new Set([
  'reasonCode',
  'failedStage',
  'reason',
  'rejectedBy',
  'rejectCode',
])
/** Corpus-metadata receivers (`case.expected.confirmed`): a declared expectation, never a verdict under test. */
const METADATA_RECEIVERS: ReadonlySet<string> = new Set(['expected', 'expect'])
/** Harness misuse/setup codes: proof the harness never ran, never a clean-twin rejection reason. */
const GENERIC_REASONS: ReadonlySet<string> = new Set([
  'script_error',
  'no_auth_jar_opened',
  'unbuildable_receipt',
  'sandbox_api_misuse',
])
const EQUALITY_ASSERTS: ReadonlySet<string> = new Set([
  'equal',
  'strictEqual',
  'deepEqual',
  'deepStrictEqual',
])
const EQUALITY_MATCHERS: ReadonlySet<string> = new Set(['toBe', 'toEqual', 'toStrictEqual'])
const TRUTHY_ASSERTS: ReadonlySet<string> = new Set(['ok', 'assert', 'isTrue'])
/**
 * `assert.*` callees that can pin a reason (`expect(..)` matcher chains always can). The negated forms count too:
 * `notEqual(vuln.reasonCode, 'missing_attacker_baseline_control')` proves the twin got past harness setup.
 */
const REASON_ASSERTS: ReadonlySet<string> = new Set([
  ...EQUALITY_ASSERTS,
  ...TRUTHY_ASSERTS,
  'match',
  'notEqual',
  'notStrictEqual',
  'doesNotMatch',
])

/** `dynamic` = compared to a computed boolean (`v.confirmed === (side === 'tp')`): it can pin a positive. */
/**
 * Shrink-only debt ledger (zero new ids, counts only go down): pins that predate this rule carry
 * `// kovo-twin-debt: <id>` on the case's line or in the `//` comment block directly above it. Each id must exempt
 * exactly its count — one more annotated hit is new debt, one fewer means the count must shrink.
 *   - `parked:awaiting-host-or-kernel-fix`: `todo` cases whose reason names the pending host/kernel fix;
 *   - `vacuous:pre-rule-reject-pin`: loopback clean twins that still owe a reasonCode pin or a paired TP.
 */
const SHRINK_ONLY_DEBT: Readonly<Record<string, number>> = {
  'parked:awaiting-host-or-kernel-fix': 5,
  'vacuous:pre-rule-reject-pin': 6,
}
/**
 * Shrink-only `PARKED-LOOPBACK-TP` ledger for parked cases that predate the rule, keyed by suite stem
 * (`tests/<stem>.test.ts`) -> exact parked-case count. Zero new stems; un-parking a case means shrinking its count.
 */
const LEGACY_DEBT: Readonly<Record<string, number>> = {
  'choreography-loopback-twin': 1,
  'dj-rcp-s4-rolling-cookie-loopback': 1,
  'tenancy-b10a-third-tenant-control-loopback-twin': 1,
}
const DEBT_ANNOTATION = /kovo-twin-debt:\s*([a-z-]+:[a-z][\w-]*)/

interface Hit {
  readonly rule: Rule
  readonly message: string
  /** The `kovo-twin-debt: <id>` annotation on the case (`null` = none). */
  readonly debtId: string | null
}

type Bool = 'true' | 'false' | 'dynamic'
type Rule = 'VACUOUS-REJECT' | 'PARKED-CONTROL' | 'PARKED-LOOPBACK-TP'

const REMEDY: Readonly<Record<Rule, string>> = {
  'VACUOUS-REJECT':
    'asserts `confirmed` false with no specific reasonCode/failedStage/reason and no paired `confirmed` true in the file',
  'PARKED-CONTROL':
    'parks a clean-twin / negative-control case; un-skip it and fix the false positive',
  'PARKED-LOOPBACK-TP':
    'parks a case in a Design-Jam / loopback suite; un-park it and land the fix (or hand the gap back as a stream)',
}

const literalText = (e: ts.Expression): string | null => {
  const u = unwrapExpression(e)
  return ts.isStringLiteralLike(u) ? u.text : null
}

const boolOf = (e: ts.Expression): Bool => {
  const k = unwrapExpression(e).kind
  return k === ts.SyntaxKind.TrueKeyword
    ? 'true'
    : k === ts.SyntaxKind.FalseKeyword
      ? 'false'
      : 'dynamic'
}

/** A verdict's `confirmed` read: `v.confirmed` / `v['confirmed']`, never `case.expected.confirmed` metadata. */
const isVerdictConfirmed = (e: ts.Expression): boolean => {
  const u = unwrapExpression(e)
  if (keyOf(u) !== 'confirmed' || ts.isIdentifier(u)) return false
  const receiver = (u as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression
  return !METADATA_RECEIVERS.has(keyOf(receiver) ?? '')
}

/** The accessed property name (`x.confirmed`, `x['confirmed']`) or a bare identifier's name. */
const keyOf = (e: ts.Expression): string | null => {
  const u = unwrapExpression(e)
  if (ts.isIdentifier(u)) return u.text
  if (ts.isPropertyAccessExpression(u)) return u.name.text
  if (ts.isElementAccessExpression(u)) return literalText(u.argumentExpression)
  return null
}

/** `test` / `it` / `describe` call head: base callee name plus a trailing `.skip` / `.todo` / `.only` modifier. */
function callHead(
  call: ts.CallExpression,
): { readonly base: string; readonly mod: string | null } | null {
  const callee = unwrapExpression(call.expression)
  if (ts.isIdentifier(callee)) return { base: callee.text, mod: null }
  if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression))
    return { base: callee.expression.text, mod: callee.name.text }
  return null
}

const titleOf = (call: ts.CallExpression): string | null => {
  const first = call.arguments[0]
  if (first === undefined) return null
  const u = unwrapExpression(first)
  if (ts.isStringLiteralLike(u)) return u.text
  return ts.isTemplateExpression(u) ? u.getText() : null
}

/**
 * `{ todo: '...' }` / `{ skip: true }` / `{ todo: REASON }` (a file-level `const` of such a value) park a case for
 * good; `{ skip: !existsSync(KIT) }` gates on the env.
 */
function isUnconditional(e: ts.Expression, consts: ReadonlySet<string>): boolean {
  const u = unwrapExpression(e)
  if (ts.isBinaryExpression(u) && u.operatorToken.kind === ts.SyntaxKind.PlusToken)
    return isUnconditional(u.left, consts) && isUnconditional(u.right, consts)
  return (
    u.kind === ts.SyntaxKind.TrueKeyword ||
    ts.isStringLiteralLike(u) ||
    ts.isTemplateExpression(u) ||
    (ts.isIdentifier(u) && consts.has(u.text))
  )
}

/** File-level `const NAME = <unconditional>` bindings, in declaration order (a later one may reference an earlier). */
function unconditionalConsts(sf: ts.SourceFile): Set<string> {
  const out = new Set<string>()
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st) || !(st.declarationList.flags & ts.NodeFlags.Const)) continue
    for (const d of st.declarationList.declarations)
      if (ts.isIdentifier(d.name) && d.initializer && isUnconditional(d.initializer, out))
        out.add(d.name.text)
  }
  return out
}

const hasParkedOption = (call: ts.CallExpression, consts: ReadonlySet<string>): boolean =>
  call.arguments.some(
    a =>
      ts.isObjectLiteralExpression(a) &&
      a.properties.some(
        p =>
          ts.isPropertyAssignment(p) &&
          PARKED_MODIFIERS.has(keyOf(p.name as ts.Expression) ?? '') &&
          isUnconditional(p.initializer, consts),
      ),
  )

/**
 * `assert.equal(actual, expected)` over `confirmed`: a direct read, a tuple slot
 * (`deepEqual([v.confirmed, v.rejectedBy], [true, null])`), or the verdict label (`equal(verdictOf(r), 'confirmed')`).
 */
function equalityBool(actual: ts.Expression, expected: ts.Expression): Bool | null {
  if (isVerdictConfirmed(actual)) return boolOf(expected)
  if (literalText(expected) === 'confirmed') return 'true'
  const [xs, ys] = [unwrapExpression(actual), unwrapExpression(expected)]
  if (!ts.isArrayLiteralExpression(xs) || !ts.isArrayLiteralExpression(ys)) return null
  const slot = xs.elements.findIndex(isVerdictConfirmed)
  const want = ys.elements[slot]
  return slot >= 0 && want !== undefined ? boolOf(want) : null
}

/** The asserted boolean of `confirmed` in one assertion call (`null` = not a `confirmed` assertion). */
function confirmedAssertion(call: ts.CallExpression): Bool | null {
  const callee = unwrapExpression(call.expression)
  const name = ts.isIdentifier(callee)
    ? callee.text
    : ts.isPropertyAccessExpression(callee)
      ? callee.name.text
      : null
  if (name === null) return null
  const [a, b] = call.arguments
  if (EQUALITY_ASSERTS.has(name) && a !== undefined && b !== undefined)
    return equalityBool(a, b) ?? equalityBool(b, a)
  if (TRUTHY_ASSERTS.has(name) && a !== undefined) {
    const u = unwrapExpression(a)
    if (isVerdictConfirmed(u)) return 'true'
    if (
      ts.isPrefixUnaryExpression(u) &&
      u.operator === ts.SyntaxKind.ExclamationToken &&
      isVerdictConfirmed(u.operand)
    )
      return 'false'
    if (ts.isBinaryExpression(u) && u.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken)
      return isVerdictConfirmed(u.left)
        ? boolOf(u.right)
        : isVerdictConfirmed(u.right)
          ? boolOf(u.left)
          : null
    return null
  }
  // `expect(x.confirmed).toBe(false)` / `.toBeFalsy()` / `.toBeTruthy()`.
  if (!ts.isPropertyAccessExpression(callee)) return null
  const subject = unwrapExpression(callee.expression)
  if (!ts.isCallExpression(subject) || keyOf(subject.expression) !== 'expect') return null
  if (subject.arguments.length === 0 || !isVerdictConfirmed(subject.arguments[0]!)) return null
  if (EQUALITY_MATCHERS.has(name) && a !== undefined) return boolOf(a)
  return name === 'toBeFalsy' ? 'false' : name === 'toBeTruthy' ? 'true' : null
}

/**
 * Whether `call` asserts a specific rejection reason: a `reasonCode` / `failedStage` / `reason` read (or object
 * key) among its arguments or `expect` subject, never pinned only to a generic misuse/setup code.
 */
function assertsSpecificReason(call: ts.CallExpression, aliases: ReadonlySet<string>): boolean {
  const callee = unwrapExpression(call.expression)
  const subject = ts.isPropertyAccessExpression(callee) ? unwrapExpression(callee.expression) : null
  const expectChain =
    subject !== null && ts.isCallExpression(subject) && keyOf(subject.expression) === 'expect'
  if (!expectChain && !REASON_ASSERTS.has(keyOf(callee) ?? '')) return false
  let reasonRead = false
  const pinned: string[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionLike(n)) return
    if (ts.isPropertyAssignment(n) && REASON_KEYS.has(keyOf(n.name as ts.Expression) ?? '')) {
      reasonRead = true
      const lit = literalText(n.initializer)
      if (lit !== null) pinned.push(lit)
    } else if (
      (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) &&
      REASON_KEYS.has(keyOf(n) ?? '')
    )
      reasonRead = true
    else if (ts.isIdentifier(n) && aliases.has(n.text)) reasonRead = true
    else if (ts.isStringLiteralLike(n)) pinned.push(n.text)
    ts.forEachChild(n, visit)
  }
  if (expectChain) (subject as ts.CallExpression).arguments.forEach(visit)
  call.arguments.slice(0, 2).forEach(visit)
  return reasonRead && !(pinned.length > 0 && pinned.every(p => GENERIC_REASONS.has(p)))
}

interface CaseFacts {
  readonly assertsFalse: boolean
  readonly specificReason: boolean
}

const isReasonRead = (e: ts.Expression): boolean => {
  const u = unwrapExpression(e)
  return (
    (ts.isPropertyAccessExpression(u) || ts.isElementAccessExpression(u)) &&
    REASON_KEYS.has(keyOf(u) ?? '')
  )
}

/** Same-case locals bound to a reason (`const code = out.reasonCode`, `const { reasonCode } = out`). */
function reasonAliases(body: ts.Node): Set<string> {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (
      ts.isVariableDeclaration(n) &&
      ts.isIdentifier(n.name) &&
      n.initializer &&
      isReasonRead(n.initializer)
    )
      out.add(n.name.text)
    if (ts.isBindingElement(n) && ts.isIdentifier(n.name)) {
      const key =
        n.propertyName === undefined ? n.name.text : keyOf(n.propertyName as ts.Expression)
      if (REASON_KEYS.has(key ?? '')) out.add(n.name.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(body)
  return out
}

function caseFacts(body: ts.Node): CaseFacts {
  let assertsFalse = false
  let specificReason = false
  const aliases = reasonAliases(body)
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      if (confirmedAssertion(n) === 'false') assertsFalse = true
      else if (assertsSpecificReason(n, aliases)) specificReason = true
    }
    ts.forEachChild(n, visit)
  }
  visit(body)
  return { assertsFalse, specificReason }
}

function scanFile(rel: string, sf: ts.SourceFile): Hit[] {
  const out: Hit[] = []
  const consts = unconditionalConsts(sf)
  const scoped = LOOPBACK_TP_FILE.test(rel)
  let pairedPositive = false
  const vacuous: ts.CallExpression[] = []
  const starts = sf.getLineStarts()
  const lineText = (i: number): string => sf.text.slice(starts[i], starts[i + 1] ?? sf.text.length)
  const debtIdAt = (line: number): string | null => {
    for (let i = line; i >= 0; i -= 1) {
      const text = lineText(i)
      if (i < line && !text.trimStart().startsWith('//')) return null
      const m = DEBT_ANNOTATION.exec(text)
      if (m) return m[1]!
    }
    return null
  }
  const flag = (n: ts.Node, rule: Rule, title: string): void => {
    const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line
    out.push({
      rule,
      message: `${rel}:${line + 1}: ${rule} \`${title}\` ${REMEDY[rule]}`,
      debtId: debtIdAt(line),
    })
  }
  const visit = (n: ts.Node, inCleanSuite: boolean): void => {
    if (!ts.isCallExpression(n)) {
      ts.forEachChild(n, c => visit(c, inCleanSuite))
      return
    }
    const asserted = confirmedAssertion(n)
    if (asserted === 'true' || asserted === 'dynamic') pairedPositive = true
    const head = callHead(n)
    const title = titleOf(n)
    const isCase = head !== null && CASE_CALLEES.has(head.base)
    const isSuite = head !== null && SUITE_CALLEES.has(head.base)
    if ((isCase || isSuite) && title !== null) {
      const clean = inCleanSuite || CLEAN_TWIN_TEXT.test(title)
      const parked = PARKED_MODIFIERS.has(head.mod ?? '') || hasParkedOption(n, consts)
      if (parked && clean) flag(n, 'PARKED-CONTROL', title)
      else if (parked && scoped) flag(n, 'PARKED-LOOPBACK-TP', title)
      else if (clean && isCase) {
        const facts = caseFacts(n)
        if (facts.assertsFalse && !facts.specificReason) vacuous.push(n)
      }
      ts.forEachChild(n, c => visit(c, clean))
      return
    }
    ts.forEachChild(n, c => visit(c, inCleanSuite))
  }
  visit(sf, false)
  if (!pairedPositive) for (const c of vacuous) flag(c, 'VACUOUS-REJECT', titleOf(c)!)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  if (!ctx.exists('tests')) return []
  const out: string[] = []
  const debt = new Map<string, string[]>()
  const legacy = new Map<string, string[]>()
  for (const rel of ctx.files('tests')) {
    if (!TEST_FILE.test(rel)) continue
    if (!LOOPBACK_TP_FILE.test(rel) && !CLEAN_TWIN_TEXT.test(ctx.read(rel))) continue
    const stem = rel.slice('tests/'.length, -'.test.ts'.length)
    for (const h of scanFile(rel, ctx.sourceFile(rel))) {
      if (h.rule === 'PARKED-LOOPBACK-TP' && Object.hasOwn(LEGACY_DEBT, stem))
        legacy.set(stem, [...(legacy.get(stem) ?? []), h.message])
      else if (h.debtId !== null && Object.hasOwn(SHRINK_ONLY_DEBT, h.debtId))
        debt.set(h.debtId, [...(debt.get(h.debtId) ?? []), h.message])
      else out.push(h.message)
    }
  }
  for (const [id, allowed] of Object.entries(SHRINK_ONLY_DEBT)) {
    const used = debt.get(id) ?? []
    if (used.length > allowed)
      out.push(
        ...used.map(m => `${m} (SHRINK_ONLY_DEBT['${id}'] = ${allowed} is full; fix it instead)`),
      )
    else if (used.length < allowed)
      out.push(
        `stale SHRINK_ONLY_DEBT['${id}'] = ${allowed}; ${used.length} annotated hit(s) remain, shrink it`,
      )
  }
  for (const [stem, allowed] of Object.entries(LEGACY_DEBT)) {
    // A suite absent from the tree (a deleted suite, or a synthetic fixture tree) holds no parked case to pin.
    if (!ctx.exists(`tests/${stem}.test.ts`)) continue
    const used = legacy.get(stem) ?? []
    if (used.length > allowed)
      out.push(
        ...used.map(m => `${m} (LEGACY_DEBT['${stem}'] = ${allowed} is full; un-park it instead)`),
      )
    else if (used.length < allowed)
      out.push(
        `stale LEGACY_DEBT['${stem}'] = ${allowed}; ${used.length} parked case(s) remain, shrink it`,
      )
  }
  return out
}

/** A synthetic fixture-tree suite path (never a real suite: `scripts-test-path-literals` bans naming those). */
const fixtureSuite = (name: string): string => `tests/${name}.test.ts`

/** One annotated vacuous case per debt slot: the clean fixture spends every ledger count exactly. */
const debtFixture = (): string =>
  Object.entries(SHRINK_ONLY_DEBT)
    .flatMap(([id, n]) =>
      Array.from({ length: n }, (_, i) =>
        [
          `// kovo-twin-debt: ${id}`,
          `test('clean twin ${id} ${i}', () => { assert.ok(!run().confirmed) })`,
        ].join('\n'),
      ),
    )
    .join('\n')

export const invariant: RepoInvariant = {
  id: 'no-vacuous-clean-twin',
  description:
    'clean-twin / negative-control tests pin a specific rejection reason or a paired confirmed:true, and are never parked',
  check,
  fixtures: {
    clean: {
      [fixtureSuite('twin-reason')]: [
        "test('clean twin rejects on the owner predicate', () => {",
        '  const v = run(cleanTwin)',
        '  assert.equal(v.confirmed, false)',
        "  assert.equal(v.reasonCode, 'owner_predicate_holds')",
        '})',
        '',
      ].join('\n'),
      [fixtureSuite('twin-paired')]: [
        "describe('negative controls', () => {",
        "  it('vulnerable twin confirms', () => { expect(run(vuln).confirmed).toBe(true) })",
        "  it('clean twin rejects', () => { expect(run(clean).confirmed).toBe(false) })",
        '})',
        '',
      ].join('\n'),
      [fixtureSuite('twin-debt')]: debtFixture(),
      [fixtureSuite('dj-example-loopback')]: [
        "test('TP confirm', async () => { assert.equal(run(vuln).confirmed, true) })",
        "test('env-gated TP', { skip: !hasKit() }, async () => { assert.ok(run(vuln).confirmed) })",
        '',
      ].join('\n'),
      [fixtureSuite('nested/dj-not-top-level')]: "test.todo('a nested suite is out of scope')\n",
    },
    violating: {
      [fixtureSuite('twin-vacuous')]: [
        "test('clean twin rejects', () => {",
        '  assert.equal(run(cleanTwin).confirmed, false)',
        '})',
        "test('clean-twin generic reason', () => {",
        '  const v = run(cleanTwin)',
        '  assert.ok(!v.confirmed)',
        "  assert.equal(v.reasonCode, 'script_error')",
        '})',
        "test.todo('negative control: tenant B cannot read tenant A')",
        "describe.skip('clean twin suite', () => {})",
        '// kovo-twin-debt: vacuous:unlisted-id',
        "test('clean twin with an unlisted debt id', () => { assert.ok(!run().confirmed) })",
        '',
      ].join('\n'),
      [fixtureSuite('dj-example-loopback')]: [
        "const BLOCKER = 'awaiting ' + 'a kernel fix'",
        "test('TP confirm', { todo: BLOCKER }, async () => { assert.ok(run(vuln).confirmed) })",
        "it.skip('TP confirms over loopback', () => {})",
        '',
      ].join('\n'),
    },
  },
}
