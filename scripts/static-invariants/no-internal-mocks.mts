/**
 * TEST-MOCK-POLICY TM-1: no NEW internal-module mocks in `tests/**\/*.test.{ts,mts}`.
 *
 * A test that swaps out one of Kovo's own `src/` / `worker/` seams (a wire codec, the seal, prove-host, the run
 * engine) proves the fake, not the product. Only the outer edges may be faked: external LLM provider HTTP/streams
 * and `127.0.0.1` loopback targets (a `globalThis.fetch` / `node:http` fake or a test-helper server), the
 * Docker/Podman exec boundary (`node:child_process` or a test-helper shim) and clocks / timers / transport faults
 * (`Date`, `performance`, `AbortSignal`, `mock.timers`, `node:*` builtins).
 *
 * The classification is structural, never a name list: the root binding of every mock target is resolved through
 * the file's own imports, dynamic `import()` and local initializers. A target whose origin is a relative import
 * resolving into `src/` or `worker/` is internal, and so (fail closed) is an untraceable local mock target (a
 * parameter, `this`); a
 * `node:*` / bare-package import, an undeclared global or a relative import outside `src/` / `worker/` (test
 * helpers) is an outer edge. Hit shapes:
 *
 *   - `mock-module`: `mock.module(spec)` / `vi.mock` / `vi.doMock` / `jest.mock` / `jest.doMock` of an internal spec;
 *   - `mock-method`: `mock.method|getter|setter|property(target, ..)` / `vi.spyOn` / `jest.spyOn` on an internal
 *     target;
 *   - `prototype-patch`: `X.prototype.m = ..` with `X` internal;
 *   - `define-property`: `Object.defineProperty(target, ..)` on an internal target.
 *
 * INTERNAL_MOCK_BASELINE pins the per-file hit count on main when the guard landed (shrink-only): a file absent from
 * it or above its pin fails; a file below its pin (or gone) fails until the pin is lowered or dropped in the same
 * diff, so TM-2 burns the map down to empty.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

/**
 * Shrink-only per-file internal-mock hit counts on main when TM-1 landed (TM-2 burns these to 0), keyed by test
 * stem (`testStem`: the path under `tests/` without `.test.{ts,mts}`): a debt ledger, never a suite selector.
 */
export const INTERNAL_MOCK_BASELINE: Readonly<Record<string, number>> = {
  'chain-composite-persistence': 1,
  'dag-zero-nonkernel-storage': 2,
  'djlogs-sdk-and-wire-parity': 1,
  'esa-atomic-sink-drain-and-abort-race': 2,
  'host-receipt-oob-and-actor-provenance': 1,
  'persona-auth-session-hardening': 2,
  'prove-ergonomics-diagnostics': 1,
  'prove-host-decisive-probe-receipt-attribution': 2,
  'prove-host-ergonomics-settlement': 1,
  'prove-reason-code-telemetry-preservation': 1,
  'pulse6-universal-host-receipt-identity': 1,
  'replay-retest-broker-cut-body-mark': 1,
  'run-session-dispose-attach-fork-teardown': 1,
  'seam-host-receipt-browser-exec': 1,
  'seam-host-receipt-persistence': 3,
  'seam-oob-custody-and-arena-listener': 1,
  'seam-verdict-target-route': 2,
}

export type InternalMockKind = 'mock-module' | 'mock-method' | 'prototype-patch' | 'define-property'

export interface InternalMockHit {
  readonly kind: InternalMockKind
  readonly line: number
  /** The mocked module specifier or target expression text. */
  readonly target: string
}

const TEST_FILE = /\.test\.(?:ts|mts)$/
const TESTS_DIR = 'tests/'

/** The INTERNAL_MOCK_BASELINE key of a `tests/**\/*.test.{ts,mts}` path. */
export const testStem = (rel: string): string =>
  rel.slice(rel.startsWith(TESTS_DIR) ? TESTS_DIR.length : 0).replace(TEST_FILE, '')
/** Raw-text prefilter (a superset of every AST seed, never a verdict): a file that cannot hit is never parsed. */
const SEEDS = ['mock', 'spyOn', 'prototype', 'defineProperty']
const MODULE_MOCKERS: ReadonlySet<string> = new Set(['mock', 'doMock'])
const MOCK_FRAMEWORKS: ReadonlySet<string> = new Set(['vi', 'jest'])
const NODE_MOCK_TARGETERS: ReadonlySet<string> = new Set(['method', 'getter', 'setter', 'property'])
const INTERNAL_ROOTS = ['src/', 'worker/']

/** `local`: a value born in the test itself (a parameter, `this`, an object literal) whose seam is unknown. */
type Origin = 'internal' | 'local' | 'edge'

const nameOf = (e: ts.Expression): string | null =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : null

/** A relative specifier resolving into `src/` / `worker/` is internal; `node:*`, bare packages and helpers are edges. */
function specOrigin(spec: string, relPath: string): Origin {
  if (!spec.startsWith('.')) return 'edge'
  const resolved = posix.normalize(posix.join(posix.dirname(relPath), spec))
  return INTERNAL_ROOTS.some(root => resolved.startsWith(root)) ? 'internal' : 'edge'
}

interface Bindings {
  /** Local name -> module specifier of an import binding. */
  readonly imports: ReadonlyMap<string, string>
  /** Local name -> every initializer bound to that name anywhere in the file. */
  readonly inits: ReadonlyMap<string, readonly ts.Expression[]>
  /** Every name declared in the file (variables, parameters, functions, classes, catch clauses). */
  readonly declared: ReadonlySet<string>
}

function collectBindings(sf: ts.SourceFile): Bindings {
  const imports = new Map<string, string>()
  const inits = new Map<string, ts.Expression[]>()
  const declared = new Set<string>()
  const declareNames = (name: ts.BindingName, init: ts.Expression | undefined): void => {
    if (ts.isIdentifier(name)) {
      declared.add(name.text)
      if (init !== undefined) inits.set(name.text, [...(inits.get(name.text) ?? []), init])
      return
    }
    for (const el of name.elements) if (!ts.isOmittedExpression(el)) declareNames(el.name, init)
  }
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) {
      const spec = n.moduleSpecifier.text
      const clause = n.importClause
      if (clause?.name !== undefined) imports.set(clause.name.text, spec)
      const nb = clause?.namedBindings
      if (nb !== undefined && ts.isNamespaceImport(nb)) imports.set(nb.name.text, spec)
      if (nb !== undefined && ts.isNamedImports(nb))
        for (const el of nb.elements) imports.set(el.name.text, spec)
    } else if (ts.isVariableDeclaration(n) || ts.isParameter(n)) {
      declareNames(n.name, n.initializer)
    } else if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) && n.name !== undefined) {
      declared.add(n.name.text)
    } else if (ts.isCatchClause(n) && n.variableDeclaration !== undefined) {
      declareNames(n.variableDeclaration.name, undefined)
    }
    n.forEachChild(visit)
  }
  visit(sf)
  return { imports, inits, declared }
}

/** Origin of the root binding of `expr`, traced through imports, dynamic `import()` and local initializers. */
function originOf(
  expr: ts.Expression,
  b: Bindings,
  relPath: string,
  seen: Set<string> = new Set(),
): Origin {
  const e = unwrapExpression(expr)
  if (ts.isIdentifier(e)) {
    const spec = b.imports.get(e.text)
    if (spec !== undefined) return specOrigin(spec, relPath)
    if (!b.declared.has(e.text)) return 'edge'
    const inits = b.inits.get(e.text)
    if (inits === undefined || seen.has(e.text)) return 'local'
    seen.add(e.text)
    const origins = inits.map(init => originOf(init, b, relPath, seen))
    return origins.includes('internal') ? 'internal' : origins.includes('local') ? 'local' : 'edge'
  }
  if (
    ts.isCallExpression(e) &&
    e.expression.kind === ts.SyntaxKind.ImportKeyword &&
    e.arguments[0] !== undefined &&
    ts.isStringLiteralLike(e.arguments[0])
  )
    return specOrigin(e.arguments[0].text, relPath)
  if (
    ts.isAwaitExpression(e) ||
    ts.isPropertyAccessExpression(e) ||
    ts.isElementAccessExpression(e) ||
    ts.isCallExpression(e) ||
    ts.isNewExpression(e)
  )
    return originOf(e.expression, b, relPath, seen)
  return 'local'
}

/** True for `mock`, `t.mock`, `ctx.mock`: the node:test MockTracker receiver. */
const isNodeMockTracker = (e: ts.Expression): boolean => nameOf(e) === 'mock'

/** The pure detector: every internal-mock hit in one test file's source text. */
export function scanInternalMockHits(sourceText: string, relPath: string): InternalMockHit[] {
  if (!SEEDS.some(seed => sourceText.includes(seed))) return []
  const sf = ts.createSourceFile(
    relPath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS,
  )
  return scanSourceFile(sf, relPath)
}

function scanSourceFile(sf: ts.SourceFile, relPath: string): InternalMockHit[] {
  const b = collectBindings(sf)
  const hits: InternalMockHit[] = []
  const hit = (kind: InternalMockKind, node: ts.Node, target: string): void => {
    hits.push({ kind, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1, target })
  }
  /** A mock / patch target fails closed: an internal seam or an untraceable test-local value. */
  const mockable = (e: ts.Expression): boolean => originOf(e, b, relPath) !== 'edge'
  /** `Object.defineProperty` also forges test inputs (getter traps on local objects): only an internal seam counts. */
  const internal = (e: ts.Expression): boolean => originOf(e, b, relPath) === 'internal'
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const method = n.expression.name.text
      const recv = n.expression.expression
      const recvName = nameOf(recv)
      const arg0 = n.arguments[0]
      if (arg0 !== undefined) {
        const frameworkModule =
          recvName !== null && MOCK_FRAMEWORKS.has(recvName) && MODULE_MOCKERS.has(method)
        const nodeModule = method === 'module' && isNodeMockTracker(recv)
        if ((frameworkModule || nodeModule) && ts.isStringLiteralLike(arg0)) {
          if (specOrigin(arg0.text, relPath) === 'internal') hit('mock-module', n, arg0.text)
        } else if (
          ((NODE_MOCK_TARGETERS.has(method) && isNodeMockTracker(recv)) ||
            (method === 'spyOn' && recvName !== null && MOCK_FRAMEWORKS.has(recvName))) &&
          mockable(arg0)
        ) {
          hit('mock-method', n, arg0.getText(sf))
        } else if (
          method === 'defineProperty' &&
          ts.isIdentifier(recv) &&
          recv.text === 'Object' &&
          internal(arg0)
        ) {
          hit('define-property', n, arg0.getText(sf))
        }
      }
    }
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isPropertyAccessExpression(n.left)
    ) {
      const owner = unwrapExpression(n.left.expression)
      if (
        ts.isPropertyAccessExpression(owner) &&
        owner.name.text === 'prototype' &&
        mockable(owner.expression)
      )
        hit('prototype-patch', n, n.left.getText(sf))
    }
    n.forEachChild(visit)
  }
  visit(sf)
  return hits
}

/**
 * Shrink-only diff of the live per-file hits (keyed by repo path) against a baseline keyed by `testStem` (pure;
 * shared by the rule and its tests). A `.ts` / `.mts` pair sharing a stem shares one pin.
 */
export function internalMockViolations(
  live: ReadonlyMap<string, readonly InternalMockHit[]>,
  baseline: Readonly<Record<string, number>>,
): string[] {
  const byStem = new Map<string, { rels: string[]; hits: InternalMockHit[] }>()
  for (const [rel, hits] of live) {
    const entry = byStem.get(testStem(rel)) ?? { rels: [], hits: [] }
    entry.rels.push(rel)
    entry.hits.push(...hits)
    byStem.set(testStem(rel), entry)
  }
  const out: string[] = []
  for (const stem of [...new Set([...byStem.keys(), ...Object.keys(baseline)])].sort()) {
    const { rels, hits } = byStem.get(stem) ?? { rels: [], hits: [] }
    const pin = baseline[stem] ?? 0
    const where = rels.length > 0 ? rels.join(', ') : `${TESTS_DIR}${stem}`
    if (hits.length > pin) {
      const at = hits.map(h => `${h.kind} L${h.line} ${h.target}`).join('; ')
      out.push(
        `${where}: ${hits.length} internal mock(s) (baseline ${pin}): ${at}. Fake only outer edges (LLM ` +
          'provider HTTP, 127.0.0.1 loopback / exec boundary, clocks/timers); drive internal seams for real',
      )
    } else if (hits.length < pin) {
      out.push(
        `${where}: internal mocks shrank to ${hits.length} (baseline ${pin}): lower or drop its ` +
          `INTERNAL_MOCK_BASELINE['${stem}'] entry in the same diff (shrink-only)`,
      )
    }
  }
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const live = new Map<string, InternalMockHit[]>()
  for (const rel of ctx.exists('tests') ? ctx.files('tests') : []) {
    if (!TEST_FILE.test(rel)) continue
    const text = ctx.read(rel)
    if (!SEEDS.some(seed => text.includes(seed))) continue
    const hits = scanSourceFile(ctx.sourceFile(rel), rel)
    if (hits.length > 0) live.set(rel, hits)
  }
  return internalMockViolations(live, INTERNAL_MOCK_BASELINE)
}

const SRC_ENGINE = 'export class Engine {\n  start(): void {}\n}\n'
const CLEAN_TEST =
  "import { test } from 'node:test'\nimport { execFile } from 'node:child_process'\n" +
  "import { Engine } from '../src/server/engine.ts'\n" +
  "test('edges only', t => {\n  t.mock.method(Date, 'now', () => 0)\n" +
  "  t.mock.method(globalThis, 'fetch', async () => new Response('{}'))\n" +
  "  t.mock.method(console, 'warn', () => undefined)\n  void execFile\n  new Engine().start()\n})\n"

// Fixture paths are assembled from stems so scripts-test-path-literals never counts them as suite selectors.
const fixtureTest = (stem: string): string => `${TESTS_DIR}${stem}.test.ts`

/** One planted internal hit per pinned count: the clean fixture rebuilds the baseline exactly. */
function cleanTree(): Record<string, string> {
  const files: Record<string, string> = {
    'src/server/engine.ts': SRC_ENGINE,
    [fixtureTest('edges')]: CLEAN_TEST,
  }
  for (const [stem, n] of Object.entries(INTERNAL_MOCK_BASELINE)) {
    const rel = fixtureTest(stem)
    const up = '../'.repeat(rel.split('/').length - 1)
    files[rel] =
      `import { mock } from 'node:test'\nimport { Engine } from '${up}src/server/engine.ts'\n` +
      "mock.method(Engine.prototype, 'start')\n".repeat(n)
  }
  return files
}

const CLEAN: Readonly<Record<string, string>> = cleanTree()

export const invariant: RepoInvariant = {
  id: 'no-internal-mocks',
  description:
    'tests/**/*.test.{ts,mts} never mock internal src/ or worker/ seams (shrink-only INTERNAL_MOCK_BASELINE); ' +
    'only LLM-provider HTTP, loopback / exec-boundary and clock / timer fakes',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [fixtureTest('internal')]:
        "import { test, mock } from 'node:test'\nimport { Engine } from '../src/server/engine.ts'\n" +
        "mock.module('../src/server/engine.ts', {})\nEngine.prototype.start = () => undefined\n" +
        "test('x', t => {\n  const e = new Engine()\n  t.mock.method(e, 'start')\n})\n",
    },
  },
}
