/**
 * Wave 3 hard tooling-test cap (`TEST-DEL-TOOLING-CAP: a`). The fast suite exists to pin `src/**` / `worker/**` product
 * behaviour; a pure-tooling fast test (it value-imports `scripts/**` itself and its value-import closure never reaches
 * `src/**` or `worker/**`) only re-checks gate machinery, so that population is capped:
 *  - capped members (every pure-tooling test NOT in the legacy roster): at most 20 files and 15.0 CPU-s in total, at
 *    most 1.5 CPU-s per file (`scripts/fast-test-timings.json`; a file the refresh has not measured yet counts 0), and
 *    zero subprocesses: no `child_process` import and no `spawn` / `spawnSync` / `execFile` / `execFileSync` /
 *    `execSync` call in the test file (call the CLI's exported `main` / pure function in-process instead);
 *  - legacy roster (`scripts/fast-tests-tooling-roster.json`, shrink-only): the pure-tooling tests that predate the
 *    cap, each with its recorded debt (`spawns`, `slow`). An entry whose live file is no longer a pure-tooling test
 *    fails (delete it); an entry whose file was deleted is tolerated (paid-down debt, so concurrent deletions never
 *    bounce); a `spawns` tag on a test that no longer spawns fails (drop it); new debt (spawning or > 1.5 CPU-s without
 *    the tag) fails. A paid-down `slow` tag is left to the next roster edit (timings refreshes are noisy).
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type {
  FixtureFiles,
  RepoInvariant,
  RepoInvariantContext,
} from '../check-repo-invariants.mts'
import { dynamicImportResolution } from '../lib/test-impact-opaque.mts'

const ROSTER = 'scripts/fast-tests-tooling-roster.json'
const TIMINGS = 'scripts/fast-test-timings.json'
const MAX_CAPPED_FILES = 20 // kovo-cap: render:lane=tooling-test-cap (TEST-DEL-TOOLING-CAP: a ceiling)
const MAX_CAPPED_CPU_MS = 15_000
const MAX_FILE_CPU_MS = 1_500
const PRODUCT_ROOT = /^(?:src|worker)\//
const SUBPROCESS_MODULES: ReadonlySet<string> = new Set(['child_process', 'node:child_process'])
const SUBPROCESS_CALLS: ReadonlySet<string> = new Set([
  'spawn',
  'spawnSync',
  'execFile',
  'execFileSync',
  'execSync',
])

type Debt = 'spawns' | 'slow'
const DEBTS: ReadonlySet<string> = new Set<Debt>(['spawns', 'slow'])

function readRoster(ctx: RepoInvariantContext): ReadonlyMap<string, ReadonlySet<Debt>> {
  const legacy = (JSON.parse(ctx.read(ROSTER)) as { legacy?: unknown }).legacy
  if (typeof legacy !== 'object' || legacy === null || Array.isArray(legacy))
    throw new Error(`${ROSTER} must carry a "legacy" object`)
  const out = new Map<string, ReadonlySet<Debt>>()
  for (const [file, tags] of Object.entries(legacy)) {
    if (!Array.isArray(tags) || !tags.every(t => typeof t === 'string' && DEBTS.has(t)))
      throw new Error(`${ROSTER} ${file}: debt tags must be a subset of [spawns, slow]`)
    out.set(file, new Set(tags as Debt[]))
  }
  return out
}

function readTimings(ctx: RepoInvariantContext): Readonly<Record<string, number>> {
  const files = (JSON.parse(ctx.read(TIMINGS)) as { files?: unknown }).files
  if (typeof files !== 'object' || files === null)
    throw new Error(`${TIMINGS} must carry a "files" object`)
  return files as Record<string, number>
}

/** The modules `file` loads: its value imports, plus the reviewed directory scope of its non-literal `import(expr)`. */
function valueTargets(ctx: RepoInvariantContext, file: string): string[] {
  const targets = ctx
    .imports(file)
    .flatMap(e => (e.kind === 'value' && e.resolved !== null ? [e.resolved] : []))
  const dynamic = dynamicImportResolution(file)
  if (dynamic?.kind === 'scope')
    for (const dir of dynamic.dirs)
      targets.push(...ctx.files(dir).filter(f => dynamic.files.test(f)))
  return targets
}

/** Closure facts shared across tests: files known to reach `src/**` / `worker/**`, and files whose closure never does. */
interface ClosureMemo {
  readonly product: Set<string>
  readonly pure: Set<string>
}

/**
 * Pure tooling: the test value-imports `scripts/**` itself and its value-import closure never reaches `src/**` /
 * `worker/**`. A direct `scripts/` import spells `scripts/` in its specifier (tsconfig declares no path alias), so a
 * test whose text or scanned specifiers never do is skipped unparsed.
 */
function isPureTooling(ctx: RepoInvariantContext, test: string, memo: ClosureMemo): boolean {
  const text = ctx.read(test)
  if (!text.includes('scripts/')) return false
  // Scanner pre-pass (no AST): a test importing nothing under `scripts/` is never parsed.
  const dir = posix.dirname(test)
  const specifiers = ts.preProcessFile(text, true, true).importedFiles
  if (!specifiers.some(s => posix.join(dir, s.fileName).startsWith('scripts/'))) return false
  if (!valueTargets(ctx, test).some(t => t.startsWith('scripts/'))) return false
  const seen = new Set([test])
  const queue = [test]
  for (let file = queue.pop(); file !== undefined; file = queue.pop())
    for (const target of valueTargets(ctx, file)) {
      if (PRODUCT_ROOT.test(target) || memo.product.has(target)) {
        memo.product.add(file)
        return false
      }
      if (seen.has(target) || memo.pure.has(target) || !ctx.exists(target)) continue
      seen.add(target)
      queue.push(target)
    }
  // The whole closure was walked without a product edge: every member is product-free.
  for (const file of seen) memo.pure.add(file)
  return true
}

function spawnsSubprocess(ctx: RepoInvariantContext, test: string): boolean {
  if (ctx.imports(test).some(e => SUBPROCESS_MODULES.has(e.specifier))) return true
  let found = false
  const visit = (node: ts.Node): void => {
    if (found) return
    if (ts.isCallExpression(node)) {
      const callee = node.expression
      const name = ts.isIdentifier(callee)
        ? callee.text
        : ts.isPropertyAccessExpression(callee)
          ? callee.name.text
          : null
      if (name !== null && SUBPROCESS_CALLS.has(name)) found = true
    }
    ts.forEachChild(node, visit)
  }
  visit(ctx.sourceFile(test))
  return found
}

function check(ctx: RepoInvariantContext): readonly string[] {
  const roster = readRoster(ctx)
  const timings = readTimings(ctx)
  const out: string[] = []
  const memo: ClosureMemo = { product: new Set(), pure: new Set() }
  const tooling = ctx
    .files('tests')
    .filter(f => f.endsWith('.test.ts') && isPureTooling(ctx, f, memo))
  const live = new Set(tooling)
  // A rostered test deleted on a concurrent lane is paid-down debt, never a bounce: only a live file that left the
  // pure-tooling population is stale. The next roster edit prunes the dead key.
  for (const file of roster.keys())
    if (ctx.exists(file) && !live.has(file))
      out.push(`${ROSTER}: ${file} is no longer a pure-tooling fast test; delete its legacy entry`)
  let cappedFiles = 0
  let cappedCpuMs = 0
  for (const file of tooling) {
    const ms = timings[file] ?? 0
    const spawns = spawnsSubprocess(ctx, file)
    const debt = roster.get(file)
    if (debt === undefined) {
      cappedFiles += 1
      cappedCpuMs += ms
      if (spawns)
        out.push(
          `${file}: pure-tooling fast test starts a subprocess; call the script's exported main in-process`,
        )
      if (ms > MAX_FILE_CPU_MS)
        out.push(`${file}: ${ms}ms > ${MAX_FILE_CPU_MS}ms per pure-tooling fast test`)
      continue
    }
    if (spawns && !debt.has('spawns'))
      out.push(
        `${file}: legacy pure-tooling test started spawning (new debt); call main in-process`,
      )
    if (!spawns && debt.has('spawns'))
      out.push(`${ROSTER}: ${file} no longer spawns; drop its "spawns" debt tag`)
    if (ms > MAX_FILE_CPU_MS && !debt.has('slow'))
      out.push(
        `${file}: legacy pure-tooling test grew to ${ms}ms > ${MAX_FILE_CPU_MS}ms (new debt)`,
      )
  }
  if (cappedFiles > MAX_CAPPED_FILES)
    out.push(
      `${cappedFiles} capped pure-tooling fast tests > ${MAX_CAPPED_FILES}; target src/** behaviour instead`,
    )
  if (cappedCpuMs > MAX_CAPPED_CPU_MS)
    out.push(
      `capped pure-tooling fast tests cost ${cappedCpuMs}ms > ${MAX_CAPPED_CPU_MS}ms CPU in total`,
    )
  return out
}

/** Fixture test paths, built (never spelled) so this rule holds no hardcoded suite literal. */
const testPath = (name: string): string => `tests/${name}.test.ts`
const TOOL = testPath('tool')
const LEGACY = testPath('legacy')
const TOOL_TEST = "import { main } from '../scripts/tool.ts'\nvoid main([])\n"
const timings = (toolMs: number): string =>
  `${JSON.stringify({ version: 1, files: { [TOOL]: toolMs, [LEGACY]: 4000 } })}\n`
const roster = (legacy: Readonly<Record<string, readonly Debt[]>>): string =>
  `${JSON.stringify({ legacy })}\n`
const CLEAN: FixtureFiles = {
  'scripts/tool.ts': 'export const main = (argv: string[]): number => argv.length\n',
  'src/server/value.ts': 'export const value = 1\n',
  [TIMINGS]: timings(100),
  // A rostered test deleted on a concurrent lane is tolerated (shrink-only), never a violation.
  [ROSTER]: roster({ [LEGACY]: ['spawns', 'slow'], [testPath('gone')]: ['spawns'] }),
  [TOOL]: TOOL_TEST,
  [LEGACY]: `import { spawnSync } from 'node:child_process'\n${TOOL_TEST}spawnSync('node')\n`,
  // Reaches product: outside the population, so its subprocess is fine.
  [testPath('product')]:
    `import { execFileSync } from 'node:child_process'\nimport { value } from '../src/server/value.ts'\n` +
    `${TOOL_TEST}execFileSync('git')\nvoid value\n`,
  // Reaches product only through a registry's directory-discovered modules (its reviewed dynamic-import scope).
  'scripts/lib/clean-twin-mutator-registry.mts':
    'export const load = (url: string): Promise<unknown> => import(url)\n',
  'scripts/lib/clean-twin-mutators-sample.mts':
    "import { value } from '../../src/server/value.ts'\nexport const sample = value\n",
  [testPath('discovered')]:
    `import { execFileSync } from 'node:child_process'\n` +
    `import { load } from '../scripts/lib/clean-twin-mutator-registry.mts'\nexecFileSync('git')\nvoid load\n`,
}

export const invariant: RepoInvariant = {
  id: 'fast-tests-product-boundary',
  description:
    'pure-tooling fast tests (direct scripts/** import, closure never reaches src/** or worker/**): non-legacy ones ' +
    'stay <= 20 files, <= 15.0 CPU-s, <= 1.5 CPU-s each and subprocess-free; the legacy roster only shrinks',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [TIMINGS]: timings(1600),
      // A live rostered test that reaches product is a stale entry.
      [ROSTER]: roster({ [LEGACY]: ['slow'], [testPath('product')]: [] }),
      [TOOL]: `import { execSync } from 'node:child_process'\n${TOOL_TEST}execSync('node')\n`,
    },
  },
}
