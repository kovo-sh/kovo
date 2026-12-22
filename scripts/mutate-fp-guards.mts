#!/usr/bin/env node
/**
 * On-demand FP-guard mutation runner: does a false-positive guard test actually fail when the guard is inverted?
 *
 * Parses each target guard module with the TypeScript compiler API and generates deterministic single-site mutants:
 *
 *   - `equality-invert`     `a === b` <-> `a !== b` (and `==` <-> `!=`)
 *   - `if-negate`           `if (cond)` -> `if (!(cond))`
 *   - `drop-guard-return`   a guard-clause `return …` directly under an `if` (`return false`, an abstain / refusal
 *                           return, a bare `return`) is dropped, so control falls through past the guard
 *
 * Every mutant runs in one isolated copy of the repo's working-tree files (tracked + untracked-not-ignored, with
 * `node_modules` symlinked) under the Kovo scratch dir: the working tree is never mutated in place. The mapped
 * fast-test suite (`--test`, else the tests importing the target within `--hops` import edges via
 * `scripts/lib/test-impact.ts`) first runs unmutated (a red baseline fails closed, exit 2) and calibrates the per-mutant
 * timeout; then each mutant runs `node --test` over that suite. A failing suite kills the mutant, a hung one is
 * `timed_out` (counted killed), a green one `survived`, and a target with no mapped test leaves its mutants
 * `uncovered`.
 *
 * Usage:
 *   node scripts/mutate-fp-guards.mts [--target <file>]... [--test <file>]... [--root <dir>] [--hops <n>]
 *                                     [--limit <n>] [--timeout-ms <n>] [--dry-run] [--json]
 *
 * Defaults: targets = `src/server/verify/policy-corroboration/*.ts`; `--hops 1` (direct importers). Kernel files may
 * be passed with `--target` (read-only: only the scratch copy is mutated). Never wired into `worker-gate.sh`.
 * `KOVO_FAST_TEST_JOBS` sets `node --test --test-concurrency`.
 * Exit: 0 = every selected mutant killed; 1 = a survivor or uncovered mutant; 2 = usage error or red baseline.
 */
import { execFileSync, spawn } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, posix, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { buildImportGraph, buildReverseEdges, listFastTests } from './lib/test-impact.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEFAULT_TARGET_DIR = 'src/server/verify/policy-corroboration'
/** A mutant's suite may run this many times its unmutated wall time before it counts as hung (`--timeout-ms`). */
const BASELINE_TIMEOUT_MULTIPLE = 10

type Operator = 'equality-invert' | 'if-negate' | 'drop-guard-return'
const OPERATOR_ORDER: readonly Operator[] = ['equality-invert', 'if-negate', 'drop-guard-return']

interface Mutant {
  readonly id: string
  readonly file: string
  readonly line: number
  readonly column: number
  readonly operator: Operator
  readonly start: number
  readonly end: number
  readonly original: string
  readonly replacement: string
}

type Outcome =
  | { readonly kind: 'killed'; readonly exitCode: number; readonly ms: number }
  | { readonly kind: 'timed_out'; readonly ms: number }
  | { readonly kind: 'survived'; readonly ms: number }
  | { readonly kind: 'uncovered' }

interface TargetPlan {
  readonly file: string
  readonly tests: readonly string[]
  readonly mutants: readonly Mutant[]
}

/** A usage error or a fail-closed precondition (red baseline): exit 2 with the message. */
class FatalError extends Error {}

const INVERTED_EQUALITY: ReadonlyMap<ts.SyntaxKind, string> = new Map([
  [ts.SyntaxKind.EqualsEqualsEqualsToken, '!=='],
  [ts.SyntaxKind.ExclamationEqualsEqualsToken, '==='],
  [ts.SyntaxKind.EqualsEqualsToken, '!='],
  [ts.SyntaxKind.ExclamationEqualsToken, '=='],
])

/** A `return` that is an `if` branch itself or a statement of an `if` branch block (a guard clause). */
function isGuardReturn(node: ts.ReturnStatement): boolean {
  const parent = node.parent
  if (ts.isIfStatement(parent)) return true
  return ts.isBlock(parent) && ts.isIfStatement(parent.parent)
}

function generateMutants(rel: string, text: string): Mutant[] {
  const kind = rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, kind)
  const out: Mutant[] = []
  const add = (operator: Operator, node: ts.Node, replacement: string): void => {
    const start = node.getStart(sf)
    const end = node.getEnd()
    const pos = sf.getLineAndCharacterOfPosition(start)
    const [line, column] = [pos.line + 1, pos.character + 1]
    const original = text.slice(start, end)
    out.push({
      id: `${rel}:${line}:${column}:${operator}`,
      file: rel,
      line,
      column,
      operator,
      start,
      end,
      original,
      replacement,
    })
  }
  const visit = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node)) {
      const inverted = INVERTED_EQUALITY.get(node.operatorToken.kind)
      if (inverted !== undefined) add('equality-invert', node.operatorToken, inverted)
    } else if (ts.isIfStatement(node)) {
      add('if-negate', node.expression, `!(${node.expression.getText(sf)})`)
    } else if (ts.isReturnStatement(node) && isGuardReturn(node)) {
      add('drop-guard-return', node, '{}')
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out.sort(
    (a, b) =>
      a.start - b.start || OPERATOR_ORDER.indexOf(a.operator) - OPERATOR_ORDER.indexOf(b.operator),
  )
}

/** A mutant without its splice offsets (report shape). */
const publicMutant = ({
  start: _start,
  end: _end,
  ...rest
}: Mutant): Omit<Mutant, 'start' | 'end'> => rest

const applyMutant = (text: string, m: Mutant): string =>
  text.slice(0, m.start) + m.replacement + text.slice(m.end)

function defaultTargets(root: string): string[] {
  const dir = resolve(root, DEFAULT_TARGET_DIR)
  if (!existsSync(dir))
    throw new FatalError(`default target dir ${DEFAULT_TARGET_DIR} missing under ${root}`)
  return readdirSync(dir)
    .filter(n => n.endsWith('.ts') && !n.endsWith('.d.ts'))
    .sort()
    .map(n => `${DEFAULT_TARGET_DIR}/${n}`)
}

/** Fast tests reaching each target within `hops` reverse `import` edges (BFS over the shared test-impact graph). */
function mappedTests(
  root: string,
  targets: readonly string[],
  hops: number,
): Map<string, string[]> {
  const { universe } = listFastTests(root)
  const { reverseImport } = buildReverseEdges(buildImportGraph(root, universe))
  const isTest = new Set(universe)
  const out = new Map<string, string[]>()
  for (const target of targets) {
    const depth = new Map<string, number>([[target, 0]])
    const queue = [target]
    for (let file = queue.shift(); file !== undefined; file = queue.shift()) {
      const d = depth.get(file) ?? 0
      if (d >= hops) continue
      for (const importer of reverseImport.get(file) ?? [])
        if (!depth.has(importer)) {
          depth.set(importer, d + 1)
          queue.push(importer)
        }
    }
    out.set(target, [...depth.keys()].filter(f => isTest.has(f)).sort())
  }
  return out
}

/** Copy the working-tree files git sees (tracked + untracked-not-ignored) and link each package's `node_modules`. */
function materializeCopy(root: string): string {
  const copy = mkdtempSync(join(resolveKovoTmpDir(), 'mutate-fp-guards-'))
  const listing = execFileSync(
    'git',
    ['-C', root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'],
    { encoding: 'utf8', maxBuffer: Infinity },
  )
  const made = new Set<string>()
  const ensureDir = (dir: string): void => {
    if (made.has(dir)) return
    mkdirSync(dir, { recursive: true })
    made.add(dir)
  }
  for (const rel of new Set(listing.split('\0'))) {
    if (rel === '' || rel.split('/').includes('node_modules')) continue
    const from = join(root, rel)
    if (!existsSync(from) && !isSymlink(from)) continue // deleted in the working tree
    const st = lstatSync(from)
    const to = join(copy, rel)
    if (st.isDirectory()) continue // gitlink (submodule): not materialized
    ensureDir(dirname(to))
    if (st.isSymbolicLink()) symlinkSync(readlinkSync(from), to)
    else copyFileSync(from, to)
    if (posix.basename(rel) === 'package.json') {
      const modules = join(dirname(from), 'node_modules')
      if (existsSync(modules)) symlinkSync(realpathSync(modules), join(dirname(to), 'node_modules'))
    }
  }
  return copy
}

function isSymlink(path: string): boolean {
  try {
    return lstatSync(path).isSymbolicLink()
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw err
  }
}

interface SuiteRun {
  readonly exitCode: number | null
  readonly timedOut: boolean
  readonly ms: number
  readonly output: string
}

/** `node --test <tests>` in `cwd` as its own process group, SIGKILLed as a group after `timeoutMs`. */
function runSuite(
  cwd: string,
  tests: readonly string[],
  timeoutMs: number | null,
): Promise<SuiteRun> {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT // a nested runner must report on its own stdout, not to an enclosing `node --test`
  const jobs = process.env.KOVO_FAST_TEST_JOBS
  const args = ['--test', ...(jobs ? [`--test-concurrency=${jobs}`] : []), ...tests]
  const started = performance.now()
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, args, {
      cwd,
      env,
      detached: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let output = ''
    child.stdout.on('data', (b: Buffer) => (output += b.toString('utf8')))
    child.stderr.on('data', (b: Buffer) => (output += b.toString('utf8')))
    let timedOut = false
    const timer =
      timeoutMs === null
        ? null
        : setTimeout(() => {
            timedOut = true
            if (child.pid !== undefined) process.kill(-child.pid, 'SIGKILL')
          }, timeoutMs)
    child.on('error', fail)
    child.on('close', code => {
      if (timer) clearTimeout(timer)
      done({ exitCode: code, timedOut, ms: Math.round(performance.now() - started), output })
    })
  })
}

const outcomeOf = (run: SuiteRun): Outcome =>
  run.timedOut
    ? { kind: 'timed_out', ms: run.ms }
    : run.exitCode === 0
      ? { kind: 'survived', ms: run.ms }
      : { kind: 'killed', exitCode: run.exitCode ?? -1, ms: run.ms }

function relTo(root: string, file: string): string {
  const rel = relative(root, resolve(root, file)).split('\\').join('/')
  if (rel.startsWith('../') || !existsSync(resolve(root, rel)))
    throw new FatalError(`${file}: not a file under ${root}`)
  return rel
}

function positiveInt(flag: string, raw: string | undefined): number | null {
  if (raw === undefined) return null
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1)
    throw new FatalError(`${flag} expects a positive integer, got ${JSON.stringify(raw)}`)
  return n
}

function parseCli() {
  try {
    return parseArgs({
      options: {
        target: { type: 'string', multiple: true },
        test: { type: 'string', multiple: true },
        root: { type: 'string' },
        hops: { type: 'string' },
        limit: { type: 'string' },
        'timeout-ms': { type: 'string' },
        'dry-run': { type: 'boolean' },
        json: { type: 'boolean' },
      },
      strict: true,
      allowPositionals: false,
    })
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code?.startsWith('ERR_PARSE_ARGS'))
      throw new FatalError((err as Error).message)
    throw err
  }
}

async function main(): Promise<number> {
  const { values } = parseCli()
  const root = realpathSync(resolve(values.root ?? REPO_ROOT))
  const hops = positiveInt('--hops', values.hops) ?? 1
  const limit = positiveInt('--limit', values.limit)
  const timeoutFlag = positiveInt('--timeout-ms', values['timeout-ms'])
  const targets = (values.target ?? defaultTargets(root)).map(t => relTo(root, t))
  const explicitTests = values.test?.map(t => relTo(root, t))
  const testsOf = explicitTests ? null : mappedTests(root, targets, hops)

  const allPlans: TargetPlan[] = targets.map(file => ({
    file,
    tests: explicitTests ?? testsOf?.get(file) ?? [],
    mutants: generateMutants(file, readFileSync(join(root, file), 'utf8')),
  }))
  const generated = allPlans.reduce((n, p) => n + p.mutants.length, 0)
  let budget = limit ?? generated
  const plans = allPlans.map(p => {
    const mutants = p.mutants.slice(0, budget)
    budget -= mutants.length
    return { ...p, mutants }
  })
  const selected = plans.reduce((n, p) => n + p.mutants.length, 0)
  const log = (line: string): void =>
    void (values.json ? process.stderr : process.stdout).write(`${line}\n`)
  if (selected < generated)
    log(`--limit ${limit}: running ${selected} of ${generated} generated mutants`)

  if (values['dry-run']) {
    for (const p of plans) {
      log(`${p.file}  tests: ${p.tests.length ? p.tests.join(' ') : '(none)'}`)
      for (const m of p.mutants) log(`  ${m.id}  ${m.original} -> ${m.replacement}`)
    }
    if (values.json)
      process.stdout.write(
        `${JSON.stringify({ root, generated, selected, plans: plans.map(p => ({ ...p, mutants: p.mutants.map(publicMutant) })) }, null, 2)}\n`,
      )
    return 0
  }

  const copy = materializeCopy(root)
  const cleanup = (): void => rmSync(copy, { recursive: true, force: true })
  const onSignal = (signal: NodeJS.Signals): void => {
    cleanup()
    process.exit(signal === 'SIGINT' ? 130 : 143)
  }
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  try {
    const results: { mutant: Mutant; tests: readonly string[]; outcome: Outcome }[] = []
    for (const p of plans) {
      if (p.mutants.length === 0) continue
      if (p.tests.length === 0) {
        for (const m of p.mutants)
          results.push({ mutant: m, tests: [], outcome: { kind: 'uncovered' } })
        for (const m of p.mutants) log(`UNCOVERED ${m.id}  (no mapped test)`)
        continue
      }
      const baseline = await runSuite(copy, p.tests, null)
      if (baseline.exitCode !== 0) {
        process.stderr.write(baseline.output)
        throw new FatalError(
          `baseline red for ${p.file} (suite: ${p.tests.join(' ')}): mutation results would be meaningless`,
        )
      }
      const timeoutMs = timeoutFlag ?? baseline.ms * BASELINE_TIMEOUT_MULTIPLE
      log(
        `${p.file}: ${p.mutants.length} mutant(s) x ${p.tests.length} test file(s), baseline ${baseline.ms}ms, timeout ${timeoutMs}ms`,
      )
      const pristine = readFileSync(join(copy, p.file), 'utf8')
      try {
        for (const m of p.mutants) {
          writeFileSync(join(copy, p.file), applyMutant(pristine, m))
          const outcome = outcomeOf(await runSuite(copy, p.tests, timeoutMs))
          results.push({ mutant: m, tests: p.tests, outcome })
          log(`${outcome.kind.toUpperCase().padEnd(9)} ${m.id}  ${m.original} -> ${m.replacement}`)
        }
      } finally {
        writeFileSync(join(copy, p.file), pristine)
      }
    }
    const count = (k: Outcome['kind']): number => results.filter(r => r.outcome.kind === k).length
    const summary = {
      generated,
      selected,
      killed: count('killed'),
      timedOut: count('timed_out'),
      survived: count('survived'),
      uncovered: count('uncovered'),
    }
    log(
      `mutants: ${summary.selected} run, ${summary.killed} killed, ${summary.timedOut} timed out, ` +
        `${summary.survived} survived, ${summary.uncovered} uncovered`,
    )
    if (values.json)
      process.stdout.write(
        `${JSON.stringify({ root, summary, mutants: results.map(r => ({ ...publicMutant(r.mutant), tests: r.tests, outcome: r.outcome })) }, null, 2)}\n`,
      )
    return summary.survived + summary.uncovered > 0 ? 1 : 0
  } finally {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
    cleanup()
  }
}

try {
  process.exitCode = await main()
} catch (err) {
  if (!(err instanceof FatalError)) throw err
  process.stderr.write(`mutate-fp-guards: ${err.message}\n`)
  process.exitCode = 2
}
