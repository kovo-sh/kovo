#!/usr/bin/env node
/**
 * On-demand FP-guard mutation runner: does a false-positive guard test actually fail when the guard is inverted?
 *
 * Parses each target guard module with the TypeScript compiler API and generates deterministic single-site mutants
 * (operators: `scripts/lib/fp-guard-mutants.mts`).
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
 *   node scripts/mutate-fp-guards.mts [--target <file|dir>]... [--test <file>]... [--root <dir>] [--hops <n>]
 *                                     [--limit <n>] [--timeout-ms <n>] [--dry-run] [--json]
 *
 * Targets are read-only: only the scratch copy is mutated. A directory stands for every `.ts` module under it. Default
 * targets (`DEFAULT_TARGETS`): policy corroboration, the kernel, the proof kernel, broker admission and fact HMAC
 * custody; that is a long sweep, so narrow it with `--target` / `--limit`. `--hops 1` = direct importers, a sibling that
 * only re-exports others being no hop. Never wired into `worker-gate.sh`.
 * `KOVO_FAST_TEST_JOBS` sets `node --test --test-concurrency`.
 * Survivors and uncovered mutants are listed last, each as `file:line:column [operator]` plus its diff.
 * Exit: 0 = every selected mutant killed; 1 = a survivor or uncovered mutant; 2 = usage error or red baseline.
 */
import { execFileSync, spawn } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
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
import {
  applyMutant,
  generateMutants,
  isReExportFacade,
  mutantDiff,
  type Mutant,
} from './lib/fp-guard-mutants.mts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { buildImportGraph, buildReverseEdges, listFastTests } from './lib/test-impact.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/** Git pathspecs (`:(glob)`) of the guard modules swept without `--target`. */
const DEFAULT_TARGETS: readonly string[] = [
  'src/server/verify/policy-corroboration/**/*.ts',
  'src/server/kernel/**/*.ts',
  'src/server/proof-kernel/**/*.ts',
  'src/server/boundary/transport/broker-admission*.ts',
  'src/server/host-fact-hmac.ts',
]
/** A mutant's suite may run this many times its unmutated wall time before it counts as hung (`--timeout-ms`). */
const BASELINE_TIMEOUT_MULTIPLE = 10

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

interface Result {
  readonly mutant: Mutant
  readonly tests: readonly string[]
  readonly outcome: Outcome
  readonly diff: string
}

/** A usage error or a fail-closed precondition (red baseline): exit 2 with the message. */
class FatalError extends Error {}

/** A mutant without its splice offsets (report shape). */
const publicMutant = ({
  start: _start,
  end: _end,
  ...rest
}: Mutant): Omit<Mutant, 'start' | 'end'> => rest

/** Existing `.ts` modules (no `.d.ts`) git sees under `pathspecs`: the same file set `materializeCopy` copies. */
function listModules(root: string, pathspecs: readonly string[]): string[] {
  const listing = execFileSync(
    'git',
    [
      '-C',
      root,
      'ls-files',
      '-z',
      '--cached',
      '--others',
      '--exclude-standard',
      '--',
      ...pathspecs.map(p => `:(glob)${p}`),
    ],
    { encoding: 'utf8', maxBuffer: Infinity },
  )
  return [...new Set(listing.split('\0'))]
    .filter(f => f.endsWith('.ts') && !f.endsWith('.d.ts') && existsSync(join(root, f)))
    .sort()
}

/** The default sweep; a pathspec matching nothing fails closed, so a moved guard module cannot drop out silently. */
const defaultTargets = (root: string): string[] =>
  DEFAULT_TARGETS.flatMap(spec => {
    const found = listModules(root, [spec])
    if (found.length === 0)
      throw new FatalError(`default target ${spec} matches nothing in ${root}`)
    return found
  })

/** One `--target`: a file as is, a directory as every module under it. */
function expandTarget(root: string, target: string): string[] {
  const rel = relTo(root, target)
  if (!lstatSync(join(root, rel)).isDirectory()) return [rel]
  const found = listModules(root, [rel === '' ? '**/*.ts' : `${rel}/**/*.ts`])
  if (found.length === 0) throw new FatalError(`${target}: no .ts module under this directory`)
  return found
}

/**
 * Fast tests reaching each target within `hops` reverse `import` edges (BFS over the shared test-impact graph). A
 * re-export facade beside the file costs no hop, so a guard module split into siblings behind its old path keeps the
 * tests of the old path. A facade in another directory is an aggregate hub: a hop, or it would map to every suite.
 */
function mappedTests(
  root: string,
  targets: readonly string[],
  hops: number,
): Map<string, string[]> {
  const { universe } = listFastTests(root)
  const { reverseImport } = buildReverseEdges(buildImportGraph(root, universe))
  const isTest = new Set(universe)
  const facades = new Map<string, boolean>()
  const isFacade = (file: string): boolean => {
    const known = facades.get(file)
    if (known !== undefined) return known
    const facade =
      /\.[cm]?ts$/.test(file) && isReExportFacade(file, readFileSync(join(root, file), 'utf8'))
    facades.set(file, facade)
    return facade
  }
  const out = new Map<string, string[]>()
  for (const target of targets) {
    const depth = new Map<string, number>([[target, 0]])
    const queue = [target]
    for (let file = queue.shift(); file !== undefined; file = queue.shift()) {
      const d = depth.get(file) ?? 0
      if (d >= hops) continue
      for (const importer of reverseImport.get(file) ?? [])
        if (!depth.has(importer)) {
          const free = dirname(importer) === dirname(file) && isFacade(importer)
          depth.set(importer, free ? d : d + 1)
          // Ahead of every farther file, so each file is still first reached at its least depth.
          if (free) queue.unshift(importer)
          else queue.push(importer)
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

/** Process groups of the live detached suites: a SIGINT / SIGTERM of this CLI kills them before removing the copy. */
const liveSuiteGroups = new Set<number>()

const killSuiteGroup = (pid: number): void => {
  try {
    process.kill(-pid, 'SIGKILL')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err // ESRCH: the group already exited
  }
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
    const group = child.pid
    if (group !== undefined) liveSuiteGroups.add(group)
    let output = ''
    child.stdout.on('data', (b: Buffer) => (output += b.toString('utf8')))
    child.stderr.on('data', (b: Buffer) => (output += b.toString('utf8')))
    let timedOut = false
    const timer =
      timeoutMs === null
        ? null
        : setTimeout(() => {
            timedOut = true
            if (group !== undefined) killSuiteGroup(group)
          }, timeoutMs)
    child.on('error', fail)
    child.on('close', code => {
      if (group !== undefined) liveSuiteGroups.delete(group)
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
  const targets = [
    ...new Set(values.target?.flatMap(t => expandTarget(root, t)) ?? defaultTargets(root)),
  ]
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
    for (const group of liveSuiteGroups) killSuiteGroup(group) // detached: the signal never reached them
    cleanup()
    process.exit(signal === 'SIGINT' ? 130 : 143)
  }
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  try {
    const results: Result[] = []
    for (const p of plans) {
      if (p.mutants.length === 0) continue
      if (p.tests.length === 0) {
        for (const m of p.mutants)
          results.push({
            mutant: m,
            tests: [],
            outcome: { kind: 'uncovered' },
            diff: mutantDiff(readFileSync(join(copy, p.file), 'utf8'), m),
          })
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
          results.push({ mutant: m, tests: p.tests, outcome, diff: mutantDiff(pristine, m) })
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
    for (const { mutant: m, outcome, diff } of results)
      if (outcome.kind === 'survived' || outcome.kind === 'uncovered')
        log(`\n${outcome.kind} ${m.file}:${m.line}:${m.column} [${m.operator}]\n${diff}`)
    log(
      `mutants: ${summary.selected} run, ${summary.killed} killed, ${summary.timedOut} timed out, ` +
        `${summary.survived} survived, ${summary.uncovered} uncovered`,
    )
    if (values.json)
      process.stdout.write(
        `${JSON.stringify({ root, summary, mutants: results.map(r => ({ ...publicMutant(r.mutant), tests: r.tests, outcome: r.outcome, diff: r.diff })) }, null, 2)}\n`,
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
