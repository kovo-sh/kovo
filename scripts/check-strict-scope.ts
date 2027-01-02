/**
 * check-strict-scope — zero-error scoped strict typecheck (Council #31 Wave 0; per-file baselines retired at 0).
 *
 * Runs the native TypeScript 7 compiler (`node_modules/typescript/bin/tsc`, from this checker's checkout) per lane:
 *   - `tsconfig.strict.json` (`noUncheckedIndexedAccess` + `exactOptionalPropertyTypes` over the protocol / kernel /
 *     proof-kernel / verify / boundary / storage trees and the further paths it lists): `--noEmit --listFiles` exits 0
 *     AND no `worker/analyzers.ts` / `worker/analyzers/**` file enters the program (the analyzers are an isolated image body);
 *   - `tsconfig.scripts.json` (checkJs over clean leaf `.mjs` + `.mts` harness contracts): `--noEmit` exits 0.
 * Each config's own `incremental` / `tsBuildInfoFile` (`.kovo/`, git-ignored) keeps reruns warm. A missing tsc, spawn
 * error or signal kill exits 2 (no verdict); a non-zero tsc exit or a leak exits 1 (FAIL on the tree), with tsc's
 * verbatim output.
 *
 *   node scripts/check-strict-scope.ts [--json] [--root <repo>] [--config <p>] [--baseline <ignored>]
 *
 * Flagless runs both lanes; `--config` selects one. `--baseline` is accepted for old callers and ignored.
 */
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

const TAG = 'check-strict-scope'
const LANES = ['tsconfig.strict.json', 'tsconfig.scripts.json'] as const
const TSC = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'node_modules',
  'typescript',
  'bin',
  'tsc',
)
const WORKER_ANALYZERS_RE = /^worker\/analyzers(?:\.ts$|\/)/

/**
 * One lane's outcome. Only `fail` is a verdict against the tree; `no-verdict` (tsc never finished: spawn error or
 * signal kill such as OOM / maxBuffer) names none, so a killed lane can never be read as a tree FAIL.
 */
type LaneOutcome =
  | { kind: 'pass' }
  | { kind: 'fail'; status: number; leakedFiles: string[] }
  | { kind: 'no-verdict'; cause: string }

interface LaneReport {
  config: string
  outcome: LaneOutcome
  elapsedMs: number
  output: string
}

function assertNever(value: never): never {
  throw new Error(`${TAG}: unexpected lane outcome ${JSON.stringify(value)}`)
}

function laneOutcome(
  res: { status: number | null; signal: NodeJS.Signals | null; error?: Error },
  leakedFiles: string[],
): LaneOutcome {
  if (res.error) return { kind: 'no-verdict', cause: `spawn: ${res.error.message}` }
  if (res.signal !== null || res.status === null)
    return { kind: 'no-verdict', cause: `killed by ${res.signal ?? 'unknown signal'}` }
  if (res.status === 0 && leakedFiles.length === 0) return { kind: 'pass' }
  return { kind: 'fail', status: res.status, leakedFiles }
}

function runLane(root: string, config: string): LaneReport {
  const started = Date.now()
  const listFiles = config === LANES[0]
  const args = [
    TSC,
    '-p',
    config,
    '--noEmit',
    '--pretty',
    'false',
    ...(listFiles ? ['--listFiles'] : []),
  ]
  // A missing compiler is a broken checkout, not a tree verdict: `node <absent tsc>` would exit 1 (MODULE_NOT_FOUND)
  // and read as a FAIL blamed on the branch.
  if (!existsSync(TSC)) {
    const cause = `tsc not found at ${TSC} (install dependencies)`
    return {
      config,
      outcome: { kind: 'no-verdict', cause },
      elapsedMs: Date.now() - started,
      output: cause,
    }
  }
  const res = spawnSync(process.execPath, args, {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 256 << 20,
  })
  const out = `${res.stdout ?? ''}${res.stderr ?? ''}`
  const lines = out.split('\n').filter(Boolean)
  const leakedFiles = lines
    .filter(line => isAbsolute(line))
    .map(line => relative(root, line).replaceAll('\\', '/'))
    .filter(rel => WORKER_ANALYZERS_RE.test(rel))
  const diagnostics = lines.filter(line => !isAbsolute(line))
  const outcome = laneOutcome(res, leakedFiles)
  return {
    config,
    outcome,
    elapsedMs: Date.now() - started,
    output: [...(outcome.kind === 'no-verdict' ? [outcome.cause] : []), ...diagnostics].join('\n'),
  }
}

function laneLines(r: LaneReport): string[] {
  const head = (verdict: string, exit: string) =>
    `strict-scope: ${verdict} (config=${r.config}, exit=${exit}, ${r.elapsedMs}ms)`
  switch (r.outcome.kind) {
    case 'pass':
      return [head('PASS', '0')]
    case 'fail':
      return [
        ...r.outcome.leakedFiles.map(
          f => `FAIL [leak] ${f}: worker/analyzers/** must not enter the strict scope`,
        ),
        ...(r.outcome.status !== 0 && r.output ? [r.output] : []),
        head('FAIL', String(r.outcome.status)),
      ]
    case 'no-verdict':
      return [...(r.output ? [r.output] : []), head('NO_VERDICT', 'null')]
    default:
      return assertNever(r.outcome)
  }
}

export function main(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      json: { type: 'boolean', default: false },
      root: { type: 'string' },
      config: { type: 'string' },
      baseline: { type: 'string' },
    },
    strict: true,
  })
  const root = resolve(values.root ?? process.cwd())
  const reports = (values.config === undefined ? [...LANES] : [values.config]).map(c =>
    runLane(root, c),
  )
  if (values.json)
    console.log(JSON.stringify(values.config === undefined ? reports : reports[0], null, 2))
  else for (const r of reports) for (const line of laneLines(r)) console.log(line)
  return strictScopeExit(reports)
}

/**
 * 0 PASS; 1 a lane failed ON THE TREE (diagnostics or a leak), which outranks any other lane; 2 no verdict: a lane's
 * tsc never finished (spawn error, signal kill such as OOM) and no lane failed on the tree. gate-strict-scope.sh
 * strict_scope_fold_rc relays 2 as INFRA (75), never a FAIL blamed on the branch.
 */
function strictScopeExit(reports: readonly LaneReport[]): 0 | 1 | 2 {
  let rc: 0 | 1 | 2 = 0
  for (const { outcome } of reports) {
    switch (outcome.kind) {
      case 'pass':
        break
      case 'fail':
        return 1
      case 'no-verdict':
        rc = 2
        break
      default:
        return assertNever(outcome)
    }
  }
  return rc
}

if (import.meta.main) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    console.error(`${TAG}: ${(err as Error).message}`)
    process.exitCode = 2
  }
}
