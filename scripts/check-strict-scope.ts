/**
 * check-strict-scope — zero-error scoped strict typecheck (Council #31 Wave 0; per-file baselines retired at 0).
 *
 * Runs the native TypeScript 7 compiler (`node_modules/typescript/bin/tsc`, from this checker's checkout) per lane:
 *   - `tsconfig.strict.json` (`noUncheckedIndexedAccess` + `exactOptionalPropertyTypes` over the protocol / kernel /
 *     proof-kernel / verify / boundary / storage trees): `--noEmit --listFiles` exits 0 AND no `worker/analyzers.ts` /
 *     `worker/analyzers/**` file enters the program (the analyzers are an isolated image body);
 *   - `tsconfig.scripts.json` (checkJs over clean leaf `.mjs` + `.mts` harness contracts): `--noEmit` exits 0.
 * Each config's own `incremental` / `tsBuildInfoFile` (`.kovo/`, git-ignored) keeps reruns warm. A signal, spawn
 * error, or non-zero exit fails closed with tsc's verbatim output.
 *
 *   node scripts/check-strict-scope.ts [--json] [--root <repo>] [--config <p>] [--baseline <ignored>]
 *
 * Flagless runs both lanes; `--config` selects one. `--baseline` is accepted for old callers and ignored.
 */
import { spawnSync } from 'node:child_process'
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

interface LaneReport {
  config: string
  ok: boolean
  status: number | null
  leakedFiles: string[]
  elapsedMs: number
  output: string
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
  const spawnFailure = res.error
    ? [`spawn: ${res.error.message}`]
    : res.signal
      ? [`killed by ${res.signal}`]
      : []
  return {
    config,
    ok: res.status === 0 && !res.error && leakedFiles.length === 0,
    status: res.status,
    leakedFiles,
    elapsedMs: Date.now() - started,
    output: [...spawnFailure, ...diagnostics].join('\n'),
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
  else {
    for (const r of reports) {
      for (const file of r.leakedFiles)
        console.log(`FAIL [leak] ${file}: worker/analyzers/** must not enter the strict scope`)
      if (r.status !== 0 && r.output) console.log(r.output)
      console.log(
        `strict-scope: ${r.ok ? 'PASS' : 'FAIL'} (config=${r.config}, exit=${r.status}, ${r.elapsedMs}ms)`,
      )
    }
  }
  return strictScopeExit(reports)
}

/**
 * 0 PASS; 1 a lane failed ON THE TREE (diagnostics or a leak); 2 no verdict: a lane's tsc never finished (spawn
 * error, signal kill such as OOM) and no other lane failed on the tree.
 */
function strictScopeExit(reports: readonly LaneReport[]): number {
  if (reports.every(r => r.ok)) return 0
  return reports.some(r => !r.ok && r.status !== null) ? 1 : 2
}

if (import.meta.main) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    console.error(`${TAG}: ${(err as Error).message}`)
    process.exitCode = 2
  }
}
