#!/usr/bin/env node
/**
 * Copy one finished benchmark run into the folder the run viewer reads. Exits 0 when the run is there (now or already),
 * 1 when it was not copied, 2 on wrong usage.
 *
 * With `--reindex`, copy nothing: refresh the results in the list in `--dest` from the copies there, and fill in the
 * versions it lacks. A result given with `--result` stays. Exits 1 when a copy could not be read.
 */
import { existsSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { resolveKovoTmpDir } from '../../../scripts/lib/kovo-tmpdir.mjs'
import { resolveKovoPaths } from '../../../src/server/core/config/kovo-paths.ts'
import { assertNever } from '../../../src/shared/run-status.ts'
import { collectRun, type CollectResult, reindexRuns } from './collect-run.ts'
import { manifestPath } from './manifest.ts'
import { destProblem, setting } from './destination.ts'

const USAGE = `Usage: node tools/run-viewer/collect/cli.mts --source <dir> --dest <dir> --from <host>
  [--run-id <id>] [--benchmark <name>] [--app <name>] [--kovo-version <sha>] [--result <summary>]
  [--cost-usd <n>] [--planted-flaw-found yes|no] [--json]
   or: node tools/run-viewer/collect/cli.mts --reindex --dest <dir> [--json]
  --planted-flaw-found is the verdict of the benchmark's report; only the list in --dest keeps it
  Environment: KOVO_VERSION, when --kovo-version is not given`

function describe(result: CollectResult): string {
  switch (result.status) {
    case 'collected': {
      const { length } = result.omittedFiles
      const omitted = length === 0 ? '' : ` (${length} working files left behind: not text)`
      return `collected ${result.runId}: ${result.path}${omitted}`
    }
    case 'already_collected':
      return `already collected ${result.runId}: ${result.path}`
    case 'not_copied':
      return `not copied: ${result.reason} (${result.runId}): ${result.detail}`
    case 'refused':
      return `refused: ${result.reason}`
    default:
      return assertNever(result)
  }
}

function usageError(message: string): never {
  console.error(`${message}\n${USAGE}`)
  process.exit(2)
}

function readArgs() {
  const string = { type: 'string' } as const
  try {
    return parseArgs({
      options: {
        source: string,
        dest: string,
        from: string,
        'run-id': string,
        benchmark: string,
        app: string,
        'kovo-version': string,
        result: string,
        'cost-usd': string,
        'planted-flaw-found': string,
        reindex: { type: 'boolean', default: false },
        json: { type: 'boolean', default: false },
      },
    }).values
  } catch (error) {
    return usageError(error instanceof Error ? error.message : String(error))
  }
}

function reindex({ dest, json, reindex: _, ...others }: ReturnType<typeof readArgs>): never {
  if (!dest || Object.keys(others).length > 0) usageError('--reindex takes only --dest and --json.')
  if (!existsSync(manifestPath(dest))) {
    console.error(`refused: ${dest} holds no list of copied runs`)
    process.exit(1)
  }
  const report = reindexRuns(dest, resolveKovoTmpDir())
  const { updated, unchanged, unreadable } = report
  for (const runId of unreadable) console.error(`could not be read: ${runId}`)
  if (json) console.log(JSON.stringify(report))
  else console.log(`updated: ${updated}, unchanged: ${unchanged}, unreadable: ${unreadable.length}`)
  process.exit(unreadable.length > 0 ? 1 : 0)
}

const args = readArgs()
if (args.reindex) reindex(args)
const { source, dest, from } = args
if (!source || !dest || !from) usageError('--source, --dest and --from are required.')
const cost = args['cost-usd']
const costUsd = cost === undefined ? null : cost.trim() === '' ? Number.NaN : Number(cost)
if (costUsd !== null && !Number.isFinite(costUsd)) usageError('--cost-usd must be a number.')
const verdict = args['planted-flaw-found']
if (verdict !== undefined && verdict !== 'yes' && verdict !== 'no')
  usageError('--planted-flaw-found must be yes or no.')
const workRoot = resolveKovoTmpDir()
if (verdict !== undefined) {
  // The list will hold a benchmark's verdict, which no scan may read.
  const problem = destProblem(dest, [source, resolveKovoPaths(process.env).dataDir, workRoot])
  if (problem !== null) {
    console.error(`refused: ${problem}`)
    process.exit(2)
  }
}

const result = collectRun({
  source,
  dest,
  from,
  runId: args['run-id'] ?? null,
  labels: {
    benchmark: args.benchmark ?? null,
    app: args.app ?? null,
    kovoVersion: setting(args['kovo-version'], 'KOVO_VERSION') ?? null,
    result: args.result ?? null,
    costUsd,
    plantedFlawFound: verdict === undefined ? null : verdict === 'yes',
  },
  workRoot,
})
const ok = result.status === 'collected' || result.status === 'already_collected'
if (args.json) console.log(JSON.stringify(result))
else if (ok) console.log(describe(result))
else console.error(describe(result))
process.exitCode = ok ? 0 : 1
