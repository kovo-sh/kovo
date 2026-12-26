#!/usr/bin/env node
/**
 * Copy one finished benchmark run into the folder the run viewer reads. Exits 0 when the run is there (now or already),
 * 1 when it was not copied, 2 on wrong usage.
 */
import { parseArgs } from 'node:util'
import { resolveKovoTmpDir } from '../../../scripts/lib/kovo-tmpdir.mjs'
import { assertNever } from '../../../src/shared/run-status.ts'
import { collectRun, type CollectResult } from './collect-run.ts'

const USAGE = `Usage: node tools/run-viewer/collect/cli.mts --source <dir> --dest <dir> --from <host>
  [--run-id <id>] [--benchmark <name>] [--app <name>] [--kovo-version <sha>] [--result <summary>]
  [--cost-usd <n>] [--json]`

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
        json: { type: 'boolean', default: false },
      },
    }).values
  } catch (error) {
    return usageError(error instanceof Error ? error.message : String(error))
  }
}

const args = readArgs()
const { source, dest, from } = args
if (!source || !dest || !from) usageError('--source, --dest and --from are required.')
const cost = args['cost-usd']
const costUsd = cost === undefined ? null : cost.trim() === '' ? Number.NaN : Number(cost)
if (costUsd !== null && !Number.isFinite(costUsd)) usageError('--cost-usd must be a number.')

const result = collectRun({
  source,
  dest,
  from,
  runId: args['run-id'] ?? null,
  labels: {
    benchmark: args.benchmark ?? null,
    app: args.app ?? null,
    kovoVersion: args['kovo-version'] ?? null,
    result: args.result ?? null,
    costUsd,
  },
  workRoot: resolveKovoTmpDir(),
})
const ok = result.status === 'collected' || result.status === 'already_collected'
if (args.json) console.log(JSON.stringify(result))
else if (ok) console.log(describe(result))
else console.error(describe(result))
process.exitCode = ok ? 0 : 1
