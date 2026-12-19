/**
 * Static-check lanes as gate units (GATE-CACHE-S1 / S2b-1 shadow, `scripts/run-static-checks.ts`).
 *
 * Under `KOVO_GATE_UNIT_CACHE=shadow` a check-running lane re-runs itself as traced gate units. A gate lane
 * (`--specs <tsv> --shard k/n`) is split in two units, each narrowed with `--unit-indices`: the lane's checks that
 * could never be a hit (a commit-range `--base` argument, a declared always-fresh check, or a script / argument naming
 * the confirmation kernel or its manifest) run isolated, so they no longer pin the rest of the lane fresh. Both units
 * keep the lane's registry indices, so the per-check `.rc` / log files the gate watches are unchanged. Any other lane
 * shape runs as one unit. The `--specs` list keys every unit by content (so that file, like the `--log-dir` it
 * writes, is the unit's own and not a traced read).
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { gateUnitCacheMode, runGateUnitShadowed, staticCheckBedrock } from './gate-unit-cache.mts'
import { staticCheckShardIndices, type StaticCheckShard } from './static-check-lanes.mts'
import { parseStaticCheckSpecs, type StaticCheckSpec } from './static-check-specs.mts'

/** The runner flag narrowing a `--shard` lane to one unit's registry indices. */
export const UNIT_INDICES_FLAG = '--unit-indices'

/** The runner CLI facts the shadow needs (`run-static-checks.ts` `parseCli`). */
interface StaticLaneCli {
  readonly specsPath?: string
  readonly logDir?: string
  readonly shard?: StaticCheckShard
  readonly printLanes?: number
  readonly resolveCiBase?: string
}

const specLine = (s: StaticCheckSpec): string => [s.label, 'node', s.script, ...s.args].join('\t')

/**
 * Shadow this `run-static-checks.ts` invocation as traced gate units and return its exit status; `null` when the
 * cache is off, the invocation runs no checks, or it already runs inside a traced unit (the caller then runs normally).
 */
export function shadowStaticLane(
  argv: readonly string[],
  parseCli: (argv: readonly string[]) => StaticLaneCli,
): number | null {
  if (gateUnitCacheMode(process.env) === 'off') return null
  const opts = parseCli(argv)
  if (opts.printLanes !== undefined || opts.resolveCiBase !== undefined) return null
  const tsv = opts.specsPath === undefined ? null : readFileSync(opts.specsPath, 'utf8')
  return runGateUnitShadowed({
    lane: 'static',
    script: process.argv[1]!,
    units: staticLaneUnits(argv, tsv, opts.shard, process.cwd()),
    env: process.env,
    inputs: tsv === null ? [] : [tsv],
    tempRoots: [opts.logDir, opts.specsPath].filter((p): p is string => p !== undefined),
    log: line => process.stderr.write(`${line}\n`),
  })
}

/** One gate lane split into its isolated bedrock checks and the rest, or the invocation as one unit. */
function staticLaneUnits(
  argv: readonly string[],
  tsv: string | null,
  shard: StaticCheckShard | undefined,
  root: string,
): { readonly args: readonly string[]; readonly runs: readonly string[] }[] {
  if (tsv === null || shard === undefined) return [{ args: argv, runs: tsv === null ? [] : [tsv] }]
  const specs = parseStaticCheckSpecs(tsv)
  const lane = staticCheckShardIndices(specs, shard)
  const source = (script: string): string => {
    const abs = join(root, script)
    return existsSync(abs) ? readFileSync(abs, 'utf8') : ''
  }
  const isolated = lane.filter(i => {
    const s = specs[i]!
    return staticCheckBedrock(s.script, s.args, source(s.script))
  })
  const rest = lane.filter(i => !isolated.includes(i))
  const unit = (indices: readonly number[]) => ({
    args: [...argv, UNIT_INDICES_FLAG, indices.join(',')],
    runs: indices.map(i => specLine(specs[i]!)),
  })
  if (isolated.length === 0 || rest.length === 0)
    return [{ args: argv, runs: lane.map(i => specLine(specs[i]!)) }]
  return [unit(isolated), unit(rest)]
}
