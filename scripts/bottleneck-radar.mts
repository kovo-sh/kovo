#!/usr/bin/env node
// @coord-callable: detect queue-wait, shard-skew, and fan-in bottlenecks
/**
 * bottleneck-radar (BOTTLENECK-UNLOCK-SYSTEM a + b): one `$0`, local-only, sub-second call that surfaces hidden
 * cluster serialization chokepoints, slow-shard skew, and high-fan-in census tests.
 *
 * Sources (an absent optional log dir is an empty source, never an error):
 *   fleet       collectFleetSnapshot (fleet-snapshot.mts): live `--dag` runs + leased cores, read under `<state>`
 *   dispatch    `<state>/worker-logs/kovo-dispatch-*.log` (kovo-dispatch.mjs's log sink) + a legacy `<state>/dispatch-logs/*`
 *               (mtime inside RADAR_WINDOW_MS) + every `--dispatch-log <file>`:
 *               QUEUE_WAIT / QUEUE_READY / QUEUE_WAIT_TIMEOUT episodes (kovo-dispatch-lease-queue.mts lines)
 *   merge-logs  `<gate>/merge-logs/*`: `GATE_TIMING ... shards=<ms,...>` (gate-timing-report.mts line)
 *   fan-in      analyzeTestFanIn(<repo>, --fanin-threshold): tests/*.test.ts -> src/** static edges
 * Cluster capacity: an explicit `--cluster-cores <n>` / non-empty `KOVO_CLUSTER_CORES` wins; otherwise it is
 * auto-discovered as the online cores of the enabled pool nodes from the scheduler's probe journal (fleet-snapshot pool
 * `capacity`, cluster-capacity.mts). No fresh probe reports `idle: unknown_capacity` instead of guessing. Queued work
 * for the idle check = open QUEUE_WAIT episodes + open coord-backlog items.
 *
 * CLI: node scripts/bottleneck-radar.mts [--json] [--write-live-md <path>] [--state-dir <dir>] [--repo <dir>]
 *        [--dispatch-log <file>]... [--cluster-cores <n>] [--fanin-threshold <n>]
 * Exit: 0 clear, 1 alerts raised (or a source read failed), 2 usage.
 */
import { renameSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { collectFleetSnapshot, fleetLoadEvents, resolveFleetPaths } from './fleet-snapshot.mts'
import {
  analyzeTestFanIn,
  formatRadarLine,
  readRadarLogEvents,
  summarizeQueueWaitBottlenecks,
} from './lib/fanin-contention.mts'
import type { BottleneckSummary, FanInReport } from './lib/fanin-contention.mts'

type Writable = { write(chunk: string): unknown }

export const BOTTLENECK_RADAR_SCHEMA = 'kovo.bottleneck-radar/v1' as const

const REPO_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)))
const USAGE =
  'usage: node scripts/bottleneck-radar.mts [--json] [--write-live-md <path>] [--state-dir <dir>] [--repo <dir>]\n' +
  '         [--dispatch-log <file>]... [--cluster-cores <n>] [--fanin-threshold <n>]\n'

export interface RadarCliOptions {
  json: boolean
  liveMd: string | null
  stateDir: string | null
  repoDir: string
  dispatchLogs: string[]
  clusterCores: string | undefined
  faninThreshold: number
  help: boolean
}
export interface BottleneckRadar {
  schema: typeof BOTTLENECK_RADAR_SCHEMA
  generatedAt: string
  liveDagRuns: number
  summary: BottleneckSummary
  fanIn: FanInReport
  errors: { section: string; message: string }[]
}

export function parseRadarArgs(argv: readonly string[]): RadarCliOptions {
  const o: RadarCliOptions = {
    json: false,
    liveMd: null,
    stateDir: null,
    repoDir: REPO_DIR,
    dispatchLogs: [],
    clusterCores: process.env.KOVO_CLUSTER_CORES,
    faninThreshold: 15,
    help: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const value = (): string => {
      const v = argv[++i]
      if (!v || v.startsWith('--')) throw new Error(`${a} needs a value`)
      return v
    }
    if (a === '--json') o.json = true
    else if (a === '--write-live-md') o.liveMd = resolve(value())
    else if (a === '--state-dir') o.stateDir = resolve(value())
    else if (a === '--repo') o.repoDir = resolve(value())
    else if (a === '--dispatch-log') o.dispatchLogs.push(resolve(value()))
    else if (a === '--cluster-cores') o.clusterCores = value()
    else if (a === '--fanin-threshold') {
      const n = Number(value())
      if (!Number.isInteger(n) || n < 1)
        throw new Error('--fanin-threshold must be a positive integer')
      o.faninThreshold = n
    } else if (a === '--help' || a === '-h') o.help = true
    else throw new Error(`unknown argument ${JSON.stringify(a)}`)
  }
  return o
}

export function collectBottleneckRadar(o: RadarCliOptions, now = Date.now()): BottleneckRadar {
  const fleet = collectFleetSnapshot({ stateDir: o.stateDir, repoDir: o.repoDir, now })
  const paths = resolveFleetPaths({ stateDir: o.stateDir })
  const errors = fleet.errors.filter(e => ['pool', 'dag', 'backlog'].includes(e.section))
  const logs = readRadarLogEvents({
    dispatchLogDirs: paths.dispatchLogs,
    dispatchLogs: o.dispatchLogs,
    mergeLogDir: paths.mergeLogs,
    nowMs: now,
  })
  const load = fleetLoadEvents(fleet.pool, fleet.backlog, o.clusterCores)
  return {
    schema: BOTTLENECK_RADAR_SCHEMA,
    generatedAt: new Date(now).toISOString(),
    liveDagRuns: fleet.dag?.live ?? 0,
    summary: summarizeQueueWaitBottlenecks([...logs, ...load]),
    fanIn: analyzeTestFanIn(o.repoDir, o.faninThreshold),
    errors,
  }
}

export function formatRadarMarkdown(r: BottleneckRadar): string {
  const lines = [
    `# Bottleneck radar (${r.generatedAt})`,
    '',
    `\`${formatRadarLine(r.summary, r.fanIn)}\``,
    '',
    '## Alerts',
    ...(r.summary.alerts.length
      ? r.summary.alerts.map(a => `- **${a.code}** ${a.message}`)
      : ['- none']),
    '',
    `## Shared census tests (fan-in >= ${r.fanIn.threshold}; never exclusive pre-dispatch leases)`,
    ...(r.fanIn.highFanIn.length
      ? r.fanIn.highFanIn.map(t => `- \`${t.test}\` fan-in ${t.fanIn}`)
      : ['- none']),
  ]
  if (r.errors.length)
    lines.push('', '## Errors', ...r.errors.map(e => `- ${e.section}: ${e.message}`))
  return `${lines.join('\n')}\n`
}

function writeAtomic(path: string, text: string): void {
  const tmp = join(resolve(path, '..'), `.${process.pid}.${Date.now()}.radar.tmp`)
  writeFileSync(tmp, text)
  renameSync(tmp, path)
}

export function main(
  argv = process.argv.slice(2),
  {
    stdout = process.stdout,
    stderr = process.stderr,
  }: { stdout?: Writable; stderr?: Writable } = {},
): number {
  let o: RadarCliOptions
  try {
    o = parseRadarArgs(argv)
  } catch (err) {
    stderr.write(`bottleneck-radar: ${(err as Error).message}\n${USAGE}`)
    return 2
  }
  if (o.help) {
    stdout.write(USAGE)
    return 0
  }
  let r: BottleneckRadar
  try {
    r = collectBottleneckRadar(o)
  } catch (err) {
    stderr.write(`bottleneck-radar: ${(err as Error).message}\n`)
    return 1
  }
  if (o.liveMd) writeAtomic(o.liveMd, formatRadarMarkdown(r))
  if (o.json) stdout.write(`${JSON.stringify(r, null, 2)}\n`)
  else {
    stdout.write(`${formatRadarLine(r.summary, r.fanIn)}\n`)
    for (const a of r.summary.alerts) stdout.write(`  ${a.code} ${a.message}\n`)
    for (const e of r.errors) stdout.write(`  error ${e.section}: ${e.message}\n`)
  }
  return r.summary.alerts.length || r.errors.length ? 1 : 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
