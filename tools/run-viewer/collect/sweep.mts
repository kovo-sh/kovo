#!/usr/bin/env node
/**
 * Collect every finished benchmark run anywhere under the given folders into the folder the run viewer reads, and deliver the
 * copies to the shared machine when asked to. Running it again changes nothing. Exits 0 when all went through (runs listed
 * as not copied included), 1 when something was refused or a delivery failed, 2 on wrong usage or an unsafe destination.
 */
import { hostname } from 'node:os'
import { parseArgs } from 'node:util'
import { resolveKovoTmpDir } from '../../../scripts/lib/kovo-tmpdir.mjs'
import { resolveKovoPaths } from '../../../src/server/core/config/kovo-paths.ts'
import { deliver, parseRemoteDest, receiveDeliveries } from './deliver.ts'
import { dropOlderFormat, ownerOnlyDir, readManifest } from './manifest.ts'
import { isMachineName } from '../remote.ts'
import type { DiskReserve } from '../shared.ts'
import {
  checkDiskReserve,
  DEFAULT_DEST,
  DEFAULT_MIN_FREE_GB,
  destProblem,
  folder,
  parseMinFreeGb,
  realTarget,
  setting,
  storageReport,
} from './destination.ts'
import { type SweepOutcome, sweepRoots } from './sweep-runs.ts'

const DEFAULT_BENCH_HOST = 'kovo-worker-4'
const USAGE = `Usage: node tools/run-viewer/collect/sweep.mts --roots <dir1,dir2,...>
  [--dest <dir>]                      default: ${DEFAULT_DEST}
  [--from <machine>]                  default: this machine's name
  [--bench-host <host>]               the shared machine; default: ${DEFAULT_BENCH_HOST}
  [--remote-dest <user@host:path>]    also deliver the copies there; the host must be the shared machine
  [--min-free-gb <n>]                 stop copying at this much free disk space, in GiB; default: ${DEFAULT_MIN_FREE_GB}
  [--check]                           only check the settings
  [--json]
  Environment: KOVO_RUN_VIEWER_SWEEP_ROOTS, BENCH_HOST, KOVO_RUN_VIEWER_REMOTE_DEST,
  KOVO_RUN_VIEWER_MIN_FREE_GB`

function usageError(message: string): never {
  console.error(`${message}\n${USAGE}`)
  process.exit(2)
}

function readArgs() {
  const string = { type: 'string' } as const
  const boolean = { type: 'boolean', default: false } as const
  try {
    return parseArgs({
      options: {
        ...{ roots: string, dest: string, from: string, 'bench-host': string },
        ...{ 'remote-dest': string, 'min-free-gb': string, check: boolean, json: boolean },
      },
    }).values
  } catch (error) {
    return usageError(error instanceof Error ? error.message : String(error))
  }
}

const shortName = (host: string): string => host.split('.')[0]!.toLowerCase()

const args = readArgs()
const roots = (setting(args.roots, 'KOVO_RUN_VIEWER_SWEEP_ROOTS') ?? '')
  .split(',')
  .filter(root => root.trim() !== '')
  .map(folder)
if (roots.length === 0) usageError('--roots is required: only folders named there are read.')
const benchHost = setting(args['bench-host'], 'BENCH_HOST') ?? DEFAULT_BENCH_HOST
if (!isMachineName(benchHost)) usageError('--bench-host is not a machine name.')
const from = args.from ?? hostname()
if (!isMachineName(from)) usageError('--from is not a machine name.')
const remoteText = setting(args['remote-dest'], 'KOVO_RUN_VIEWER_REMOTE_DEST')
const remote = remoteText === undefined ? null : parseRemoteDest(remoteText)
if (remoteText !== undefined && remote === null)
  usageError('--remote-dest must look like user@host:path.')
if (remote && shortName(remote.host) !== shortName(benchHost))
  usageError(`--remote-dest must be on the shared machine, ${benchHost}.`)
const minFreeGb = parseMinFreeGb(
  setting(args['min-free-gb'], 'KOVO_RUN_VIEWER_MIN_FREE_GB') ?? DEFAULT_MIN_FREE_GB,
)
if (minFreeGb === null) usageError('--min-free-gb must be a number of GiB, zero or more.')
const onBenchHost = shortName(hostname()) === shortName(benchHost)

const dest = realTarget(folder(args.dest ?? DEFAULT_DEST))
const workRoot = resolveKovoTmpDir()
const problem = destProblem(dest, [...roots, resolveKovoPaths(process.env).dataDir, workRoot])
if (problem !== null) {
  console.error(`refused: ${problem}`)
  process.exit(2)
}
if (args.check) {
  const where = remote && !onBenchHost ? `, delivered to ${remote.login}:${remote.path}` : ''
  console.log(`settings are fine: ${dest}${where} (shared machine: ${benchHost})`)
  process.exit(0)
}

ownerOnlyDir(dest)
dropOlderFormat(dest)
const received = receiveDeliveries(dest)
const problems = [...received.problems]
const counts: Record<SweepOutcome['status'], number> = {
  ...{ collected: 0, already_collected: 0, not_copied: 0, refused: 0, unfinished: 0 },
  ...{ older_format: 0, unreadable_folder: 0, disk_reserve_reached: 0 },
}
const notCopied: Record<string, number> = {}
let diskReserve: DiskReserve | null = null
const checkReserve = () => checkDiskReserve(dest, minFreeGb, Date.now())
for (const outcome of sweepRoots({ roots, dest, from, workRoot, checkReserve })) {
  counts[outcome.status] += 1
  if (outcome.status === 'disk_reserve_reached') {
    diskReserve = outcome.reserve
    const { freeBytes, minFreeBytes } = diskReserve
    console.error(`stopped: ${freeBytes} bytes free, the floor is ${minFreeBytes}`)
  }
  if (outcome.status === 'unreadable_folder') console.error(`passed over: ${outcome.detail}`)
  if (outcome.status !== 'not_copied' && outcome.status !== 'refused') continue
  const { status, runId, reason, detail } = outcome
  console.error(`${status}: ${reason} (${runId ?? 'unknown run'}): ${detail}`)
  if (status === 'not_copied') notCopied[reason] = (notCopied[reason] ?? 0) + 1
}

let delivered: number | null = null
if (remote && !onBenchHost)
  try {
    delivered = deliver(dest, remote, from, workRoot)
  } catch (error) {
    problems.push(`delivery to ${benchHost}: ${error instanceof Error ? error.message : error}`)
  }
for (const text of problems) console.error(`failed: ${text}`)

const {
  older_format: olderFormatSkipped,
  unreadable_folder: unreadableFolders,
  disk_reserve_reached: _,
  ...listed
} = counts
const storage = storageReport(dest, readManifest(dest), Date.now())
if (args.json) {
  const place = { benchHost, dest, onBenchHost, received: received.runs, delivered }
  const passedOver = { olderFormatSkipped, unreadableFolders }
  const state = { problems, diskReserve }
  console.log(JSON.stringify({ ...listed, ...passedOver, notCopied, ...place, ...state, ...storage }))
} else {
  const reasons = Object.entries(notCopied).map(([reason, n]) => `${reason}: ${n}`)
  const why = reasons.length === 0 ? '' : ` (${reasons.join(', ')})`
  console.log(
    `collected: ${counts.collected}, already_collected: ${counts.already_collected}, ` +
      `not_copied: ${counts.not_copied}${why}, refused: ${counts.refused}, unfinished: ${counts.unfinished}`,
  )
  const { totalRuns, totalBytes, bytesPerDay } = storage
  console.log(`storage: ${totalRuns} runs, ${totalBytes} bytes, ~${bytesPerDay} bytes/day`)
  if (olderFormatSkipped > 0) console.log(`skipped, in an older format: ${olderFormatSkipped}`)
  if (unreadableFolders > 0) console.log(`folders that could not be read: ${unreadableFolders}`)
  if (received.runs > 0) console.log(`received from other machines: ${received.runs}`)
  if (delivered !== null) console.log(`delivered to ${benchHost}: ${delivered}`)
  else if (!remote && !onBenchHost)
    console.log(`kept on this machine; --remote-dest delivers to the shared one (${benchHost})`)
}
process.exitCode = counts.refused > 0 || problems.length > 0 ? 1 : 0
