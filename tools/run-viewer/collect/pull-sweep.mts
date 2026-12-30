#!/usr/bin/env node
/**
 * Fetch finished runs from the machines that made them, for a shared machine they cannot reach themselves. On all of
 * them at once, `sweep.mts` first cleans the runs into a staging folder there; only cleaned copies then travel, from
 * one machine after the other. A staged copy is removed once it is in the list here. The staging folder keeps its own
 * list, so a run is not cleaned twice. A report that turned up only after its run was fetched is fetched on its own.
 * This needs Node alone, not the repository's packages.
 *
 * Exits 0 when all went through or the disk is down to its floor, 1 when a machine or run failed, 2 on wrong usage or an
 * unsafe destination. A machine that fails never stops the others.
 */
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, rmSync, statfsSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import { text as readAll } from 'node:stream/consumers'
import { parseArgs } from 'node:util'
import { resolveKovoTmpDir } from '../../../scripts/lib/kovo-tmpdir.mjs'
import { resolveKovoPaths } from '../../../src/server/core/config/kovo-paths.ts'
import { parseRunId } from '../../../src/server/core/ids/custody-ids.ts'
import {
  boolean,
  listOf,
  nullable,
  number,
  object,
  type Read,
  text,
} from '../json-shape.ts'
import {
  DEFAULT_REMOTE_REPO,
  DEFAULT_WORKERS,
  isMachineName,
  isRemotePath,
  listed,
  parseWorkerRepos,
  RSYNC_SHELL,
  rsyncPath,
  SSH_OPTIONS,
} from '../remote.ts'
import type { DiskReserve } from '../shared.ts'
import { receiveDeliveries } from './deliver.ts'
import {
  collectionLock,
  dropOlderFormat,
  isOlderFormatEntry,
  type Manifest,
  type ManifestEntry,
  manifestPath,
  manifestReader,
  ownerOnlyDir,
  readManifest,
  withCollectionLock,
} from './manifest.ts'
import {
  checkDiskReserve,
  DEFAULT_DEST,
  DEFAULT_MIN_FREE_GB,
  destProblem,
  folder,
  parseMinFreeGb,
  realTarget,
  reserveReached,
  setting,
  type StatfsFn,
  storageReport,
} from './destination.ts'
import {
  CLEANED_MARKER,
  lateReportPath,
  namesRun,
  placeReport,
  readRegularFile,
  REPORT_FILE,
} from './run-copy.ts'

const DEFAULT_STAGING = '~/.local/share/kovo-run-viewer/staging'
const USAGE = `Usage: node tools/run-viewer/collect/pull-sweep.mts --roots <dir1,dir2,...>
  --roots names benchmark folders on the workers; quote it, so that ~ is the worker's home folder
  [--workers <w1,w2,...>]   default: ${DEFAULT_WORKERS}
  [--staging <dir>]         on each worker; default: ${DEFAULT_STAGING}
  [--remote-repo <path>]    the checkout on each worker; default: ${DEFAULT_REMOTE_REPO}
  [--worker-repo <host>=<path>]  the checkout on that one worker instead; repeatable, the last one for a host counts;
                            the host must be one of the --workers
  [--dest <dir>]            on this machine; default: ${DEFAULT_DEST}
  [--min-free-gb <n>]       stop at this much free disk space, in GiB; default: ${DEFAULT_MIN_FREE_GB}
  [--json]
  Environment: KOVO_RUN_VIEWER_SWEEP_ROOTS, KOVO_RUN_VIEWER_WORKERS, KOVO_RUN_VIEWER_STAGING,
  KOVO_RUN_VIEWER_REMOTE_REPO, KOVO_RUN_VIEWER_WORKER_REPOS (<host>=<path>,...), KOVO_RUN_VIEWER_DEST,
  KOVO_RUN_VIEWER_MIN_FREE_GB`

/** The inboxes {@link receiveDeliveries} reads. */
const INBOX = '.incoming'
/** A cleaned copy holds none of these, and verifying it says so; this keeps them from even arriving. */
const NEVER_COPIED = ['credentials/', '.git/', '*.lock', '*-wal', '*-shm']
/** rsync's "some files were not transferred": a matter of one run, unlike a lost connection or a full disk. */
const RSYNC_PARTIAL: ReadonlySet<number | null> = new Set([23, 24])

export interface CommandResult {
  readonly status: number | null
  readonly stdout: string
  readonly stderr: string
}

/** Everything that leaves this process, so tests need no network and no full disk. */
export interface PullRunner {
  readonly ssh: (worker: string, command: string) => Promise<CommandResult>
  readonly rsync: (args: readonly string[]) => Promise<CommandResult>
  readonly statfs: StatfsFn
}

async function run(program: string, args: readonly string[]): Promise<CommandResult> {
  const child = spawn(program, args, { stdio: ['ignore', 'pipe', 'pipe'] })
  const [closed, stdout, stderr] = await Promise.all([
    once(child, 'close') as Promise<[status: number | null]>,
    readAll(child.stdout),
    readAll(child.stderr),
  ])
  return { status: closed[0], stdout, stderr }
}

const liveRunner: PullRunner = {
  ssh: (worker, command) => run('ssh', [...SSH_OPTIONS, worker, command]),
  rsync: args => run('rsync', [...RSYNC_SHELL, ...args]),
  statfs: path => statfsSync(path),
}

export interface PullRequest {
  readonly workers: readonly string[]
  /** As the workers' own `sweep.mts` takes it. */
  readonly roots: string
  /** On the workers; see `isRemotePath`. */
  readonly staging: string
  readonly remoteRepo: string
  /** By worker, for those whose checkout is not at `remoteRepo`. */
  readonly remoteRepos?: Readonly<Record<string, string>>
  readonly dest: string
  readonly minFreeGb: number
}

export interface WorkerPull {
  readonly worker: string
  readonly pulled: number
  /** Staged there, but this machine had the run already. */
  readonly alreadyCollected: number
  /** The worker's own disk was down to its floor, so it may have more runs to clean. */
  readonly workerReserveReached: boolean
  /** How long its sweep took; the sweeps of all workers run at once. */
  readonly sweepMs: number
  /** How long everything fetched from it took to travel. */
  readonly rsyncMs: number
}

export interface PullSummary {
  readonly workers: readonly WorkerPull[]
  readonly problems: readonly string[]
  /** Null: this machine's disk had space throughout. */
  readonly diskReserve: DiskReserve | null
}

const quoted = (text: string): string => `'${text.replaceAll("'", `'\\''`)}'`
const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error))

function succeeded(what: string, { status, stdout, stderr }: CommandResult): string {
  if (status !== 0) throw new Error(`${what} exited ${status}: ${stderr.trim()}`)
  return stdout
}

const sweepSummary = object({
  refused: number,
  problems: listOf(text),
  diskReserve: nullable(object({ diskReserveReached: boolean })),
})

/** One worker's turn. */
class WorkerSession {
  pulled = 0
  alreadyCollected = 0
  workerReserveReached = false
  sweepMs = 0
  rsyncMs = 0
  private readonly worker: string
  private readonly request: PullRequest
  private readonly runner: PullRunner
  private readonly report: (problem: string) => void
  private readonly inbox: string
  private readonly listHere: () => Manifest

  constructor(
    worker: string,
    request: PullRequest,
    runner: PullRunner,
    report: (problem: string) => void,
  ) {
    this.worker = worker
    this.request = request
    this.runner = runner
    this.report = report
    this.inbox = join(request.dest, INBOX, worker)
    this.listHere = manifestReader(request.dest)
  }

  /**
   * Fetch what `swept`, this worker's own {@link sweepThere}, left staged. Only one worker's turn at a time. Returns the
   * reserve when this machine's disk is down to its floor, else null.
   */
  async pull(
    swept: Promise<CommandResult>,
    checkReserve: () => DiskReserve,
  ): Promise<DiskReserve | null> {
    const { dest } = this.request
    rmSync(this.inbox, { recursive: true, force: true })
    try {
      this.readSummary(await swept)
      const list = await this.fetchList()
      const known = this.listHere().runs
      const notCopied = Object.values(list.runs).filter(
        entry =>
          entry.status === 'not_copied' && !isOlderFormatEntry(entry) && !known[entry.runId],
      )
      if (notCopied.length > 0) this.receive(notCopied)

      const staged = await this.stagedCopies()
      // Oldest first, so that the machine's last delivery ends up the newest one.
      const collected = Object.values(list.runs)
        .filter(entry => entry.status === 'collected')
        .sort((a, b) => a.collectedAt.localeCompare(b.collectedAt))
      const gone = collected.filter(({ runId }) => !staged.has(runId) && !this.isHere(runId))
      if (gone.length > 0)
        this.report(
          `${gone.length} runs are neither here nor staged as cleaned copies, first ${gone[0]!.runId}`,
        )
      for (const entry of collected) {
        const isStaged = staged.has(entry.runId)
        if (entry.hasReport && this.isHere(entry.runId))
          await this.fetchReport(entry.runId, isStaged)
        if (!isStaged) continue
        if (this.isHere(entry.runId)) this.alreadyCollected += 1
        else {
          const reserve = reserveReached(dest, checkReserve)
          if (reserve) return reserve
          if (!(await this.fetchRun(entry))) continue
          this.pulled += 1
        }
        await this.removeStaged(entry.runId)
      }
      return null
    } finally {
      rmSync(this.inbox, { recursive: true, force: true })
    }
  }

  /** Clean the finished runs there. Touches nothing here, so all workers can do it at once. */
  async sweepThere(): Promise<CommandResult> {
    const { roots, staging, minFreeGb } = this.request
    const remoteRepo = this.request.remoteRepos?.[this.worker] ?? this.request.remoteRepo
    const command =
      `node ${remoteRepo}/tools/run-viewer/collect/sweep.mts --roots ${quoted(roots)} ` +
      `--dest ${staging} --from ${this.worker} --min-free-gb ${minFreeGb} --json`
    const start = performance.now()
    try {
      return await this.runner.ssh(this.worker, command)
    } finally {
      this.sweepMs = Math.round(performance.now() - start)
    }
  }

  private readSummary(result: CommandResult): void {
    // 1: some runs were refused; the others are staged all the same.
    if (result.status !== 1) succeeded('the sweep there', result)
    let summary: Read<typeof sweepSummary>
    try {
      summary = sweepSummary(JSON.parse(result.stdout))
    } catch (error) {
      const why = result.stderr.trim() || messageOf(error)
      throw new Error(`the sweep there gave no summary: ${why}`, { cause: error })
    }
    this.workerReserveReached = summary.diskReserve?.diskReserveReached ?? false
    for (const problem of summary.problems) this.report(problem)
    if (summary.refused > 0) {
      const lines = result.stderr.split('\n').filter(line => line.startsWith('refused: '))
      this.report(`the sweep there refused ${summary.refused}: ${lines.join('; ')}`)
    }
  }

  private async rsync(
    from: string,
    to: string,
    options: readonly string[] = [],
  ): Promise<CommandResult> {
    ownerOnlyDir(to)
    const source = `${this.worker}:${rsyncPath(this.request.staging)}/${from}`
    // Without -l, links stay behind.
    const args = ['-rt', '--chmod=D700,F600', ...options, '--', source, `${to}/`]
    const start = performance.now()
    try {
      return await this.runner.rsync(args)
    } finally {
      this.rsyncMs += Math.round(performance.now() - start)
    }
  }

  /** The staging folder's list; a worker without any run has none, which is an empty one. */
  private async fetchList(): Promise<Manifest> {
    const dir = join(this.inbox, '.list')
    succeeded('rsync', await this.rsync('manifest.json', dir, ['--ignore-missing-args']))
    return readManifest(dir)
  }

  /** The runs whose staged copy is there and marked as cleaned. */
  private async stagedCopies(): Promise<ReadonlySet<string>> {
    const runs = `${this.request.staging}/runs`
    const find = `find . -mindepth 2 -maxdepth 2 -type f -name ${CLEANED_MARKER}`
    const command = `[ -d ${runs} ] || exit 0; cd ${runs} && ${find}`
    const found = await this.runner.ssh(this.worker, command)
    const ids = succeeded('listing the staged copies', found)
      .split('\n')
      .map(line => parseRunId(line.split('/')[1]))
    return new Set(ids.filter(id => id !== null))
  }

  private isHere(runId: string): boolean {
    const { dest } = this.request
    return (
      this.listHere().runs[runId]?.status === 'collected' && existsSync(join(dest, 'runs', runId))
    )
  }

  /** Whether the run is in the list here afterwards. */
  private async fetchRun(entry: ManifestEntry): Promise<boolean> {
    const { runId } = entry
    const copy = join(this.inbox, 'runs', runId)
    const excludes = NEVER_COPIED.map(pattern => `--exclude=${pattern}`)
    const result = await this.rsync(`runs/${runId}/`, copy, excludes)
    if (RSYNC_PARTIAL.has(result.status)) {
      this.report(`run ${runId} did not arrive whole: ${result.stderr.trim()}`)
    } else {
      succeeded('rsync', result)
      const explained = this.receive([entry])
      if (this.isHere(runId)) return true
      if (!explained) this.report(`run ${runId} is listed here but its copy is missing`)
    }
    rmSync(copy, { recursive: true, force: true })
    return false
  }

  /** The cleaned report of a run that is here without one. It stays there, so that it is not cleaned again. */
  private async fetchReport(runId: string, isStaged: boolean): Promise<void> {
    const { dest } = this.request
    const place = join('runs', runId, REPORT_FILE)
    if (existsSync(join(dest, place))) return
    const from = isStaged ? place : lateReportPath(runId)
    const arrived = join(this.inbox, '.reports', runId)
    succeeded('rsync', await this.rsync(from, arrived, ['--ignore-missing-args']))
    const file = join(arrived, basename(from))
    if (!existsSync(file)) return
    const text = readRegularFile(file).toString('utf8')
    if (namesRun(text, runId)) withCollectionLock(dest, () => placeReport(dest, runId, place, text))
    else this.report(`the report for run ${runId} does not name it`)
  }

  /** Name what has arrived whole, so that it is checked and moved in. Returns whether there were problems. */
  private receive(entries: readonly ManifestEntry[]): boolean {
    ownerOnlyDir(this.inbox)
    const runs = Object.fromEntries(
      entries.map(entry => [entry.runId, { ...entry, from: this.worker }]),
    )
    const list: Manifest = { version: 1, runs, machines: {} }
    writeFileSync(manifestPath(this.inbox), JSON.stringify(list), { mode: 0o600 })
    const { problems } = receiveDeliveries(this.request.dest)
    for (const problem of problems) this.report(problem)
    return problems.length > 0
  }

  private async removeStaged(runId: string): Promise<void> {
    const command = `rm -rf -- ${this.request.staging}/runs/${runId}`
    succeeded('removing a staged copy', await this.runner.ssh(this.worker, command))
  }
}

export async function pullSweep(request: PullRequest, runner: PullRunner): Promise<PullSummary> {
  const { dest, minFreeGb } = request
  const checkReserve = () => checkDiskReserve(dest, minFreeGb, Date.now(), runner.statfs)
  const workers: WorkerPull[] = []
  const problems = new Set<string>()
  ownerOnlyDir(dest)
  // Two pulls at once would clear each other's inboxes.
  using _ = collectionLock(join(dest, INBOX))
  dropOlderFormat(dest)
  // Whole copies that a pull which died had not moved in yet.
  for (const problem of receiveDeliveries(dest).problems) problems.add(problem)
  let diskReserve = reserveReached(dest, checkReserve)
  if (diskReserve) return { workers, problems: [...problems], diskReserve }

  const turns = request.workers.map(worker => {
    const session = new WorkerSession(worker, request, runner, problem =>
      problems.add(`${worker}: ${problem}`),
    )
    const swept = session.sweepThere()
    // A sweep that fails before its worker's turn is reported in that turn.
    swept.catch(() => {})
    return { worker, session, swept }
  })
  for (const { worker, session, swept } of turns) {
    diskReserve = reserveReached(dest, checkReserve)
    if (diskReserve) break
    try {
      diskReserve = await session.pull(swept, checkReserve)
    } catch (error) {
      problems.add(`${worker}: ${messageOf(error)}`)
    }
    const { pulled, alreadyCollected, workerReserveReached, sweepMs, rsyncMs } = session
    workers.push({ worker, pulled, alreadyCollected, workerReserveReached, sweepMs, rsyncMs })
    if (diskReserve) break
  }
  // The next pull must not find these still running.
  await Promise.allSettled(turns.map(({ swept }) => swept))
  return { workers, problems: [...problems], diskReserve }
}

const seconds = (ms: number): string => `${(ms / 1000).toFixed(1)}s`

function usageError(message: string): never {
  console.error(`${message}\n${USAGE}`)
  process.exit(2)
}

function readArgs() {
  const string = { type: 'string' } as const
  try {
    return parseArgs({
      options: {
        ...{ workers: string, roots: string, staging: string, dest: string },
        ...{ 'min-free-gb': string, 'remote-repo': string },
        'worker-repo': { type: 'string', multiple: true },
        json: { type: 'boolean', default: false },
      },
    }).values
  } catch (error) {
    return usageError(messageOf(error))
  }
}

function workerReposOf(entries: readonly string[]): Readonly<Record<string, string>> {
  try {
    return parseWorkerRepos(entries)
  } catch (error) {
    return usageError(messageOf(error))
  }
}

function readRequest(args: ReturnType<typeof readArgs>): PullRequest {
  const roots = listed(setting(args.roots, 'KOVO_RUN_VIEWER_SWEEP_ROOTS') ?? '').join(',')
  if (roots === '') usageError('--roots is required: only folders named there are read.')
  const named = listed(setting(args.workers, 'KOVO_RUN_VIEWER_WORKERS') ?? DEFAULT_WORKERS)
  const workers = [...new Set(named)]
  if (workers.length === 0 || !workers.every(isMachineName))
    usageError('--workers must be machine names.')
  const staging = setting(args.staging, 'KOVO_RUN_VIEWER_STAGING') ?? DEFAULT_STAGING
  if (!isRemotePath(staging)) usageError('--staging must be a plain path.')
  const remoteRepo = setting(args['remote-repo'], 'KOVO_RUN_VIEWER_REMOTE_REPO') ?? DEFAULT_REMOTE_REPO
  if (!isRemotePath(remoteRepo)) usageError('--remote-repo must be a plain path.')
  const remoteRepos = workerReposOf(
    args['worker-repo'] ?? listed(setting(undefined, 'KOVO_RUN_VIEWER_WORKER_REPOS') ?? ''),
  )
  // Only the option: the variable may cover more machines than this one call fetches from.
  if (args['worker-repo'])
    for (const host of Object.keys(remoteRepos))
      if (!workers.includes(host))
        usageError(`--worker-repo names ${host}, which is not one of the --workers: ${workers.join()}.`)
  const minFreeGb = parseMinFreeGb(
    setting(args['min-free-gb'], 'KOVO_RUN_VIEWER_MIN_FREE_GB') ?? DEFAULT_MIN_FREE_GB,
  )
  if (minFreeGb === null) usageError('--min-free-gb must be a number of GiB, zero or more.')
  const dest = realTarget(folder(setting(args.dest, 'KOVO_RUN_VIEWER_DEST') ?? DEFAULT_DEST))
  return { workers, roots, staging, remoteRepo, remoteRepos, dest, minFreeGb }
}

async function main(): Promise<number> {
  const args = readArgs()
  const request = readRequest(args)
  const { dest } = request
  const problem = destProblem(dest, [resolveKovoPaths(process.env).dataDir, resolveKovoTmpDir()])
  if (problem !== null) {
    console.error(`refused: ${problem}`)
    return 2
  }
  const { workers, problems, diskReserve } = await pullSweep(request, liveRunner)
  for (const text of problems) console.error(`failed: ${text}`)
  if (diskReserve) {
    const { freeBytes, minFreeBytes } = diskReserve
    console.error(`stopped: ${freeBytes} bytes free, the floor is ${minFreeBytes}`)
  }
  const storage = storageReport(dest, readManifest(dest), Date.now())
  if (args.json) console.log(JSON.stringify({ dest, workers, problems, diskReserve, ...storage }))
  else {
    for (const pull of workers) {
      const full = pull.workerReserveReached ? ', its own disk is down to the floor' : ''
      const times = `sweep ${seconds(pull.sweepMs)}, rsync ${seconds(pull.rsyncMs)}`
      const counts = `pulled ${pull.pulled}, already here ${pull.alreadyCollected}`
      console.log(`${pull.worker}: ${counts}, ${times}${full}`)
    }
    const { totalRuns, totalBytes, bytesPerDay } = storage
    console.log(`storage: ${totalRuns} runs, ${totalBytes} bytes, ~${bytesPerDay} bytes/day`)
  }
  return problems.length > 0 ? 1 : 0
}

if (import.meta.main) process.exitCode = await main()
