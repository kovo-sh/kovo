#!/usr/bin/env node
/**
 * Fetch finished runs from the machines that made them, for a shared machine they cannot reach themselves. On each one,
 * `sweep.mts` first cleans the runs into a staging folder there; only cleaned copies then travel. A staged copy is removed
 * once it is in the list here. The staging folder keeps its own list, so a run is not cleaned twice. A report that turned up
 * only after its run was fetched is fetched on its own.
 *
 * Exits 0 when all went through or the disk is down to its floor, 1 when a machine or run failed, 2 on wrong usage or an
 * unsafe destination. A machine that fails never stops the ones after it.
 *
 * With `--warn-free-gb` it also sends one message when this machine's disk first has less free space than that.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, statfsSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { parseArgs } from 'node:util'
import { z } from 'zod'
import { writeFileAtomic } from '../../../scripts/lib/atomic-write.mts'
import { resolveKovoTmpDir } from '../../../scripts/lib/kovo-tmpdir.mjs'
import { resolveKovoPaths } from '../../../src/server/core/config/kovo-paths.ts'
import { parseRunId } from '../../../src/server/core/ids/custody-ids.ts'
import type { DiskReserve } from '../shared.ts'
import { lateReportPath, placeReport, realTarget } from './collect-run.ts'
import { isMachineName, receiveDeliveries } from './deliver.ts'
import {
  dropOlderFormat,
  isOlderFormatEntry,
  type Manifest,
  type ManifestEntry,
  manifestPath,
  ownerOnlyDir,
  readManifest,
  withCollectionLock,
} from './manifest.ts'
import { CLEANED_MARKER, readRegularFile } from './redact-copy.ts'
import { namesRun, REPORT_FILE } from './run-report.ts'
import {
  checkDiskReserve,
  DEFAULT_DEST,
  DEFAULT_MIN_FREE_GB,
  destProblem,
  folder,
  GIB_BYTES,
  parseMinFreeGb,
  reserveReached,
  setting,
  type StatfsFn,
  storageReport,
} from './sweep-runs.ts'

const DEFAULT_WORKERS =
  'kovo-worker-0,kovo-worker-1,kovo-worker-2,kovo-worker-3,kovo-worker-4'
const DEFAULT_STAGING = '~/.local/share/kovo-run-viewer/staging'
const DEFAULT_REMOTE_REPO = '~/guardian'
const USAGE = `Usage: node tools/run-viewer/collect/pull-sweep.mts --roots <dir1,dir2,...>
  --roots names benchmark folders on the workers; quote it, so that ~ is the worker's home folder
  [--workers <w1,w2,...>]   default: ${DEFAULT_WORKERS}
  [--staging <dir>]         on each worker; default: ${DEFAULT_STAGING}
  [--remote-repo <path>]    the checkout on each worker; default: ${DEFAULT_REMOTE_REPO}
  [--worker-repo <host>=<path>]  the checkout on that one worker instead; repeatable, the last one for a host counts;
                            the host must be one of the --workers
  [--dest <dir>]            on this machine; default: ${DEFAULT_DEST}
  [--min-free-gb <n>]       stop at this much free disk space, in GiB; default: ${DEFAULT_MIN_FREE_GB}
  [--warn-free-gb <n>]      send one message when less than this is free, in GiB; default: 0, which is never
  [--warn-notify-url <url>] where to post that message; default: nowhere
  [--warn-state-file <path>] remembers that it was sent; default: <dest>/free-space-warning.json
  [--json]
  Environment: KOVO_RUN_VIEWER_SWEEP_ROOTS, KOVO_RUN_VIEWER_WORKERS, KOVO_RUN_VIEWER_STAGING,
  KOVO_RUN_VIEWER_REMOTE_REPO, KOVO_RUN_VIEWER_WORKER_REPOS (<host>=<path>,...), KOVO_RUN_VIEWER_DEST,
  KOVO_RUN_VIEWER_MIN_FREE_GB`

/** The inboxes {@link receiveDeliveries} reads. */
const INBOX = '.incoming'
/**
 * No password prompt, and no wait without end for a machine that went away: either would hang the timer's run. A shared
 * connection started here would outlive its command and keep our pipes open.
 */
const SSH_OPTIONS = [
  ...['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=30'],
  ...['-o', 'ControlMaster=no'],
]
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
  readonly ssh: (worker: string, command: string) => CommandResult
  readonly rsync: (args: readonly string[]) => CommandResult
  readonly statfs: StatfsFn
}

function run(program: string, args: readonly string[]): CommandResult {
  const { status, stdout, stderr, error } = spawnSync(program, args, {
    ...{ encoding: 'utf8', maxBuffer: Infinity },
  })
  if (error) throw error
  return { status, stdout, stderr }
}

const liveRunner: PullRunner = {
  ssh: (worker, command) => run('ssh', [...SSH_OPTIONS, worker, command]),
  rsync: args => run('rsync', ['-e', `ssh ${SSH_OPTIONS.join(' ')}`, ...args]),
  statfs: path => statfsSync(path),
}

export interface PullRequest {
  readonly workers: readonly string[]
  /** As the workers' own `sweep.mts` takes it. */
  readonly roots: string
  /** On the workers; see {@link isRemotePath}. */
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
}

export interface PullSummary {
  readonly workers: readonly WorkerPull[]
  readonly problems: readonly string[]
  /** Null: this machine's disk had space throughout. */
  readonly diskReserve: DiskReserve | null
}

/** Whether `path` reads the same to a remote shell, to rsync and to `sweep.mts`. */
export const isRemotePath = (path: string): boolean =>
  /^(?:~\/|\/)?\.?\w[\w./-]*$/.test(path) && !path.split('/').includes('..')
/** rsync starts a relative path at the home folder. */
const rsyncPath = (path: string): string => path.replace(/^~\//, '')
const quoted = (text: string): string => `'${text.replaceAll("'", `'\\''`)}'`
const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error))

function succeeded(what: string, { status, stdout, stderr }: CommandResult): string {
  if (status !== 0) throw new Error(`${what} exited ${status}: ${stderr.trim()}`)
  return stdout
}

const sweepSummary = z.object({
  refused: z.number(),
  problems: z.array(z.string()),
  diskReserve: z.object({ diskReserveReached: z.boolean() }).nullable(),
})

/** One worker's turn. */
class WorkerSession {
  pulled = 0
  alreadyCollected = 0
  workerReserveReached = false
  private readonly worker: string
  private readonly request: PullRequest
  private readonly runner: PullRunner
  private readonly report: (problem: string) => void
  private readonly inbox: string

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
  }

  /** Returns the reserve when this machine's disk is down to its floor, else null. */
  pull(checkReserve: () => DiskReserve): DiskReserve | null {
    const { dest } = this.request
    rmSync(this.inbox, { recursive: true, force: true })
    try {
      this.sweepThere()
      const list = this.fetchList()
      const known = readManifest(dest).runs
      const notCopied = Object.values(list.runs).filter(
        entry =>
          entry.status === 'not_copied' && !isOlderFormatEntry(entry) && !known[entry.runId],
      )
      if (notCopied.length > 0) this.receive(notCopied)

      const staged = this.stagedCopies()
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
        if (entry.hasReport && this.isHere(entry.runId)) this.fetchReport(entry.runId, isStaged)
        if (!isStaged) continue
        if (this.isHere(entry.runId)) this.alreadyCollected += 1
        else {
          const reserve = reserveReached(dest, checkReserve)
          if (reserve) return reserve
          if (!this.fetchRun(entry)) continue
          this.pulled += 1
        }
        this.removeStaged(entry.runId)
      }
      return null
    } finally {
      rmSync(this.inbox, { recursive: true, force: true })
    }
  }

  private sweepThere(): void {
    const { roots, staging, minFreeGb } = this.request
    const remoteRepo = this.request.remoteRepos?.[this.worker] ?? this.request.remoteRepo
    const command =
      `node ${remoteRepo}/tools/run-viewer/collect/sweep.mts --roots ${quoted(roots)} ` +
      `--dest ${staging} --from ${this.worker} --min-free-gb ${minFreeGb} --json`
    const result = this.runner.ssh(this.worker, command)
    // 1: some runs were refused; the others are staged all the same.
    if (result.status !== 1) succeeded('the sweep there', result)
    let summary: z.output<typeof sweepSummary>
    try {
      summary = sweepSummary.parse(JSON.parse(result.stdout))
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

  private rsync(from: string, to: string, options: readonly string[] = []): CommandResult {
    ownerOnlyDir(to)
    const source = `${this.worker}:${rsyncPath(this.request.staging)}/${from}`
    // Without -l, links stay behind.
    return this.runner.rsync(['-rt', '--chmod=D700,F600', ...options, '--', source, `${to}/`])
  }

  /** The staging folder's list; a worker without any run has none, which is an empty one. */
  private fetchList(): Manifest {
    const dir = join(this.inbox, '.list')
    succeeded('rsync', this.rsync('manifest.json', dir, ['--ignore-missing-args']))
    return readManifest(dir)
  }

  /** The runs whose staged copy is there and marked as cleaned. */
  private stagedCopies(): ReadonlySet<string> {
    const runs = `${this.request.staging}/runs`
    const find = `find . -mindepth 2 -maxdepth 2 -type f -name ${CLEANED_MARKER}`
    const found = this.runner.ssh(this.worker, `[ -d ${runs} ] || exit 0; cd ${runs} && ${find}`)
    const ids = succeeded('listing the staged copies', found)
      .split('\n')
      .map(line => parseRunId(line.split('/')[1]))
    return new Set(ids.filter(id => id !== null))
  }

  private isHere(runId: string): boolean {
    const { dest } = this.request
    return (
      readManifest(dest).runs[runId]?.status === 'collected' && existsSync(join(dest, 'runs', runId))
    )
  }

  /** Whether the run is in the list here afterwards. */
  private fetchRun(entry: ManifestEntry): boolean {
    const { runId } = entry
    const copy = join(this.inbox, 'runs', runId)
    const excludes = NEVER_COPIED.map(pattern => `--exclude=${pattern}`)
    const result = this.rsync(`runs/${runId}/`, copy, excludes)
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
  private fetchReport(runId: string, isStaged: boolean): void {
    const { dest } = this.request
    const place = join('runs', runId, REPORT_FILE)
    if (existsSync(join(dest, place))) return
    const from = isStaged ? place : lateReportPath(runId)
    const arrived = join(this.inbox, '.reports', runId)
    succeeded('rsync', this.rsync(from, arrived, ['--ignore-missing-args']))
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

  private removeStaged(runId: string): void {
    const command = `rm -rf -- ${this.request.staging}/runs/${runId}`
    succeeded('removing a staged copy', this.runner.ssh(this.worker, command))
  }
}

export function pullSweep(request: PullRequest, runner: PullRunner): PullSummary {
  const { dest, minFreeGb } = request
  const checkReserve = () => checkDiskReserve(dest, minFreeGb, Date.now(), runner.statfs)
  const workers: WorkerPull[] = []
  const problems = new Set<string>()
  let diskReserve: DiskReserve | null = null
  ownerOnlyDir(dest)
  // Two pulls at once would clear each other's inboxes.
  withCollectionLock(join(dest, INBOX), () => {
    dropOlderFormat(dest)
    // Whole copies that a pull which died had not moved in yet.
    for (const problem of receiveDeliveries(dest).problems) problems.add(problem)
    for (const worker of request.workers) {
      diskReserve = reserveReached(dest, checkReserve)
      if (diskReserve) return
      const session = new WorkerSession(worker, request, runner, problem =>
        problems.add(`${worker}: ${problem}`),
      )
      try {
        diskReserve = session.pull(checkReserve)
      } catch (error) {
        problems.add(`${worker}: ${messageOf(error)}`)
      }
      const { pulled, alreadyCollected, workerReserveReached } = session
      workers.push({ worker, pulled, alreadyCollected, workerReserveReached })
      if (diskReserve) return
    }
  })
  return { workers, problems: [...problems], diskReserve }
}

const warningSent = z.object({
  notifiedAt: z.string(),
  freeBytes: z.number(),
  thresholdGb: z.number(),
})

export interface FreeSpaceWarning {
  readonly dest: string
  readonly warnFreeGb: number
  /** Only named in the message; {@link checkDiskReserve} is what keeps it. */
  readonly minFreeGb: number
  /** Null: nobody is told. */
  readonly notifyUrl: string | null
  /** Exists from the message until there is enough space again. */
  readonly stateFile: string
}

const NOTIFY_TIMEOUT_MS = 15_000

function warningText({ warnFreeGb, minFreeGb }: FreeSpaceWarning, freeBytes: number): string {
  // Rounded down, so that it never reads as the threshold itself.
  const freeGb = (Math.floor((freeBytes / GIB_BYTES) * 10) / 10).toFixed(1)
  return (
    `Devbox run-viewer disk free space has dropped below ${warnFreeGb} GB: ${freeGb} GB is free now. ` +
    `The ${minFreeGb} GB stop reserve remains active: no new runs are fetched once free space is down to it. ` +
    'Stored runs are not compressed or deleted.'
  )
}

/**
 * Send one message when the disk holding `dest` first has less free space than `warnFreeGb`, and one more each time that
 * happens again after a recovery. A failure is only reported: the next sweep tries again.
 */
export async function warnOnLowSpace(
  warning: FreeSpaceWarning,
  statfs: StatfsFn,
  report: (problem: string) => void,
): Promise<void> {
  const { dest, warnFreeGb, notifyUrl, stateFile } = warning
  try {
    const { bavail, bsize } = statfs(dest)
    const freeBytes = bavail * bsize
    // Another file named by mistake throws here, so it is never removed or replaced.
    const alreadySent = existsSync(stateFile)
    if (alreadySent) warningSent.parse(JSON.parse(readFileSync(stateFile, 'utf8')))
    if (freeBytes >= warnFreeGb * GIB_BYTES) {
      if (alreadySent) rmSync(stateFile)
      return
    }
    if (alreadySent || notifyUrl === null) return
    const response = await fetch(notifyUrl, {
      ...{ method: 'POST', headers: { 'Content-Type': 'application/json' } },
      body: JSON.stringify({ text: warningText(warning, freeBytes), route: false }),
      // Followed, a redirect may become a GET that succeeds without delivering anything.
      ...{ redirect: 'manual', signal: AbortSignal.timeout(NOTIFY_TIMEOUT_MS) },
    })
    if (response.ok) {
      const sent: z.output<typeof warningSent> = {
        ...{ notifiedAt: new Date().toISOString(), freeBytes, thresholdGb: warnFreeGb },
      }
      mkdirSync(dirname(stateFile), { recursive: true, mode: 0o700 })
      writeFileAtomic(stateFile, `${JSON.stringify(sent, null, 2)}\n`, 0o600)
    }
    await response.body?.cancel()
    if (!response.ok) throw new Error(`the message was answered with HTTP ${response.status}`)
  } catch (error) {
    // fetch itself only says "fetch failed".
    const cause = error instanceof Error && error.cause ? `: ${messageOf(error.cause)}` : ''
    report(`free-space warning: ${messageOf(error)}${cause}`)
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
        ...{ workers: string, roots: string, staging: string, dest: string },
        ...{ 'min-free-gb': string, 'remote-repo': string },
        'worker-repo': { type: 'string', multiple: true },
        ...{ 'warn-free-gb': string, 'warn-notify-url': string, 'warn-state-file': string },
        json: { type: 'boolean', default: false },
      },
    }).values
  } catch (error) {
    return usageError(messageOf(error))
  }
}

/** Reads `<host>=<path>` entries. */
function readWorkerRepos(entries: readonly string[]): Readonly<Record<string, string>> {
  // Without a prototype, a worker named like one of its members has no entry either.
  const repos: Record<string, string> = Object.create(null)
  for (const entry of entries) {
    const [, host = '', path = ''] = /^([^=]*)=(.*)$/s.exec(entry) ?? []
    if (!isMachineName(host) || !isRemotePath(path))
      usageError(`--worker-repo must be <machine name>=<plain path>, not ${JSON.stringify(entry)}.`)
    repos[host] = path
  }
  return repos
}

function readRequest(args: ReturnType<typeof readArgs>): PullRequest {
  const list = (text: string) => text.split(',').map(part => part.trim()).filter(Boolean)
  const roots = list(setting(args.roots, 'KOVO_RUN_VIEWER_SWEEP_ROOTS') ?? '').join(',')
  if (roots === '') usageError('--roots is required: only folders named there are read.')
  const named = list(setting(args.workers, 'KOVO_RUN_VIEWER_WORKERS') ?? DEFAULT_WORKERS)
  const workers = [...new Set(named)]
  if (workers.length === 0 || !workers.every(isMachineName))
    usageError('--workers must be machine names.')
  const staging = setting(args.staging, 'KOVO_RUN_VIEWER_STAGING') ?? DEFAULT_STAGING
  if (!isRemotePath(staging)) usageError('--staging must be a plain path.')
  const remoteRepo = setting(args['remote-repo'], 'KOVO_RUN_VIEWER_REMOTE_REPO') ?? DEFAULT_REMOTE_REPO
  if (!isRemotePath(remoteRepo)) usageError('--remote-repo must be a plain path.')
  const remoteRepos = readWorkerRepos(
    args['worker-repo'] ?? list(setting(undefined, 'KOVO_RUN_VIEWER_WORKER_REPOS') ?? ''),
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

/** Null when no warning is asked for. */
function readWarning(
  args: ReturnType<typeof readArgs>,
  { dest, minFreeGb }: PullRequest,
): FreeSpaceWarning | null {
  const threshold = args['warn-free-gb'] ?? '0'
  if (!/^-?\d+(\.\d+)?$/.test(threshold)) usageError('--warn-free-gb must be a number of GiB.')
  const warnFreeGb = Number(threshold)
  const notifyUrl = args['warn-notify-url'] ?? null
  if (notifyUrl !== null && !/^https?:$/.test(URL.parse(notifyUrl)?.protocol ?? ''))
    usageError('--warn-notify-url must be an http or https URL.')
  const stateFile = folder(args['warn-state-file'] ?? join(dest, 'free-space-warning.json'))
  return warnFreeGb > 0 ? { dest, warnFreeGb, minFreeGb, notifyUrl, stateFile } : null
}

async function main(): Promise<number> {
  const args = readArgs()
  const request = readRequest(args)
  const warning = readWarning(args, request)
  const { dest } = request
  const problem = destProblem(dest, [resolveKovoPaths(process.env).dataDir, resolveKovoTmpDir()])
  if (problem !== null) {
    console.error(`refused: ${problem}`)
    return 2
  }
  const { workers, problems, diskReserve } = pullSweep(request, liveRunner)
  if (warning) await warnOnLowSpace(warning, liveRunner.statfs, text => console.error(text))
  for (const text of problems) console.error(`failed: ${text}`)
  if (diskReserve) {
    const { freeBytes, minFreeBytes } = diskReserve
    console.error(`stopped: ${freeBytes} bytes free, the floor is ${minFreeBytes}`)
  }
  const storage = storageReport(dest, readManifest(dest), Date.now())
  if (args.json) console.log(JSON.stringify({ dest, workers, problems, diskReserve, ...storage }))
  else {
    for (const { worker, pulled, alreadyCollected, workerReserveReached } of workers) {
      const full = workerReserveReached ? ', its own disk is down to the floor' : ''
      console.log(`${worker}: pulled ${pulled}, already here ${alreadyCollected}${full}`)
    }
    const { totalRuns, totalBytes, bytesPerDay } = storage
    console.log(`storage: ${totalRuns} runs, ${totalBytes} bytes, ~${bytesPerDay} bytes/day`)
  }
  return problems.length > 0 ? 1 : 0
}

if (import.meta.main) process.exitCode = await main()
