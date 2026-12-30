/**
 * Merge train: the ONE "which live `kovo-dispatch` owns this ticket" predicate, shared by the orphan-repair sweep
 * (merge-train-orphan-sweep.mts) and the `--status` silent-failure report (merge-queue-silent-failures.mts).
 *
 * A dispatcher DECLARES a stream through `--stream`, a `--dag` / `--batch` job list, or a `--target-branch` repair of
 * the ticket's branch. Declaring is enough while the ticket is not failed (no ticket yet, queued, merging: the
 * dispatcher is still waiting on its own train result). A failed ticket is owned only while the declaring dispatcher
 * is still WORKING it: a live descendant process (worker-exec, remote-exec / ssh relay, merge-stream, repair worker)
 * names the ticket's stream (`--stream <s>`) or branch. A DAG dispatcher idling on sibling nodes after one node's
 * GATE_FAILED therefore owns nothing for that node, and the sweep repairs it.
 *
 * Fail closed, scoped: a dispatcher whose `--dag` / `--batch` manifest is unreadable may declare any stream, so it
 * owns every ticket it is working (and every non-failed ticket). It never blocks a failed ticket it has no live work
 * for. The per-stream repair claim (kovo-dispatch-repair-claim.mts) still serializes repairs, so this never
 * double-dispatches a stream whose owner is between passes.
 */
import { readdirSync, readFileSync, readlinkSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
// The queue's state dir (merge-train-queue-store.mts `queueStateDir`), imported from its leaf: the queue imports this module.
import { resolveMergeTrainQueueDir as queueStateDir } from './kovo-state-dir.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

type Env = Record<string, string | undefined>

/** One live process: a `kovo-dispatch` serving this queue, or a descendant of one. */
export interface ProcessRow {
  readonly pid: number
  readonly ppid: number
  readonly argv: readonly string[]
  readonly cwd: string
}
/** The fields of a queue ticket ownership depends on. */
export interface OwnedTicket {
  readonly stream: string
  readonly branch: string
  readonly state: string
}
interface DispatchOwner {
  readonly pid: number
  /** Declared streams; null = the job-list manifest is unreadable (may declare any stream). */
  readonly streams: ReadonlySet<string> | null
  readonly ownStreams: ReadonlySet<string>
  readonly branches: ReadonlySet<string>
  /** `--stream` values named by live descendants. */
  readonly workedStreams: ReadonlySet<string>
  /** Every argv word of live descendants (branch names ride as bare words, e.g. `merge-stream.sh agents/<s>`). */
  readonly workedWords: ReadonlySet<string>
}
export interface LiveDispatchOwners {
  readonly owners: readonly DispatchOwner[]
  /** Dispatchers whose job list could not be read (surfaced by callers; scoped as described above). */
  readonly unreadable: readonly { readonly pid: number; readonly error: string }[]
}

const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { readDispatchManifest } = (await import(sibling('./dispatch-title-why.mjs'))) as {
  readDispatchManifest(
    file: string,
    o: { cwd: string; readFile: (p: string) => string; UsageError: ErrorConstructor },
  ): { path: string; list: unknown }
}

export const DISPATCH_SCRIPT_NAME = 'kovo-dispatch.mjs'
const PROC_GONE = new Set(['ENOENT', 'ESRCH', 'EACCES', 'EPERM'])
const STREAM_FLAG = '--stream'
const errCode = (err: unknown) => (err as NodeJS.ErrnoException).code ?? ''
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))
const isDispatch = (argv: readonly string[]) => argv.some(a => a.endsWith(DISPATCH_SCRIPT_NAME))

/** A process's exec-time environment from its NUL-separated `/proc/<pid>/environ` bytes. */
function parseEnviron(raw: string): Env {
  const env: Env = {}
  for (const kv of raw.split('\0')) {
    const at = kv.indexOf('=')
    if (at > 0) env[kv.slice(0, at)] = kv.slice(at + 1)
  }
  return env
}

/** Parent pid from a `/proc/<pid>/stat` line (the field after the `)`-terminated comm). */
function statPpid(stat: string): number {
  const ppid = Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1])
  if (!Number.isInteger(ppid)) throw new Error(`unparseable /proc stat: ${stat.slice(0, 80)}`)
  return ppid
}

/** Read one /proc entry, or null when the process exited (or is not ours) mid-scan. */
function procRead<T>(read: () => T): T | null {
  try {
    return read()
  } catch (err) {
    if (PROC_GONE.has(errCode(err))) return null
    throw err
  }
}

/**
 * Live `kovo-dispatch` processes serving `env`'s queue plus all their descendants, as `{ pid, ppid, argv, cwd }`
 * from /proc (one exiting mid-scan is skipped). The process table is host-global: a dispatcher whose exec-time
 * environment resolves another queue state dir (another checkout, gate or fixture) owns none of this queue's
 * tickets, so neither it nor its subtree is listed.
 */
export function readProcessTable(procRoot = '/proc', env: Env = process.env): ProcessRow[] {
  const ownQueue = queueStateDir(env)
  const children = new Map<number, number[]>()
  const procs = new Map<number, { ppid: number; argv: string[] }>()
  const roots: number[] = []
  for (const name of readdirSync(procRoot)) {
    if (!/^\d+$/.test(name)) continue
    const pid = Number(name)
    const seen = procRead(() => {
      const ppid = statPpid(readFileSync(join(procRoot, name, 'stat'), 'utf8'))
      const argv = readFileSync(join(procRoot, name, 'cmdline'), 'utf8')
        .split('\0')
        .filter(Boolean)
      const own =
        isDispatch(argv) &&
        queueStateDir(parseEnviron(readFileSync(join(procRoot, name, 'environ'), 'utf8'))) ===
          ownQueue
      return { ppid, argv, own }
    })
    if (!seen) continue
    procs.set(pid, { ppid: seen.ppid, argv: seen.argv })
    const kids = children.get(seen.ppid)
    if (kids) kids.push(pid)
    else children.set(seen.ppid, [pid])
    if (seen.own) roots.push(pid)
  }
  const out: ProcessRow[] = []
  const listed = new Set<number>()
  for (const queue = [...roots]; queue.length;) {
    const pid = queue.shift()!
    if (listed.has(pid)) continue
    listed.add(pid)
    const cwd = procRead(() => readlinkSync(join(procRoot, String(pid), 'cwd')))
    if (cwd !== null) out.push({ pid, ...procs.get(pid)!, cwd })
    queue.push(...(children.get(pid) ?? []))
  }
  return out
}

function flagValues(argv: readonly string[], names: readonly string[]): string[] {
  const vals: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    for (const n of names) {
      if (a === n && i + 1 < argv.length) vals.push(argv[i + 1])
      else if (a.startsWith(`${n}=`)) vals.push(a.slice(n.length + 1))
    }
  }
  return vals
}

function manifestJobs(
  file: string,
  cwd: string,
): { path: string; jobs: Record<string, unknown>[] } {
  const { path, list } = readDispatchManifest(file, {
    cwd,
    readFile: f => readFileSync(f, 'utf8'),
    UsageError: Error,
  })
  if (!Array.isArray(list)) throw new Error('job list is not an array')
  return {
    path,
    jobs: list.filter((j): j is Record<string, unknown> => !!j && typeof j === 'object'),
  }
}

function manifestStreams(file: string, cwd: string): string[] {
  return manifestJobs(file, cwd).jobs.flatMap(j => (typeof j.stream === 'string' ? [j.stream] : []))
}

/** One live dispatcher's job-list brief for a stream, or a job list that could not be read. */
export type LiveJobBrief =
  | { readonly kind: 'prompt'; readonly pid: number; readonly promptFile: string }
  | { readonly kind: 'unreadable'; readonly pid: number; readonly error: string }

/**
 * The `promptFile` of `stream`'s job in every live `kovo-dispatch` `--dag` / `--batch` job list (resolved beside its
 * manifest, as kovo-dispatch resolves it), plus every job list that could not be read (callers surface those).
 */
export function liveDispatchBriefs(table: readonly ProcessRow[], stream: string): LiveJobBrief[] {
  const out: LiveJobBrief[] = []
  for (const p of table) {
    const at = p.argv.findIndex(a => a.endsWith(DISPATCH_SCRIPT_NAME))
    if (at < 0) continue
    for (const file of flagValues(p.argv.slice(at + 1), ['--dag', '--batch'])) {
      try {
        const { path, jobs } = manifestJobs(file, p.cwd)
        for (const j of jobs) {
          if (j.stream !== stream || typeof j.promptFile !== 'string') continue
          out.push({ kind: 'prompt', pid: p.pid, promptFile: resolve(dirname(path), j.promptFile) })
        }
      } catch (err) {
        out.push({ kind: 'unreadable', pid: p.pid, error: errText(err) })
      }
    }
  }
  return out
}

/** Shell words of an argv: a `bash -c` / `remote-exec --cmd` job script carries its `--stream '<s>'` inside one arg. */
const argvWords = (argv: readonly string[]) => argv.flatMap(a => a.split(/[\s'"]+/)).filter(Boolean)

/** Every live descendant of `pid` in `table` (cycle-safe). */
function descendantsOf(pid: number, byParent: ReadonlyMap<number, readonly ProcessRow[]>) {
  const out: ProcessRow[] = []
  const seen = new Set([pid])
  for (const queue = [pid]; queue.length;) {
    for (const kid of byParent.get(queue.shift()!) ?? []) {
      if (seen.has(kid.pid)) continue
      seen.add(kid.pid)
      out.push(kid)
      queue.push(kid.pid)
    }
  }
  return out
}

/** What each live `kovo-dispatch` (other than `self`) declares and is still working. */
export function liveDispatchOwners(
  table: readonly ProcessRow[],
  self = process.pid,
): LiveDispatchOwners {
  const byParent = new Map<number, ProcessRow[]>()
  for (const p of table) {
    const kids = byParent.get(p.ppid)
    if (kids) kids.push(p)
    else byParent.set(p.ppid, [p])
  }
  const owners: DispatchOwner[] = []
  const unreadable: { pid: number; error: string }[] = []
  for (const p of table) {
    if (p.pid === self) continue
    const at = p.argv.findIndex(a => a.endsWith(DISPATCH_SCRIPT_NAME))
    if (at < 0) continue
    const args = p.argv.slice(at + 1)
    const ownStreams = new Set(flagValues(args, [STREAM_FLAG]))
    let streams: Set<string> | null = new Set(ownStreams)
    for (const file of flagValues(args, ['--dag', '--batch'])) {
      try {
        for (const s of manifestStreams(file, p.cwd)) streams?.add(s)
      } catch (err) {
        unreadable.push({ pid: p.pid, error: errText(err) })
        streams = null
      }
    }
    const target = flagValues(args, ['--target-branch']).at(-1)
    const words = descendantsOf(p.pid, byParent).flatMap(d => argvWords(d.argv))
    owners.push({
      pid: p.pid,
      streams,
      ownStreams,
      branches: new Set(target ? [target] : []),
      workedStreams: new Set(flagValues(words, [STREAM_FLAG])),
      workedWords: new Set(words),
    })
  }
  return { owners, unreadable }
}

const declares = (o: DispatchOwner, t: OwnedTicket) =>
  o.streams === null || o.streams.has(t.stream) || o.branches.has(t.branch)

/** A live descendant names the ticket's stream or branch (a `--target-branch` repair works it under its own stream). */
const works = (o: DispatchOwner, t: OwnedTicket) =>
  o.workedStreams.has(t.stream) ||
  o.workedWords.has(t.branch) ||
  (o.branches.has(t.branch) && [...o.ownStreams].some(s => o.workedStreams.has(s)))

/**
 * A ticket is owned when a live dispatcher declares it and, once the ticket has failed in the train, is still
 * working it (see the module doc).
 */
export function liveDispatchOwns(live: LiveDispatchOwners, ticket: OwnedTicket): boolean {
  return live.owners.some(
    o => declares(o, ticket) && (ticket.state !== 'failed' || works(o, ticket)),
  )
}

/**
 * A live dispatcher declares the ticket's stream, whether or not it is working it yet: a failed ticket's own
 * dispatcher may be about to repair it, so the orphan sweep keeps its idle wait only while this holds.
 */
export function liveDispatchDeclares(live: LiveDispatchOwners, ticket: OwnedTicket): boolean {
  return live.owners.some(o => declares(o, ticket))
}

/**
 * What an operator who drops `branch` is told about the live dispatchers of its jobs, one `DROP_LIVE_JOB` line each:
 * `working` a live child names the branch or its stream; `idle` the dispatcher lists the stream but nothing works it now
 * (not started, between two passes, or done); `unknown` its job list cannot be read. The drop is already recorded, so a
 * process table that cannot be read is a line too, never a failed drop.
 */
export function liveJobLines(branch: string): string[] {
  let table: ProcessRow[]
  try {
    table = readProcessTable()
  } catch (err) {
    return [`DROP_LIVE_JOBS_UNREADABLE branch=${branch} error=${errText(err)}`]
  }
  const ticket: OwnedTicket = { branch, stream: streamKeyOf(branch), state: 'failed' }
  const named = liveDispatchOwners(table).owners.filter(
    o => declares(o, ticket) || works(o, ticket),
  )
  const parents = new Map(table.map(p => [p.pid, p.ppid]))
  const under = (pid: number): boolean => {
    // A dispatcher's own `job-done` child is a `kovo-dispatch` process too: name only the outermost one.
    const parent = parents.get(pid)
    return parent !== undefined && (named.some(o => o.pid === parent) || under(parent))
  }
  return named
    .filter(o => !under(o.pid))
    .map(o => {
      const state = works(o, ticket) ? 'working' : o.streams === null ? 'unknown' : 'idle'
      return `DROP_LIVE_JOB branch=${branch} pid=${o.pid} state=${state} (not stopped; a job from before the drop cannot queue it)`
    })
}
