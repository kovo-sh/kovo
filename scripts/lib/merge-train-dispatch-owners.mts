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
import { basename, dirname, join, resolve } from 'node:path'
import {
  hostSystem,
  type MacCommand,
  macWords,
  readMacCommands,
  readMacCwds,
  readMacEnviron,
} from './host-counters.mts'
// The queue's state dir (merge-train-queue-store.mts `queueStateDir`), imported from its leaf: the queue imports this module.
import { resolveMergeTrainQueueDir as queueStateDir } from './kovo-state-dir.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'
import { KOVO_STATE_LOCATIONS, LAYOUT_ENV } from './pool-registry.mts'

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

type Procs = ReadonlyMap<number, { readonly ppid: number; readonly argv: readonly string[] }>

/** `roots` and all their descendants; a process without a working folder (`cwdOf` null) is gone and left out. */
function withDescendants(
  roots: readonly number[],
  procs: Procs,
  cwdOf: (pid: number) => string | null,
): ProcessRow[] {
  const children = new Map<number, number[]>()
  for (const [pid, { ppid }] of procs) {
    const kids = children.get(ppid)
    if (kids) kids.push(pid)
    else children.set(ppid, [pid])
  }
  const out: ProcessRow[] = []
  const listed = new Set<number>()
  for (const queue = [...roots]; queue.length;) {
    const pid = queue.shift()!
    if (listed.has(pid)) continue
    listed.add(pid)
    const cwd = cwdOf(pid)
    if (cwd !== null) out.push({ pid, ...procs.get(pid)!, cwd })
    queue.push(...(children.get(pid) ?? []))
  }
  return out
}

/** The variables `queueStateDir` reads. */
const QUEUE_VARS = [LAYOUT_ENV.state, KOVO_STATE_LOCATIONS.gate.env, 'HOME'] as const
const ENTRY_RE = /^[A-Za-z_]\w*=/

/**
 * Every value `name` may have in an environment printed as `NAME=value` words joined by spaces, up to `maxWords` words
 * long. `undefined` (not set) is one of them unless an entry of that name stands between two others: elsewhere the word
 * may be a piece of another variable's value.
 */
function readingsOf(
  words: readonly string[],
  name: string,
  maxWords: number,
): (string | undefined)[] {
  const isEntry = (w: string | undefined) => w === undefined || ENTRY_RE.test(w)
  const values: (string | undefined)[] = []
  let sure = false
  words.forEach((word, i) => {
    if (!word.startsWith(`${name}=`)) return
    sure ||= isEntry(words[i - 1]) && isEntry(words[i + 1])
    for (let n = 1; n <= maxWords; n++)
      values.push(
        words
          .slice(i, i + n)
          .join(' ')
          .slice(name.length + 1),
      )
  })
  return sure ? values : [...values, undefined]
}

/**
 * Does a dispatcher with this macOS environment text serve `ownQueue`? A value with a space cannot be told from two
 * words, so every way to read the text counts, and one that gives `ownQueue` makes the dispatcher ours: a live owner is
 * never taken for one of another queue. A queue folder that `ps` cannot print as it is matches every dispatcher.
 */
export function macEnvironMayServe(environ: string, ownQueue: string): boolean {
  if (/[^\x20-\x7e]|\\/.test(ownQueue)) return true
  const words = environ.split(' ')
  const [state, gate, home] = QUEUE_VARS.map(v => readingsOf(words, v, ownQueue.split(' ').length))
  return state!.some(s =>
    gate!.some(g =>
      home!.some(
        h =>
          queueStateDir({ [QUEUE_VARS[0]]: s, [QUEUE_VARS[1]]: g, [QUEUE_VARS[2]]: h }) ===
          ownQueue,
      ),
    ),
  )
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash'])
/** `sh -c '<script>'`: a dispatcher named in the script is a process of its own once it runs, with its own row. */
const isShellScript = ([program = '', flags = '']: readonly string[]) =>
  SHELLS.has(basename(program)) && /^-[a-z]*c$/.test(flags)
/** Node, or a shell, stands before the script: the process may be running it, not only naming it (`git add <script>`). */
const mayRunDispatch = (argv: readonly string[]) =>
  argv
    .slice(
      0,
      argv.findIndex(a => a.endsWith(DISPATCH_SCRIPT_NAME)),
    )
    .some(a => ['node', basename(process.execPath), ...SHELLS].includes(basename(a)))

/**
 * `readProcessTable` on macOS. The arguments come joined, so argv holds their words: a script path with a space still ends
 * in the script's name, `--stream` and branch values hold no space, and a job list whose path is cut is an unreadable
 * one, which owns every ticket. What stays unknown while the process still runs is an error: the environment of a
 * dispatcher, or the working folder of a listed process.
 */
function macProcessTable(ownQueue: string): ProcessRow[] {
  const table = readMacCommands()
  const procs = new Map(
    [...table].map(([pid, p]) => [pid, { ppid: p.ppid, argv: macWords(p.args) }]),
  )
  const serves = (pid: number, p: MacCommand): boolean => {
    const argv = procs.get(pid)!.argv
    if (!p.own || !isDispatch(argv) || isShellScript(argv)) return false
    const environ = readMacEnviron(pid, p.args)
    if (environ !== null) return macEnvironMayServe(environ, ownQueue)
    const now = macWords(readMacCommands().get(pid)?.args ?? '')
    if (!isDispatch(now) || !mayRunDispatch(now)) return false
    throw new Error(`macOS shows no environment of dispatcher ${pid}: its queue is unknown`)
  }
  const roots = [...table].filter(([pid, p]) => serves(pid, p)).map(([pid]) => pid)
  if (roots.length === 0) return []
  const cwds = readMacCwds()
  let later: ReadonlyMap<number, MacCommand> | undefined
  return withDescendants(roots, procs, pid => {
    const cwd = cwds.get(pid)
    if (cwd !== undefined) return cwd
    const p = table.get(pid)!
    if (p.own && p.args !== '' && (later ??= readMacCommands()).get(pid)?.args === p.args)
      throw new Error(`lsof shows no working folder of live process ${pid}`)
    return null
  })
}

/**
 * Live `kovo-dispatch` processes serving `env`'s queue plus all their descendants, as `{ pid, ppid, argv, cwd }`
 * from /proc, or from `ps` and `lsof` on macOS (one exiting mid-scan is skipped). The process table is
 * host-global: a dispatcher whose exec-time
 * environment resolves another queue state dir (another checkout, gate or fixture) owns none of this queue's
 * tickets, so neither it nor its subtree is listed.
 */
export function readProcessTable(procRoot = '/proc', env: Env = process.env): ProcessRow[] {
  const ownQueue = queueStateDir(env)
  if (procRoot === '/proc' && hostSystem() === 'darwin') return macProcessTable(ownQueue)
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
    if (seen.own) roots.push(pid)
  }
  return withDescendants(roots, procs, pid =>
    procRead(() => readlinkSync(join(procRoot, String(pid), 'cwd'))),
  )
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
    // The last one counts; words joined by macOS may hold one from inside another argument, so there each one counts.
    const targets = flagValues(args, ['--target-branch'])
    const words = descendantsOf(p.pid, byParent).flatMap(d => argvWords(d.argv))
    owners.push({
      pid: p.pid,
      streams,
      ownStreams,
      branches: new Set((hostSystem() === 'darwin' ? targets : targets.slice(-1)).filter(Boolean)),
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
