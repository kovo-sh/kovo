/**
 * worker-inbox (WORKER-STEER-3: a): the ONE zero-daemon steering channel into a running dispatched worker.
 *
 * A worker's inbox is the append-only JSONL file `<worktree>/.kovo-inbox.jsonl`; `scripts/kovo-steer.mts` appends one
 * `SteerRecord` per message (`fs.appendFileSync` on the local node, one-shot `ssh <host> "cat >> <inbox>"` on a pool
 * node) and the harness lifecycle hook (`scripts/lib/worker-inbox-hook.mts`) delivers every unread line exactly once:
 * the byte offset already delivered lives in `<inbox>.cursor`, so an unchanged inbox costs one `stat` + one tiny read.
 *
 * Locating a live inbox: `runWorkerExec` (scripts/kovo-dispatch.mjs, the one exec path for Claude, Codex and AgY on
 * every node) calls `openWorkerInbox`, which excludes the inbox files via `<git-common-dir>/info/exclude` (never the
 * tracked `.gitignore`) and prints a `WORKER_INBOX b64=` marker on stderr. run-batch streams that stderr live into the
 * coordinator's job log (local and remote alike), and the coordinator publishes one per-stream pointer record
 * (`<state>/worker-inbox/<stream>.active.json`, zero-contention: one file per stream) naming the job-log dir and its
 * own pid. `kovo-steer` joins the two: pointer record -> newest `batch-*-<pid>-<stream>.log` -> last marker.
 * A session's test requests (session-tests-run.mts) take the same way: a git-excluded folder, one stderr marker each.
 * The durable audit trail is `<state>/worker-inbox/<stream>.jsonl` (every steer, delivered or not).
 */
import { randomUUID } from 'node:crypto'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  openSync,
  closeSync,
  readFileSync,
  readSync,
  readdirSync,
  statSync,
} from 'node:fs'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'
import { type BootIdentity, bootIdentity, parseBootIdentity } from './boot-safe-lock.mts'
import { withFileLockSync } from './file-lock.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

type Env = Readonly<Record<string, string | undefined>>

export const INBOX_FILENAME = '.kovo-inbox.jsonl'
/** Folder of a coding session's test requests and their answers (session-tests-run.mts). */
export const SESSION_TESTS_DIR = '.kovo-session-tests'
/** Anchored `info/exclude` lines: the inbox, its cursor, the cursor's temp files and lock; the test requests. */
export const WORKER_INBOX_EXCLUDES: readonly string[] = Object.freeze([
  `/${INBOX_FILENAME}*`,
  `/${SESSION_TESTS_DIR}/`,
])
export const STEER_MODES = ['steer', 'urgent', 'terminate'] as const
export type SteerMode = (typeof STEER_MODES)[number]
export const WORKER_BACKENDS = ['claude', 'codex', 'agy'] as const
export type WorkerBackend = (typeof WORKER_BACKENDS)[number]

export interface SteerRecord {
  readonly id: string
  readonly ts: string
  readonly from: string
  readonly text: string
  readonly mode: SteerMode
}

/** One unread inbox line: a well-formed record, or a line that failed to parse (delivered verbatim, never dropped). */
export type InboxLine =
  | { readonly kind: 'record'; readonly record: SteerRecord }
  | { readonly kind: 'malformed'; readonly raw: string }

export type UnreadInbox =
  | { readonly kind: 'empty' }
  | { readonly kind: 'unread'; readonly lines: readonly InboxLine[] }

const STREAM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/

/** Stream names become file names: one path segment, no traversal. Throws on anything else. */
export function assertStreamName(stream: string): string {
  if (!STREAM_RE.test(stream) || stream.includes('..'))
    throw new Error(`worker-inbox: invalid stream name ${JSON.stringify(stream)}`)
  return stream
}

export const isSteerMode = (v: unknown): v is SteerMode =>
  typeof v === 'string' && (STEER_MODES as readonly string[]).includes(v)
export const isWorkerBackend = (v: unknown): v is WorkerBackend =>
  typeof v === 'string' && (WORKER_BACKENDS as readonly string[]).includes(v)

export function newSteerRecord(i: {
  readonly text: string
  readonly mode: SteerMode
  readonly from: string
  readonly now?: Date
  readonly id?: string
}): SteerRecord {
  if (!i.text.trim()) throw new Error('worker-inbox: empty steer text')
  return {
    id: i.id ?? randomUUID(),
    ts: (i.now ?? new Date()).toISOString(),
    from: i.from,
    text: i.text,
    mode: i.mode,
  }
}

/** One JSONL line (JSON.stringify escapes every newline inside `text`, so a record is always exactly one line). */
export const serializeSteerRecord = (r: SteerRecord): string => `${JSON.stringify(r)}\n`

export function parseSteerLine(line: string): InboxLine {
  let v: unknown
  try {
    v = JSON.parse(line)
  } catch {
    return { kind: 'malformed', raw: line } // delivered verbatim by the hook: an operator message is never lost
  }
  if (!v || typeof v !== 'object') return { kind: 'malformed', raw: line }
  const o = v as Record<string, unknown>
  const str = (k: string) => (typeof o[k] === 'string' ? (o[k] as string) : null)
  const id = str('id')
  const ts = str('ts')
  const from = str('from')
  const text = str('text')
  if (id === null || ts === null || from === null || text === null || !isSteerMode(o.mode))
    return { kind: 'malformed', raw: line }
  return { kind: 'record', record: { id, ts, from, text, mode: o.mode } }
}

export const inboxPathFor = (worktree: string): string => join(resolve(worktree), INBOX_FILENAME)
export const cursorPathFor = (inboxPath: string): string => `${inboxPath}.cursor`

/** Delivered byte offset; a missing cursor is offset 0. A corrupt cursor throws (never silently re-delivers). */
export function readCursor(inboxPath: string): number {
  let text: string
  try {
    text = readFileSync(cursorPathFor(inboxPath), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 0
    throw err
  }
  const n = Number(text.trim())
  if (!Number.isSafeInteger(n) || n < 0)
    throw new Error(
      `worker-inbox: corrupt cursor ${JSON.stringify(text)} at ${cursorPathFor(inboxPath)}`,
    )
  return n
}

/** Inbox size in bytes, 0 when the inbox does not exist yet. */
function inboxSize(inboxPath: string): number {
  return statSync(inboxPath, { throwIfNoEntry: false })?.size ?? 0
}

/** Lock-free fast path: true only when bytes past the cursor exist (one stat + one cursor read, no parsing). */
export function hasUnread(inboxPath: string): boolean {
  const size = inboxSize(inboxPath)
  return size > 0 && size !== readCursor(inboxPath)
}

function readRange(path: string, start: number, end: number): Buffer {
  const buf = Buffer.alloc(end - start)
  const fd = openSync(path, 'r')
  try {
    let off = 0
    while (off < buf.length) {
      const n = readSync(fd, buf, off, buf.length - off, start + off)
      if (n === 0) break
      off += n
    }
    return buf.subarray(0, off)
  } finally {
    closeSync(fd)
  }
}

const INBOX_LOCK = {
  staleMs: 30_000,
  timeoutMs: 5_000,
  retryMs: 10,
  label: 'worker-inbox',
  busyCode: 'WORKER_INBOX_BUSY',
} as const

/**
 * Take every complete unread line and advance the cursor past it, under the inbox lock (two hooks firing at once
 * never deliver one message twice). A trailing partial line (an append still in flight) stays unread. An inbox that
 * shrank below the cursor was replaced: it is read from offset 0.
 */
export function takeUnread(inboxPath: string): UnreadInbox {
  if (!hasUnread(inboxPath)) return { kind: 'empty' }
  return withFileLockSync(
    inboxPath,
    () => {
      const size = inboxSize(inboxPath)
      const cursor = readCursor(inboxPath)
      const start = cursor > size ? 0 : cursor
      if (size <= start) return { kind: 'empty' } as const
      const chunk = readRange(inboxPath, start, size)
      const end = chunk.lastIndexOf(0x0a) + 1
      if (end === 0) return { kind: 'empty' } as const
      writeFileAtomic(cursorPathFor(inboxPath), `${start + end}\n`)
      const lines = chunk
        .subarray(0, end)
        .toString('utf8')
        .split('\n')
        .filter(l => l.trim() !== '')
        .map(parseSteerLine)
      return lines.length ? ({ kind: 'unread', lines } as const) : ({ kind: 'empty' } as const)
    },
    INBOX_LOCK,
  )
}

/** Append one record to an inbox on this node (creating it 0600). */
export function appendSteerRecord(inboxPath: string, r: SteerRecord): void {
  mkdirSync(dirname(inboxPath), { recursive: true })
  appendFileSync(inboxPath, serializeSteerRecord(r), { mode: 0o600 })
}

/**
 * `<git-common-dir>` of `worktree` via the on-disk layout only (no `git` spawn): a main checkout's `.git` dir, or a
 * linked worktree's `.git` file -> `gitdir:` -> its `commondir`. Throws when `worktree` is not a git checkout.
 */
export function gitCommonDir(worktree: string): string {
  const dotGit = join(resolve(worktree), '.git')
  const st = statSync(dotGit, { throwIfNoEntry: false })
  if (!st) throw new Error(`worker-inbox: ${worktree} is not a git checkout (no .git)`)
  if (st.isDirectory()) return dotGit
  const m = /^gitdir:\s*(.+)$/m.exec(readFileSync(dotGit, 'utf8'))
  if (!m) throw new Error(`worker-inbox: unreadable .git file in ${worktree}`)
  const gitDir = resolve(worktree, m[1].trim())
  const common = join(gitDir, 'commondir')
  if (!existsSync(common)) return gitDir
  const rel = readFileSync(common, 'utf8').trim()
  return isAbsolute(rel) ? rel : resolve(gitDir, rel)
}

/** Idempotently append `entries` to `<git-common-dir>/info/exclude`; returns the lines it added. */
export function ensureInfoExcludes(
  worktree: string,
  entries: readonly string[] = WORKER_INBOX_EXCLUDES,
): string[] {
  const file = join(gitCommonDir(worktree), 'info', 'exclude')
  mkdirSync(dirname(file), { recursive: true })
  const text = existsSync(file) ? readFileSync(file, 'utf8') : ''
  const have = new Set(text.split('\n'))
  const missing = entries.filter(e => !have.has(e))
  if (missing.length)
    appendFileSync(file, `${text && !text.endsWith('\n') ? '\n' : ''}${missing.join('\n')}\n`)
  return missing
}

// ---------------------------------------------------------------------------------------------
// Live-worker facts (the WORKER_INBOX marker) + the coordinator's per-stream pointer record
// ---------------------------------------------------------------------------------------------

export const WORKER_INBOX_MARKER = '[kovo-dispatch] WORKER_INBOX b64='

/** What the executing node knows about a live (or just-finished) worker's inbox. */
export interface WorkerInboxFacts {
  readonly stream: string
  readonly backend: WorkerBackend
  /** Pool node name (`local` for the coordinator's own node). */
  readonly node: string
  /** ssh target for a remote node, null on the local node. */
  readonly host: string | null
  readonly worktreeDir: string
  readonly inboxPath: string
  /** Claude session id / Codex thread id / AgY conversation id once known, else null. */
  readonly sessionId: string | null
  /** The worker-exec process on the executing node. */
  readonly pid: number
  readonly state: 'running' | 'exited'
  readonly updatedAt: string
}

export const formatInboxMarker = (f: WorkerInboxFacts): string =>
  `${WORKER_INBOX_MARKER}${Buffer.from(JSON.stringify(f), 'utf8').toString('base64')}`

/** Typed field readers over one parsed JSON object (null = the field is absent or mistyped). */
function fieldsOf(v: unknown) {
  const o: Record<string, unknown> =
    v && typeof v === 'object' ? (v as Record<string, unknown>) : {}
  const str = (k: string): string | null => (typeof o[k] === 'string' ? (o[k] as string) : null)
  return {
    str,
    /** `{ ok, value }`: a string or an explicit null is ok; anything else is not. */
    nullable: (k: string) => ({ ok: o[k] === null || typeof o[k] === 'string', value: str(k) }),
    int: (k: string): number | null => (Number.isSafeInteger(o[k]) ? (o[k] as number) : null),
    backend: (): WorkerBackend | null => (isWorkerBackend(o.backend) ? o.backend : null),
    state: (): 'running' | 'exited' | null =>
      o.state === 'running' || o.state === 'exited' ? o.state : null,
  }
}

function parseFacts(v: unknown): WorkerInboxFacts | null {
  const f = fieldsOf(v)
  const [stream, node, worktreeDir, inboxPath, updatedAt] = [
    'stream',
    'node',
    'worktreeDir',
    'inboxPath',
    'updatedAt',
  ].map(f.str)
  const host = f.nullable('host')
  const sessionId = f.nullable('sessionId')
  const backend = f.backend()
  const pid = f.int('pid')
  const state = f.state()
  if (
    stream === null ||
    node === null ||
    worktreeDir === null ||
    inboxPath === null ||
    updatedAt === null
  )
    return null
  if (!host.ok || !sessionId.ok || backend === null || pid === null || state === null) return null
  return {
    stream,
    backend,
    node,
    host: host.value,
    worktreeDir,
    inboxPath,
    sessionId: sessionId.value,
    pid,
    state,
    updatedAt,
  }
}

/** The LAST well-formed WORKER_INBOX marker for `stream` in a job log (a later marker supersedes the start one). */
export function parseInboxMarker(log: string, stream: string): WorkerInboxFacts | null {
  let last: WorkerInboxFacts | null = null
  for (const line of log.split('\n')) {
    const at = line.indexOf(WORKER_INBOX_MARKER)
    if (at === -1) continue
    let v: unknown = null
    try {
      v = JSON.parse(
        Buffer.from(line.slice(at + WORKER_INBOX_MARKER.length).trim(), 'base64').toString('utf8'),
      )
    } catch {
      continue // a torn marker line is not a fact; an earlier or later intact marker still is
    }
    const f = parseFacts(v)
    if (f && f.stream === stream) last = f
  }
  return last
}

/** The coordinator's pointer for one dispatched stream (written by kovo-dispatch before run-batch places it). */
export interface DispatchedStreamRecord {
  readonly stream: string
  readonly backend: WorkerBackend
  /** The kovo-dispatch process (run-batch runs in-process, so job logs are `batch-*-<pid>-<stream>.log`). */
  readonly pid: number
  /** bootIdentity(pid); null = a pre-boot-id record (PID probe only). */
  readonly owner: BootIdentity | null
  readonly jobLogDir: string
  /** Planned local worktree (a remote job's real worktree comes from its marker). */
  readonly worktreeDir: string | null
  /** A session id the dispatcher already minted (Claude resume ledger), else null. */
  readonly sessionId: string | null
  readonly state: 'running' | 'exited'
  /** The settled job log once run-batch reported it, else null. */
  readonly jobLog: string | null
  readonly updatedAt: string
}

export const workerInboxStateDir = (env: Env = process.env): string =>
  join(resolveKovoStateDir(env), 'worker-inbox')
export const steerAuditPath = (stream: string, env: Env = process.env): string =>
  join(workerInboxStateDir(env), `${assertStreamName(stream)}.jsonl`)
export const activeRecordPath = (stream: string, env: Env = process.env): string =>
  join(workerInboxStateDir(env), `${assertStreamName(stream)}.active.json`)

export function writeDispatchedRecord(r: DispatchedStreamRecord, env: Env = process.env): void {
  writeFileAtomic(activeRecordPath(r.stream, env), `${JSON.stringify(r, null, 2)}\n`)
}

export type ReadDispatchedRecord =
  | { readonly kind: 'ok'; readonly record: DispatchedStreamRecord }
  | { readonly kind: 'missing' }
  | { readonly kind: 'corrupt'; readonly reason: string }

export function readDispatchedRecord(stream: string, env: Env = process.env): ReadDispatchedRecord {
  let text: string
  try {
    text = readFileSync(activeRecordPath(stream, env), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { kind: 'missing' }
    throw err
  }
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch (err) {
    return { kind: 'corrupt', reason: (err as Error).message }
  }
  const f = fieldsOf(v)
  const backend = f.backend()
  const pid = f.int('pid')
  const jobLogDir = f.str('jobLogDir')
  const updatedAt = f.str('updatedAt')
  const state = f.state()
  const worktreeDir = f.nullable('worktreeDir')
  const sessionId = f.nullable('sessionId')
  const jobLog = f.nullable('jobLog')
  if (
    f.str('stream') !== stream ||
    backend === null ||
    pid === null ||
    jobLogDir === null ||
    updatedAt === null
  )
    return { kind: 'corrupt', reason: 'record shape mismatch' }
  if (state === null || !worktreeDir.ok || !sessionId.ok || !jobLog.ok)
    return { kind: 'corrupt', reason: 'record shape mismatch' }
  const record: DispatchedStreamRecord = {
    stream,
    backend,
    pid,
    owner: parseBootIdentity((v as { owner?: unknown }).owner),
    jobLogDir,
    worktreeDir: worktreeDir.value,
    sessionId: sessionId.value,
    state,
    jobLog: jobLog.value,
    updatedAt,
  }
  return { kind: 'ok', record }
}

/** Newest `batch-*-<pid>-<stream>.log` under `dir` (run-batch's job-log name), else null. */
export function findJobLog(dir: string, pid: number, stream: string): string | null {
  let names: string[]
  try {
    names = readdirSync(dir)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
  const suffix = `-${pid}-${stream}.log`
  const hits = names
    .filter(n => n.startsWith('batch-') && n.endsWith(suffix))
    .map(n => join(dir, n))
    .map(p => ({ p, m: statSync(p).mtimeMs }))
    .sort((a, b) => b.m - a.m)
  return hits[0]?.p ?? null
}

/**
 * The executing node's half of the channel: exclude the inbox files from git, then announce the inbox on stderr.
 * `settle(sessionId)` re-announces it as exited with the harness session id (Codex thread / AgY conversation) so the
 * coordinator can route a late steer to `codex queue` / a `--resume` hint.
 */
export function openWorkerInbox(i: {
  readonly stream: string
  readonly backend: WorkerBackend
  readonly node: string
  readonly host: string | null
  readonly worktree: string
  readonly sessionId: string | null
  readonly announce: (line: string) => void
  readonly now?: () => Date
}): { readonly inboxPath: string; settle(sessionId: string | null): void } {
  const now = i.now ?? (() => new Date())
  ensureInfoExcludes(i.worktree)
  const base = {
    stream: assertStreamName(i.stream),
    backend: i.backend,
    node: i.node,
    host: i.host,
    worktreeDir: resolve(i.worktree),
    inboxPath: inboxPathFor(i.worktree),
    pid: process.pid,
  }
  i.announce(
    formatInboxMarker({
      ...base,
      sessionId: i.sessionId,
      state: 'running',
      updatedAt: now().toISOString(),
    }),
  )
  return {
    inboxPath: base.inboxPath,
    settle(sessionId) {
      const sid = sessionId ?? i.sessionId
      i.announce(
        formatInboxMarker({
          ...base,
          sessionId: sid,
          state: 'exited',
          updatedAt: now().toISOString(),
        }),
      )
    },
  }
}

/** kovo-dispatch, before run-batch places the job: publish (or replace) the stream's pointer record as running. */
export function publishDispatchedStream(
  i: {
    readonly stream: string
    readonly backend: WorkerBackend
    readonly jobLogDir: string
    readonly worktreeDir: string | null
    readonly now?: Date
  },
  env: Env = process.env,
): void {
  writeDispatchedRecord(
    {
      stream: i.stream,
      backend: i.backend,
      pid: process.pid,
      owner: bootIdentity(process.pid),
      jobLogDir: i.jobLogDir,
      worktreeDir: i.worktreeDir,
      sessionId: null,
      state: 'running',
      jobLog: null,
      updatedAt: (i.now ?? new Date()).toISOString(),
    },
    env,
  )
}

/**
 * kovo-dispatch, once run-batch settled the job: mark the pointer exited with the settled job log and the harness
 * session the worker announced (Codex thread / AgY conversation via the exit marker, else the Claude session the
 * caller read from the WORKER_SESSION marker). A stream another dispatcher re-published since is left alone.
 */
export function settleDispatchedStream(
  i: {
    readonly stream: string
    readonly jobLog: string | null
    readonly claudeSessionId: string | null
  },
  env: Env = process.env,
): void {
  const read = readDispatchedRecord(i.stream, env)
  if (read.kind !== 'ok' || read.record.pid !== process.pid) return
  let log = ''
  if (i.jobLog && existsSync(i.jobLog)) log = readFileSync(i.jobLog, 'utf8')
  const marker = parseInboxMarker(log, i.stream)
  const sessionId = marker?.sessionId ?? i.claudeSessionId ?? read.record.sessionId
  const updatedAt = new Date().toISOString()
  writeDispatchedRecord(
    { ...read.record, state: 'exited', jobLog: i.jobLog, sessionId, updatedAt },
    env,
  )
}

export type DeliveryStatus = 'delivered' | 'pending'

/** Per-record delivery status inside one live inbox: a line wholly before the cursor offset was delivered. */
export function inboxDeliveryStatus(
  inboxText: string,
  cursor: number,
): Map<string, DeliveryStatus> {
  const out = new Map<string, DeliveryStatus>()
  let offset = 0
  for (const line of inboxText.split('\n')) {
    const end = offset + Buffer.byteLength(line, 'utf8') + 1
    const parsed = line.trim() ? parseSteerLine(line) : null
    if (parsed?.kind === 'record')
      out.set(parsed.record.id, end <= cursor ? 'delivered' : 'pending')
    offset = end
  }
  return out
}
