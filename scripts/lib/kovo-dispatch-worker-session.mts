/**
 * The worker session seam on whichever node runs worker-exec, plus the coordinator ports that pin a repair back to it
 * (kovo-dispatch-resume.mts ledgers what this seam reports and decides every resume).
 *
 *   Spawn seam      A Claude implement worker whose dispatcher exported WORKER_SESSION_ENV (`fresh:<uuid>` /
 *                   `resume:<uuid>`) swaps dispatch-worker's `--no-session-persistence` for `--session-id <id>` (a
 *                   fresh worker; a re-spawn of a persisted transcript resumes it) or `--resume <id>` (a repair turn).
 *                   worker-exec reports the session it ran on the job log (WORKER_SESSION_MARKER).
 *   Remote custody  A pool node runs every job in a one-off worktree (`<kovo tmp>/kovo-remote-XXXXXX/wt`, torn down by
 *                   the remote-exec trap) and Claude keys transcripts by cwd. So after the run (`settle`) the node
 *                   moves the transcript into the stream-keyed store `~/.cache/kovo/worker-sessions/<stream>/` (one
 *                   session per stream) with the cwd it ran in; a pinned repair on the same node re-roots the stored
 *                   transcript onto its new worktree path (exact old-cwd -> new-cwd substitution) before `--resume`.
 *                   A resume whose transcript is not on this node logs REPAIR_RESUME_FALLBACK and starts a fresh
 *                   session (the repair brief is self-contained). Stores idle past REMOTE_SESSION_TTL_MS are swept on
 *                   the next remote job start (a killed dispatcher never settles its streams).
 *   Coordinator     `remoteSessionPorts`: is the ledgered node still placeable (registry + lifecycle), and the
 *                   terminal `rm -rf` of a stream's store on that node over ssh.
 */
import { spawnSync as nodeSpawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  rmdirSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { tryResult, unwrapOr } from '../../src/server/core/fx/result.ts'
import { shellQuote, sshConnectArgs } from './pool-remote-run.mts'
import { type PoolNodeConfig, partitionByLifecycle } from './pool-registry.mts'

type Env = Readonly<Record<string, string | undefined>>
type Say = (line: string) => void
const PRE = '[kovo-dispatch]'

/** Env line the dispatcher sets for worker-exec: `fresh:<uuid>` or `resume:<uuid>`. */
export const WORKER_SESSION_ENV = 'KOVO_JOB_SESSION'
/** worker-exec reports the session it ran on this job-log line (base64 JSON WorkerSessionFacts). */
const WORKER_SESSION_MARKER = '[kovo-dispatch] WORKER_SESSION b64='
const NO_PERSIST_FLAG = '--no-session-persistence'
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
/** A stream key usable as one path segment / shell word on a pool node. */
const STREAM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
/**
 * A remote stream store idle this long is swept by the next remote job on that node. A dispatcher's repair rounds
 * re-stash within hours; only a killed dispatcher (never settled, so never dropped over ssh) leaves one this old.
 */
export const REMOTE_SESSION_TTL_MS = 24 * 60 * 60 * 1000 // kovo-cap: physical:REMOTE_SESSION_STORE_TTL
/** Connect + run ceiling of the terminal remote store drop (one `rm -rf` over ssh). */
const DROP_SSH_TIMEOUT_MS = 15_000

export type WorkerSession =
  | { readonly kind: 'fresh'; readonly sessionId: string }
  | { readonly kind: 'resume'; readonly sessionId: string }

/** The session one worker-exec actually ran on (host facts from the executing node). */
export type WorkerSessionFacts =
  | {
      readonly kind: 'local'
      readonly sessionId: string
      readonly node: string
      readonly worktreePath: string
      /** The Claude transcript the session persists to (`<config>/projects/<cwd>/<id>.jsonl`). */
      readonly sessionFile: string
    }
  | {
      readonly kind: 'remote'
      readonly sessionId: string
      /** The pool node holding the stored transcript (a repair resumes only there). */
      readonly node: string
      readonly stream: string
      /** The one-off worktree the session last ran in (torn down; the store records it for re-rooting). */
      readonly remoteWorktreeDir: string
      /** The stored transcript on `node` (`~/.cache/kovo/worker-sessions/<stream>/<id>.jsonl`). */
      readonly storeFile: string
    }

const errText = (err: unknown) => String((err as Error)?.message ?? err).split('\n')[0]
const homeOf = (env: Env) => env.HOME?.trim() || homedir()

function realOrResolved(p: string): string {
  try {
    return realpathSync(resolve(p))
  } catch {
    return resolve(p) // not created yet: the transcript lookup then reports it gone
  }
}

/** The Claude Code transcript path of `sessionId` started in `cwd` (its projects dir is the cwd, non-alnum -> '-'). */
function claudeSessionFile(cwd: string, sessionId: string, env: Env): string {
  const config = env.CLAUDE_CONFIG_DIR?.trim() || join(homeOf(env), '.claude')
  return join(
    config,
    'projects',
    realOrResolved(cwd).replace(/[^A-Za-z0-9]/g, '-'),
    `${sessionId}.jsonl`,
  )
}

/** The stream-keyed transcript store on the node that runs the job (throws on an unsafe stream key). */
export function remoteSessionStoreDir(stream: string, env: Env): string {
  if (!STREAM_RE.test(stream))
    throw new Error(`stream ${JSON.stringify(stream)} is not a safe session store key`)
  return join(homeOf(env), '.cache', 'kovo', 'worker-sessions', stream)
}

/** The POSIX sh command that drops `stream`'s store on a pool node (`$HOME` expands there). */
export function remoteSessionDropCommand(stream: string): string {
  if (!STREAM_RE.test(stream))
    throw new Error(`stream ${JSON.stringify(stream)} is not a safe session store key`)
  return `rm -rf -- "$HOME"/.cache/kovo/worker-sessions/${shellQuote(stream)}`
}

interface StoredMeta {
  readonly sessionId: string
  readonly stream: string
  readonly cwd: string
}

type Staged =
  | { readonly kind: 'staged'; readonly file: string; readonly rerooted: boolean }
  | { readonly kind: 'missing'; readonly reason: string }

/** Re-root the stored transcript of `sessionId` onto `cwd` so `claude --resume` finds it from there. */
export function stageRemoteTranscript(
  stream: string,
  sessionId: string,
  cwd: string,
  env: Env,
): Staged {
  const store = remoteSessionStoreDir(stream, env)
  let meta: StoredMeta
  let text: string
  try {
    meta = JSON.parse(readFileSync(join(store, `${sessionId}.json`), 'utf8')) as StoredMeta
    text = readFileSync(join(store, `${sessionId}.jsonl`), 'utf8')
  } catch (err) {
    return { kind: 'missing', reason: `no stored transcript on this node: ${errText(err)}` }
  }
  if (meta?.sessionId !== sessionId || meta.stream !== stream || typeof meta.cwd !== 'string')
    return { kind: 'missing', reason: 'stored session meta is off-schema' }
  const target = claudeSessionFile(cwd, sessionId, env)
  const now = realOrResolved(cwd)
  const rerooted = meta.cwd !== now
  mkdirSync(dirname(target), { recursive: true, mode: 0o700 })
  writeFileSync(target, rerooted ? text.split(meta.cwd).join(now) : text, { mode: 0o600 })
  return { kind: 'staged', file: target, rerooted }
}

function writeAtomic(file: string, write: (tmp: string) => void): void {
  const tmp = `${file}.${process.pid}.tmp`
  write(tmp)
  renameSync(tmp, file)
}

/**
 * Move the transcript `sessionId` wrote in `cwd` into the stream store (the stream's one session: older ones are
 * dropped) and drop its projects-dir copy. Null when the run persisted no transcript.
 */
export function stashRemoteTranscript(
  stream: string,
  sessionId: string,
  cwd: string,
  env: Env,
): string | null {
  const file = claudeSessionFile(cwd, sessionId, env)
  if (!existsSync(file)) return null
  const store = remoteSessionStoreDir(stream, env)
  mkdirSync(store, { recursive: true, mode: 0o700 })
  for (const f of readdirSync(store))
    if (!f.startsWith(`${sessionId}.`)) rmSync(join(store, f), { recursive: true, force: true })
  const stored = join(store, `${sessionId}.jsonl`)
  writeAtomic(stored, tmp => copyFileSync(file, tmp)) // ~/.claude and ~/.cache may sit on different filesystems
  const meta: StoredMeta = { sessionId, stream, cwd: realOrResolved(cwd) }
  writeAtomic(join(store, `${sessionId}.json`), tmp =>
    writeFileSync(tmp, `${JSON.stringify(meta)}\n`, { mode: 0o600 }),
  )
  rmSync(file, { force: true })
  rmSync(join(dirname(file), sessionId), { recursive: true, force: true }) // its subagent transcripts
  try {
    rmdirSync(dirname(file)) // the one-off worktree's projects dir, once empty
  } catch {
    // not empty (a pooled slot's other sessions): kept
  }
  return stored
}

/** Drop every stream store on this node idle past REMOTE_SESSION_TTL_MS (never `keep`); returns the swept streams. */
export function sweepStaleRemoteSessions(env: Env, nowMs: number, keep: string): string[] {
  const base = dirname(remoteSessionStoreDir(keep, env))
  let entries: string[]
  try {
    entries = readdirSync(base)
  } catch {
    return [] // no store on this node yet
  }
  const swept: string[] = []
  for (const name of entries) {
    if (name === keep) continue
    const dir = join(base, name)
    try {
      if (nowMs - statSync(dir).mtimeMs <= REMOTE_SESSION_TTL_MS) continue
      rmSync(dir, { recursive: true, force: true })
      swept.push(name)
    } catch {
      // raced with another job's sweep / stash: the next sweep decides
    }
  }
  return swept
}

const isClaudePrintArgs = (args: readonly string[]) =>
  args.includes('-p') && args.includes('--output-format') && args.includes('stream-json')

function sessionArgs(
  args: readonly string[],
  flag: '--session-id' | '--resume',
  sessionId: string,
): string[] {
  const i = args.indexOf(NO_PERSIST_FLAG)
  if (i < 0)
    throw new Error(
      `dispatch-worker claude args no longer carry ${NO_PERSIST_FLAG}; cannot pin session ${sessionId}`,
    )
  return [...args.slice(0, i), flag, sessionId, ...args.slice(i + 1)]
}

type SpawnImpl = (
  command: string,
  args: readonly string[],
  options: { cwd?: string; env?: Env },
) => unknown

interface WorkerExecSession {
  /** Wraps the claude spawn: fresh = `--session-id` (a re-spawn of a persisted transcript resumes it), else `--resume`. */
  wrap(spawnImpl: SpawnImpl): SpawnImpl
  /** After the worker exited: a pool node stashes the transcript in its stream store (never throws). */
  settle(): void
  /** The WORKER_SESSION_MARKER job-log line once a claude spawn ran on the session, else null. */
  marker(): string | null
}

const INERT: WorkerExecSession = { wrap: s => s, settle: () => {}, marker: () => null }

/**
 * worker-exec's session for this run: only a Claude implement worker whose dispatcher exported WORKER_SESSION_ENV
 * pins one (otherwise `wrap` is the identity: dispatch-worker keeps `--no-session-persistence`). A malformed value
 * throws.
 */
export function openWorkerExecSession(i: {
  readonly implement: boolean
  readonly remote: boolean
  readonly claude: boolean
  readonly env: Env
  readonly node: string
  readonly worktree: string
  readonly stream: string
  readonly say: Say
  readonly nowMs: number
}): WorkerExecSession {
  const raw = i.env[WORKER_SESSION_ENV]
  if (!i.implement || !i.claude || raw === undefined || raw === '') return INERT
  const [kind, sessionId = ''] = raw.split(':')
  if ((kind !== 'fresh' && kind !== 'resume') || !UUID_RE.test(sessionId))
    throw new Error(`${WORKER_SESSION_ENV} must be fresh:<uuid> or resume:<uuid>`)
  let session: WorkerSession = { kind, sessionId }
  if (i.remote) {
    const swept = sweepStaleRemoteSessions(i.env, i.nowMs, i.stream)
    if (swept.length) i.say(`${PRE} REMOTE_SESSION_SWEPT node=${i.node} streams=${swept.join(',')}`)
    if (session.kind === 'resume') {
      const st = stageRemoteTranscript(i.stream, sessionId, i.worktree, i.env)
      if (st.kind === 'missing') {
        i.say(
          `${PRE} REPAIR_RESUME_FALLBACK job=${i.stream} reason=session_gone node=${i.node} ` +
            `detail=${JSON.stringify(st.reason)} (starting a fresh session on this node)`,
        )
        session = { kind: 'fresh', sessionId }
      } else
        i.say(
          `${PRE} REMOTE_SESSION_STAGED job=${i.stream} session=${sessionId} node=${i.node} rerooted=${st.rerooted}`,
        )
    }
  }
  let facts: WorkerSessionFacts | null = null
  let spawnedCwd: string | null = null
  return {
    wrap: spawnImpl => (command, args, options) => {
      if (!Array.isArray(args) || !isClaudePrintArgs(args)) return spawnImpl(command, args, options)
      const cwd = String(options?.cwd ?? i.worktree)
      const sessionFile = claudeSessionFile(cwd, sessionId, options?.env ?? i.env)
      const resume = session.kind === 'resume' || (spawnedCwd !== null && existsSync(sessionFile))
      spawnedCwd = cwd
      if (!i.remote)
        facts = { kind: 'local', sessionId, node: i.node, worktreePath: i.worktree, sessionFile }
      return spawnImpl(
        command,
        sessionArgs(args, resume ? '--resume' : '--session-id', sessionId),
        options,
      )
    },
    settle: () => {
      if (!i.remote || spawnedCwd === null) return
      try {
        const storeFile = stashRemoteTranscript(i.stream, sessionId, spawnedCwd, i.env)
        if (storeFile)
          facts = {
            kind: 'remote',
            sessionId,
            node: i.node,
            stream: i.stream,
            remoteWorktreeDir: realOrResolved(spawnedCwd),
            storeFile,
          }
        else i.say(`${PRE} REMOTE_SESSION_NOT_PERSISTED job=${i.stream} session=${sessionId}`)
      } catch (err) {
        i.say(
          `${PRE} REMOTE_SESSION_STASH_FAILED job=${i.stream} reason=${JSON.stringify(errText(err))}`,
        )
      }
    },
    marker: () =>
      facts &&
      `${WORKER_SESSION_MARKER}${Buffer.from(JSON.stringify(facts), 'utf8').toString('base64')}`,
  }
}

const allStrings = (f: Record<string, unknown>, keys: readonly string[]) =>
  keys.every(k => typeof f[k] === 'string')

/** The session a marker or a job record names (one without `kind` is a local one), else null. */
export function sessionFacts(raw: unknown): WorkerSessionFacts | null {
  if (!raw || typeof raw !== 'object') return null
  const f = { kind: 'local', ...raw } as Record<string, unknown>
  if (!UUID_RE.test(String(f.sessionId))) return null
  const shaped =
    f.kind === 'local'
      ? allStrings(f, ['node', 'worktreePath', 'sessionFile'])
      : f.kind === 'remote' &&
        allStrings(f, ['node', 'stream', 'remoteWorktreeDir', 'storeFile']) &&
        STREAM_RE.test(String(f.stream))
  return shaped ? (f as WorkerSessionFacts) : null
}

/** The last WORKER_SESSION_MARKER of a job log, else null. */
export function parseSessionMarker(log: string): WorkerSessionFacts | null {
  const line = log.split('\n').findLast(l => l.startsWith(WORKER_SESSION_MARKER))
  if (!line) return null
  const json = Buffer.from(line.slice(WORKER_SESSION_MARKER.length), 'base64').toString('utf8')
  // a torn marker is "no session": resolveResume then falls back loudly
  return unwrapOr(
    tryResult(
      () => sessionFacts(JSON.parse(json)),
      () => null,
    ),
    null,
  )
}

// ---------------------------------------------------------------------------------------------
// Coordinator ports: node placeability + the terminal remote store drop
// ---------------------------------------------------------------------------------------------

export type RemoteNodeState =
  | { readonly kind: 'online' }
  | { readonly kind: 'offline'; readonly reason: string }

export interface RemoteSessionPorts {
  /** Whether the ledgered session node may take the pinned repair (registry + lifecycle; run-batch probes reach). */
  remoteNode(name: string): RemoteNodeState
  /** Drop `stream`'s store on `node`: null when dropped, else why not. */
  dropRemoteSession(node: string, stream: string): string | null
}

type SpawnSyncLike = (
  command: string,
  args: readonly string[],
  options: { env: Env; encoding: 'utf8'; timeout: number },
) => { status: number | null; stderr?: string | Buffer | null; error?: Error }

export function remoteSessionPorts(i: {
  readonly registry: () => readonly PoolNodeConfig[]
  readonly env: Env
  readonly spawnSync?: SpawnSyncLike
}): RemoteSessionPorts {
  const find = (name: string) => i.registry().find(n => !n.local && n.name === name) ?? null
  const spawn: SpawnSyncLike = i.spawnSync ?? ((cmd, args, o) => nodeSpawnSync(cmd, args, o))
  return {
    remoteNode(name) {
      const n = find(name)
      if (!n)
        return { kind: 'offline', reason: `node ${name} is not a remote node in the pool registry` }
      const parked = partitionByLifecycle([n]).parked[0]
      return parked
        ? { kind: 'offline', reason: `node ${name} is parked: ${parked.reason}` }
        : { kind: 'online' }
    },
    dropRemoteSession(node, stream) {
      const n = find(node)
      if (!n) return `node ${node} is not a remote node in the pool registry`
      const args = [
        ...sshConnectArgs(DROP_SSH_TIMEOUT_MS),
        '--',
        n.host ?? n.name,
        remoteSessionDropCommand(stream),
      ]
      const r = spawn(i.env.KOVO_SSH_BIN || 'ssh', args, {
        env: i.env,
        encoding: 'utf8',
        timeout: DROP_SSH_TIMEOUT_MS,
      })
      if (r.status === 0) return null
      const why =
        String(r.stderr ?? '')
          .trim()
          .split('\n')[0] || r.error?.message
      return why || `exit ${r.status}`
    },
  }
}
