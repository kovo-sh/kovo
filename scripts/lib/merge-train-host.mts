/**
 * The ONE merge-train host guard. Exactly one host runs the merge train; a queue file on any other host is a retired
 * local queue whose tickets never land. `<state>/merge-train-host.json` (state = the queue's own directory, i.e.
 * merge-train-queue.mjs `queueStateDir`) names the train host: `{ "host", "ssh", "repo" }`.
 *
 *   - this_host (record host === os.hostname()): the caller runs locally, unchanged.
 *   - remote, CLI: the exact argv of the train-state CLI (`TrainCli`: the queue CLI, or the merge-train-pressure CLI
 *     whose admission reads the train's queue + landing bus) is forwarded over `ssh <ssh> 'cd <repo> && node <cli> …'`
 *     (stdio relayed, the remote exit code returned, `MERGE_TRAIN_FORWARDED host=<host>` on stderr). A forwarded
 *     invocation that lands on a host whose record is remote again refuses (one hop, never a forwarding loop).
 *   - remote, in-process: a typed refusal (`code === TRAIN_HOST_REFUSED`) naming the train host.
 *   - missing: a typed refusal naming the file to create. Never a silent local fallback.
 *   - malformed: throws (the record is operator-written; a bad one is never guessed around).
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { hostname as osHostname } from 'node:os'
import { join } from 'node:path'

const TRAIN_HOST_REFUSED = 'EMERGETRAINHOSTREFUSED'
const RECORD_FILE = 'merge-train-host.json'
const RECORD_KEYS = ['host', 'ssh', 'repo'] as const
/** Set on the remote side of a forward: a second hop is refused instead of looping. */
const FORWARDED_ENV = 'KOVO_MERGE_TRAIN_FORWARDED'
const QUEUE_CLI = 'scripts/lib/merge-train-queue.mjs'
/** The repo-relative CLIs whose verbs read / write train-host state (the only scripts a forward may run remotely). */
type TrainCli = typeof QUEUE_CLI | 'scripts/lib/merge-train-pressure.mts'

interface TrainHostRecord {
  readonly host: string
  readonly ssh: string
  readonly repo: string
}

type TrainHost =
  | { readonly kind: 'this_host'; readonly path: string; readonly record: TrainHostRecord }
  | { readonly kind: 'remote'; readonly path: string; readonly record: TrainHostRecord }
  | { readonly kind: 'missing'; readonly path: string }

type TrainCliRoute =
  | { readonly kind: 'local' }
  | { readonly kind: 'forwarded'; readonly code: number }

/** Runs `remoteCommand` on `dest` over ssh with stdio relayed; returns the remote exit code. */
type SshSpawner = (dest: string, remoteCommand: string) => number

function parseRecord(path: string): TrainHostRecord {
  const bad = (why: string): Error =>
    new Error(
      `merge-train host record ${path} is malformed (${why}); expected {"host","ssh","repo"} non-empty strings`,
    )
  let data: unknown
  try {
    data = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw bad(err instanceof Error ? err.message : String(err))
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw bad('not a JSON object')
  const keys = Object.keys(data).sort()
  if (keys.join(',') !== [...RECORD_KEYS].sort().join(','))
    throw bad(`keys ${JSON.stringify(keys)}`)
  const rec = data as Record<string, unknown>
  for (const key of RECORD_KEYS) {
    const v = rec[key]
    if (typeof v !== 'string' || !v.trim() || v !== v.trim())
      throw bad(`${key} must be a trimmed non-empty string`)
  }
  const record = { host: String(rec.host), ssh: String(rec.ssh), repo: String(rec.repo) }
  if (record.ssh.startsWith('-')) throw bad('ssh must be a destination, not an option')
  return record
}

function resolveTrainHost(stateDir: string, hostname: string): TrainHost {
  const path = join(stateDir, RECORD_FILE)
  if (!existsSync(path)) return { kind: 'missing', path }
  const record = parseRecord(path)
  return record.host === hostname
    ? { kind: 'this_host', path, record }
    : { kind: 'remote', path, record }
}

function refusal(message: string, trainHost: string | null): Error {
  return Object.assign(new Error(message), { code: TRAIN_HOST_REFUSED, trainHost })
}

function missingRefusal(path: string): Error {
  return refusal(
    `merge-train: no train-host record at ${path}; refusing to touch this host's queue. Create it with ` +
      `{"host":"<train hostname>","ssh":"<ssh destination>","repo":"<repo dir on the train host>"}`,
    null,
  )
}

/**
 * In-process guard for queue callers that cannot forward (kovo-dispatch's createDagMergeTrain): returns only when this
 * host is the train host; otherwise throws the typed refusal (`code === TRAIN_HOST_REFUSED`, `trainHost`).
 */
export function assertTrainHostLocal(stateDir: string, hostname: string = osHostname()): void {
  const at = resolveTrainHost(stateDir, hostname)
  switch (at.kind) {
    case 'this_host':
      return
    case 'missing':
      throw missingRefusal(at.path)
    case 'remote':
      throw refusal(
        `merge-train: ${hostname} is not the merge-train host (${at.path} names ${at.record.host}); ` +
          `enqueue there: ssh ${at.record.ssh} 'cd ${at.record.repo} && node ${QUEUE_CLI} enqueue …'`,
        at.record.host,
      )
    default:
      return assertNever(at)
  }
}

function assertNever(x: never): never {
  throw new Error(`merge-train-host: unhandled ${JSON.stringify(x)}`)
}

/** POSIX single-quote one word for the remote shell. */
function shellQuote(word: string): string {
  return `'${word.replaceAll("'", `'\\''`)}'`
}

/** Real ssh, stdio relayed. A spawn failure or a signal death throws (never mistaken for a remote verdict). */
function spawnSshRelay(dest: string, remoteCommand: string): number {
  const r = spawnSync('ssh', [dest, remoteCommand], { stdio: 'inherit' })
  if (r.error) throw new Error(`merge-train: ssh ${dest} failed to start: ${r.error.message}`)
  if (r.status === null) throw new Error(`merge-train: ssh ${dest} ended by signal ${r.signal}`)
  return r.status
}

interface TrainCliDeps {
  readonly hostname: string
  readonly spawnSsh: SshSpawner
  /** This invocation is itself a forward (FORWARDED_ENV set by the originating host). */
  readonly forwarded: boolean
  readonly stderr: (line: string) => void
}

/**
 * CLI guard for every train-state-reading / -mutating command of `cli` (merge-train-queue.mjs queue verbs,
 * merge-train-pressure.mts admit / release / status): `local` = run it here (this host is the train host);
 * `forwarded` = the exact `argv` of `cli` ran on the train host and `code` is its exit code. A missing record, or a
 * remote record on an already-forwarded invocation, throws the typed refusal.
 */
export function routeTrainCli(
  cli: TrainCli,
  argv: readonly string[],
  stateDir: string,
  deps: TrainCliDeps = {
    hostname: osHostname(),
    spawnSsh: spawnSshRelay,
    forwarded: Boolean(process.env[FORWARDED_ENV]),
    stderr: line => process.stderr.write(`${line}\n`),
  },
): TrainCliRoute {
  const at = resolveTrainHost(stateDir, deps.hostname)
  switch (at.kind) {
    case 'this_host':
      return { kind: 'local' }
    case 'missing':
      throw missingRefusal(at.path)
    case 'remote': {
      const { host, ssh, repo } = at.record
      if (deps.forwarded)
        throw refusal(
          `merge-train: forwarded to ${deps.hostname} but ${at.path} names ${host}; refusing a second hop`,
          host,
        )
      const command =
        `cd ${shellQuote(repo)} && ${FORWARDED_ENV}=${shellQuote(deps.hostname)} ` +
        `node ${cli} ${argv.map(shellQuote).join(' ')}`
      deps.stderr(`MERGE_TRAIN_FORWARDED host=${host}`)
      return { kind: 'forwarded', code: deps.spawnSsh(ssh, command) }
    }
    default:
      return assertNever(at)
  }
}
