/**
 * Stranded remote results (pool-scheduler `runRemoteJob`, REMOTE_BUNDLE_KEPT, exit 76 `stranded`).
 *
 * A remote job that finished and bundled its commits (`<remoteTmp>/out.bundle`, the ONLY copy: the remote trap
 * already deleted its refs) but whose pull-back failed twice (the node dropped off mid-scp, a power cut) used to be
 * reported once on stderr and then forgotten: the bundle sat on the node until someone noticed. Now:
 *   - `recordStrandedBundle` appends a `kept` row to `$KOVO_STATE_DIR/remote-stranded-bundles.jsonl`;
 *   - the next time that host answers a remote preflight (the node is back online), `recoverStrandedBundles` checks
 *     the bundle still exists, copies it here, fetches it fast-forward only into `refs/heads/<branch>` (never moving
 *     a branch that went elsewhere meanwhile) or else parks it at `refs/kovo-stranded/<runId>`, removes the remote
 *     dir, and appends a `resolved` row.
 * The ledger is append-only (O_APPEND rows; a torn last row is counted and skipped, never fatal), so concurrent
 * dispatchers never rewrite each other's rows; a recovery racing another one is idempotent (the second finds the
 * bundle gone and resolves it `gone`).
 */
import {
  appendFileSync,
  closeSync,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  rmSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import {
  removeRemoteTmp,
  shellQuote,
  SSH_KILL_GRACE_MS,
  sshConnectArgs,
  type ExecCmd,
} from './pool-remote-run.mts'
import { TRANSIENT_FETCH_GIT_CONFIG, transientBundleFetchArgv } from './remote-bundle-fetch.mts'

export const STRANDED_BUNDLE_LEDGER = 'remote-stranded-bundles.jsonl'

/** A finished remote result left on `host` at `<remoteTmp>/out.bundle` (ref `refs/kovo-out/<runId>`). */
export type StrandedBundle = {
  readonly kind: 'kept'
  readonly runId: string
  readonly host: string
  readonly remoteTmp: string
  readonly branch: string
  readonly repoDir: string
  readonly sha: string
  readonly at: string
}

type Resolution = {
  readonly kind: 'resolved'
  readonly runId: string
  readonly outcome: 'fetched' | 'parked' | 'gone'
  readonly ref: string | null
  readonly at: string
}

const RUN_ID_RE = /^[A-Za-z0-9._-]+$/
const SHA_RE = /^[0-9a-f]{40}$/
const ABS_PATH_RE = /^\/[A-Za-z0-9._/@+-]+$/

export function strandedLedgerPath(env: NodeJS.ProcessEnv): string {
  return join(resolveKovoStateDir(env), STRANDED_BUNDLE_LEDGER)
}

/** True when `file` is non-empty and its last byte is not a newline (a torn append a power cut left behind). */
function endsTorn(file: string): boolean {
  let fd: number
  try {
    fd = openSync(file, 'r')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw err
  }
  try {
    const { size } = fstatSync(fd)
    if (size === 0) return false
    const last = Buffer.alloc(1)
    readSync(fd, last, 0, 1, size - 1)
    return last[0] !== 0x0a
  } finally {
    closeSync(fd)
  }
}

function append(env: NodeJS.ProcessEnv, row: StrandedBundle | Resolution): void {
  const file = strandedLedgerPath(env)
  mkdirSync(dirname(file), { recursive: true })
  // A torn last row must not swallow this one: start on a fresh line (the torn row stays unreadable, never fatal).
  appendFileSync(file, `${endsTorn(file) ? '\n' : ''}${JSON.stringify(row)}\n`)
}

/** Record a REMOTE_BUNDLE_KEPT result for recovery when `host` is next reachable. */
export function recordStrandedBundle(
  env: NodeJS.ProcessEnv,
  row: Omit<StrandedBundle, 'kind' | 'at'>,
): void {
  append(env, { kind: 'kept', ...row, at: new Date().toISOString() })
}

function isKept(v: Record<string, unknown>): v is StrandedBundle {
  const str = (k: string) => typeof v[k] === 'string'
  return (
    v.kind === 'kept' &&
    ['host', 'branch', 'repoDir', 'at'].every(str) &&
    RUN_ID_RE.test(String(v.runId)) &&
    SHA_RE.test(String(v.sha)) &&
    ABS_PATH_RE.test(String(v.remoteTmp)) &&
    !String(v.remoteTmp).split('/').includes('..')
  )
}

/** Unresolved `kept` rows (in ledger order) plus the count of unreadable rows (a torn append, a foreign line). */
export function pendingStrandedBundles(env: NodeJS.ProcessEnv): {
  readonly pending: StrandedBundle[]
  readonly unreadable: number
} {
  let text: string
  try {
    text = readFileSync(strandedLedgerPath(env), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { pending: [], unreadable: 0 }
    throw err
  }
  const kept = new Map<string, StrandedBundle>()
  let unreadable = 0
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    let row: Record<string, unknown>
    try {
      row = JSON.parse(line) as Record<string, unknown>
    } catch {
      unreadable++ // a torn last append: counted and reported by the caller
      continue
    }
    if (isKept(row)) kept.set(row.runId, row)
    else if (row?.kind === 'resolved' && typeof row.runId === 'string') kept.delete(row.runId)
    else unreadable++
  }
  return { pending: [...kept.values()], unreadable }
}

export type StrandedRecoveryIo = {
  readonly host: string
  readonly repoDir: string
  readonly localTmp: string
  readonly sshTimeoutMs: number
  readonly sshBin: string
  readonly scpBin: string
  readonly execCmd: ExecCmd
  readonly env: NodeJS.ProcessEnv
  readonly say: (line: string) => void
}

/**
 * Collect every pending stranded bundle of `io.host` for `io.repoDir` (call right after a successful preflight).
 * Returns the number of rows resolved; a row whose copy or fetch fails stays pending for the next visit.
 */
export async function recoverStrandedBundles(io: StrandedRecoveryIo): Promise<number> {
  const { pending, unreadable } = pendingStrandedBundles(io.env)
  if (unreadable) {
    io.say(
      `[pool-scheduler] stranded-bundle ledger: ${unreadable} unreadable row(s) skipped (${strandedLedgerPath(io.env)})`,
    )
  }
  let resolved = 0
  for (const row of pending) {
    if (row.host !== io.host || row.repoDir !== io.repoDir) continue
    const outcome = await recoverOne(io, row)
    if (outcome === 'transport') break // the node stopped answering: leave the rest for its next visit
    if (outcome === 'retry') continue
    append(io.env, { kind: 'resolved', runId: row.runId, ...outcome, at: new Date().toISOString() })
    resolved++
  }
  return resolved
}

type RecoverOutcome =
  | 'transport'
  | 'retry'
  | { readonly outcome: Resolution['outcome']; readonly ref: string | null }

async function recoverOne(io: StrandedRecoveryIo, row: StrandedBundle): Promise<RecoverOutcome> {
  const remoteBundle = `${row.remoteTmp}/out.bundle`
  const tag = `host=${io.host} run=${row.runId} branch=${row.branch} sha=${row.sha.slice(0, 8)}`
  const sshOpts = { env: io.env, timeoutMs: io.sshTimeoutMs + SSH_KILL_GRACE_MS }
  const probe = await io.execCmd(
    io.sshBin,
    [...sshConnectArgs(io.sshTimeoutMs), '--', io.host, `test -f ${shellQuote(remoteBundle)}`],
    sshOpts,
  )
  if (probe.code === 1) {
    io.say(
      `[pool-scheduler] REMOTE_BUNDLE_GONE ${tag} (${io.host}:${remoteBundle} no longer exists)`,
    )
    return { outcome: 'gone', ref: null }
  }
  if (probe.code !== 0) {
    io.say(
      `[pool-scheduler] stranded bundle check failed ${tag}: ${probe.stderr || probe.error || `exit ${probe.code}`}`,
    )
    return 'transport'
  }
  const local = join(io.localTmp, `stranded-${row.runId}.bundle`)
  try {
    const connectSec = String(Math.max(1, Math.ceil(io.sshTimeoutMs / 1000)))
    const scpArgs = ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--']
    const scp = await io.execCmd(io.scpBin, [...scpArgs, `${io.host}:${remoteBundle}`, local], {
      env: io.env,
    })
    if (scp.code !== 0) {
      io.say(`[pool-scheduler] stranded bundle copy failed ${tag}: ${scp.stderr || scp.error}`)
      return 'retry'
    }
    const outRef = `refs/kovo-out/${row.runId}`
    // No `--force` / `+`: the branch only fast-forwards (a branch that moved elsewhere meanwhile is never rewound).
    const ffArgs = [
      '-C',
      io.repoDir,
      ...TRANSIENT_FETCH_GIT_CONFIG,
      'fetch',
      '--quiet',
      '--no-tags',
    ]
    const branchRef = `refs/heads/${row.branch}`
    const ff = await io.execCmd('git', [...ffArgs, local, `${outRef}:${branchRef}`], {
      env: io.env,
    })
    let result: { outcome: 'fetched' | 'parked'; ref: string }
    if (ff.code === 0) result = { outcome: 'fetched', ref: branchRef }
    else {
      const parkRef = `refs/kovo-stranded/${row.runId}`
      const park = await io.execCmd(
        'git',
        transientBundleFetchArgv(io.repoDir, local, [`+${outRef}:${parkRef}`]),
        {
          env: io.env,
        },
      )
      if (park.code !== 0) {
        io.say(`[pool-scheduler] stranded bundle fetch failed ${tag}: ${park.stderr || park.error}`)
        return 'retry'
      }
      io.say(
        `[pool-scheduler] stranded bundle ${tag}: ${branchRef} not fast-forwardable (${ff.stderr.trim()})`,
      )
      result = { outcome: 'parked', ref: parkRef }
    }
    const rm = await removeRemoteTmp({ ...io, remoteTmp: row.remoteTmp })
    const kept = rm.code === 0 ? '' : ` (remote dir not removed: ${rm.stderr || rm.error})`
    io.say(
      `[pool-scheduler] REMOTE_BUNDLE_RECOVERED ${tag} outcome=${result.outcome} ref=${result.ref}${kept}`,
    )
    return result
  } finally {
    rmSync(local, { force: true })
  }
}
