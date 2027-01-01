/**
 * The old list of remote results to collect, `$KOVO_STATE_DIR/remote-stranded-bundles.jsonl`. A dispatcher from before
 * `out.json` (remote-job-result.mts) writes a `kept` row here after two failed downloads, and its bundle on the node does
 * not say where it belongs. So the rows are still read, and each gets a `resolved` row once its bundle is home or gone.
 * Nothing here writes a `kept` row any more: this file can go once no dispatcher of that time can still be running.
 * The list is append-only (a torn last row is counted and skipped, never fatal), so an old program can write at any time.
 */
import { appendFileSync, closeSync, fstatSync, openSync, readFileSync, readSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import { isErr } from '../../src/server/core/fx/result.ts'
import { shellQuote, SSH_KILL_GRACE_MS, sshConnectArgs } from './pool-remote-run.mts'
import { isRemoteTmp } from './pool-remote-script.mts'
import {
  bringHome,
  type BundleOnNode,
  type CollectIo,
  RUN_ID_RE,
  SHA_RE,
} from './remote-job-result.mts'

export const STRANDED_BUNDLE_LEDGER = 'remote-stranded-bundles.jsonl'

/** A finished remote result left on `host` at `<remoteTmp>/out.bundle` (ref `refs/kovo-out/<runId>`). */
export type StrandedBundle = BundleOnNode & {
  readonly kind: 'kept'
  readonly host: string
  readonly repoDir: string
  readonly at: string
}

type Resolution = {
  readonly kind: 'resolved'
  readonly runId: string
  readonly outcome: 'fetched' | 'parked' | 'gone'
  readonly ref: string | null
  readonly at: string
}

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

function resolve(env: NodeJS.ProcessEnv, row: Omit<Resolution, 'kind' | 'at'>): void {
  const file = strandedLedgerPath(env)
  const text = JSON.stringify({ kind: 'resolved', ...row, at: new Date().toISOString() })
  // A torn last row must not swallow this one: start on a fresh line (the torn row stays unreadable, never fatal).
  appendFileSync(file, `${endsTorn(file) ? '\n' : ''}${text}\n`)
}

function isKept(v: Record<string, unknown>): v is StrandedBundle {
  const str = (k: string) => typeof v[k] === 'string'
  return (
    v.kind === 'kept' &&
    ['host', 'branch', 'repoDir', 'at'].every(str) &&
    RUN_ID_RE.test(String(v.runId)) &&
    SHA_RE.test(String(v.sha)) &&
    isRemoteTmp(String(v.remoteTmp))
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

/**
 * Collect every pending stranded bundle of `io.host` for `io.repoDir` (call once the host answered).
 * Returns the number of rows resolved; a row whose copy or fetch fails stays pending for the next visit.
 */
export async function recoverStrandedBundles(io: CollectIo): Promise<number> {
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
    resolve(io.env, { runId: row.runId, ...outcome })
    resolved++
  }
  return resolved
}

type RecoverOutcome =
  | 'transport'
  | 'retry'
  | { readonly outcome: Resolution['outcome']; readonly ref: string | null }

async function recoverOne(io: CollectIo, row: StrandedBundle): Promise<RecoverOutcome> {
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
  const home = await bringHome(io, row)
  return isErr(home) ? 'retry' : home.value
}
