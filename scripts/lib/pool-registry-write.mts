/**
 * The one writer of compute-pool.json (QA bug-hunt 5a514ee13): every rewrite of the registry file is a locked
 * read-modify-write through `updatePoolRegistry`, so pool-join's upsert (pool-join.sh `REGISTER_JS`) and the
 * standby-worker reconcile timer's `writeNodeLifecycle` never lose each other's update.
 *
 * Under `<path>.lock` (file-lock.mts `withFileLockSync`): re-read the file, apply the caller's change to the text read
 * under the lock, validate the result with the one registry parser (`loadPoolConfig`), then write a temp file, fsync it,
 * and rename it over the registry (the file mode is kept; a new file is 0600). Waiting has no deadline: the lock is held
 * across a few synchronous fs calls, a dead holder is reclaimed at once, and a live holder older than the shared install
 * lock's staleness (`NPM_INSTALL_LOCK_STALE_MIN`, acquireInstallLock's steal age) is stolen.
 */
import {
  closeSync,
  fchmodSync,
  fsyncSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeSync,
} from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { withFileLockSync } from './file-lock.mts'
import {
  PoolConfigError,
  loadPoolConfig,
  nodeLifecycle,
  poolConfigPath,
  readPoolSpec,
  type NodeLifecycle,
} from './pool-registry.mts'
import { NPM_INSTALL_LOCK_STALE_MIN } from './pool-sync-deps.mts'

/** kovo-cap: physical: poll period while a peer holds a state-file lock (held across a few fs calls only). */
const STATE_FILE_LOCK_POLL_MS = 5

/**
 * The shared locked state-file write (`<path>.lock`, file-lock.mts): no wait deadline, a dead holder reclaimed at once,
 * a live holder older than the install lock's steal age stolen. Every pool/gate state file rewritten in place by more
 * than one process (compute-pool.json, gate-worker-health.jsonl's compaction) writes under it.
 */
export function withStateFileLockSync<T>(path: string, label: string, fn: () => T): T {
  return withFileLockSync(path, fn, {
    staleMs: NPM_INSTALL_LOCK_STALE_MIN * 60_000,
    timeoutMs: Number.POSITIVE_INFINITY,
    retryMs: STATE_FILE_LOCK_POLL_MS,
    label,
    busyCode: 'ESTATEFILEBUSY',
  })
}

/** A caller's change to the registry text read under the lock (`null` = no file yet). */
export type PoolRegistryEdit<T> =
  | { readonly kind: 'write'; readonly text: string; readonly result: T }
  | { readonly kind: 'keep'; readonly result: T }

/** compute-pool.json's text, or null when the file does not exist (any other I/O error surfaces). */
export function readPoolRegistryText(path: string): string | null {
  try {
    return readFileSync(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null
    throw err
  }
}

/** Locked read-modify-write of the registry at `path`: `edit` sees the current text; a `write` result is validated first. */
export function updatePoolRegistry<T>(
  path: string,
  edit: (text: string | null) => PoolRegistryEdit<T>,
): T {
  return withStateFileLockSync(
    path,
    'pool-registry',
    () => {
      const text = readPoolRegistryText(path)
      const change = edit(text)
      if (change.kind === 'keep') return change.result
      loadPoolConfig({
        env: {},
        exists: () => true,
        readFile: () => change.text,
        warn: () => {},
        includeDisabled: true,
        includeBrokerNodes: true,
      })
      const mode = text === null ? 0o600 : statSync(path).mode & 0o777
      const tmp = join(dirname(path), `.${basename(path)}.${process.pid}.tmp`)
      try {
        const fd = openSync(tmp, 'wx', mode)
        try {
          fchmodSync(fd, mode) // the open mode is umask-filtered; the registry keeps its exact mode
          writeSync(fd, change.text)
          fsyncSync(fd)
        } finally {
          closeSync(fd)
        }
        renameSync(tmp, path)
      } finally {
        rmSync(tmp, { force: true })
      }
      return change.result
    },
  )
}

/**
 * Persist node `name`'s lifecycle `state` in compute-pool.json (through `updatePoolRegistry`). KOVO_COMPUTE_POOL is an
 * env literal nothing can write, so a transition then fails closed. Returns the previous lifecycle.
 */
export function writeNodeLifecycle(
  name: string,
  state: NodeLifecycle,
  env: Record<string, string | undefined> = process.env,
): NodeLifecycle {
  if (env.KOVO_COMPUTE_POOL?.trim())
    throw new PoolConfigError(
      'KOVO_COMPUTE_POOL is set: lifecycle transitions need compute-pool.json',
    )
  const path = poolConfigPath(env)
  return updatePoolRegistry(path, text => {
    if (text === null) throw new PoolConfigError(`${path}: no registry file`)
    const spec = readPoolSpec(text, path)
    if (spec.form === 'list')
      throw new PoolConfigError(`${path}: lifecycle transitions need the JSON registry form`)
    const prev = loadPoolConfig({
      env: {},
      exists: () => true,
      readFile: () => text,
      warn: () => {},
      includeDisabled: true,
      includeBrokerNodes: true,
    }).find(n => n.name === name)
    if (!prev) throw new PoolConfigError(`${path}: no node "${name}"`)
    const nodes = spec.list.map(e => {
      if (typeof e === 'string') return e.trim() === name ? { name, state } : e
      return (e as { name?: unknown }).name === name ? { ...(e as object), state } : e
    })
    const next = `${JSON.stringify(spec.form === 'array' ? nodes : { ...spec.top, nodes }, null, 2)}\n`
    return { kind: 'write', text: next, result: nodeLifecycle(prev) }
  })
}
