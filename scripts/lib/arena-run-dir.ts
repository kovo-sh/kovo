/**
 * Per-race run dir + zero-lock LLM profile pool for `scripts/arena-race.ts`.
 *
 *   - `--run-dir <dir>` (default `~/.cache/kovo/arena/<runId>`) owns everything the race writes besides `--out`:
 *     `KOVO_CONTAINER_SCRATCH_DIR` is pinned to `<runDir>/scratch` so worker / verify-RPC scratch never lands in a
 *     shared data dir.
 *   - The source data dir (`--data-dir`, else `KOVO_DATA_DIR`, else `~/guardian-data`) is snapshotted ONCE at startup
 *     through the lock-free `snapshotDataDir` (a live server may hold its `process-lock.sqlite`); the profile pool is
 *     resolved from that snapshot by a `{ autoRecover: false }` Store and the snapshot is removed immediately. Every
 *     cell then receives the preloaded `llmPool`, so no cell ever opens a `Store` on the source data dir.
 */
import { existsSync, mkdirSync, rmdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import {
  privateModelProfiles,
  selectProfilePool,
} from '../../src/server/runtime/llm/model-settings.ts'
import { Store } from '../../src/server/store.ts'
import { snapshotDataDir } from './data-dir-snapshot.mts'

/** One enabled profile of the race's startup pool (secret-free: cells re-resolve credentials from their own Store). */
export interface ArenaProfileRef {
  readonly name: string
  readonly endpoint: string
  readonly model: string
}

export interface ArenaRunDir {
  readonly runDir: string
  /** `<runDir>/scratch`, exported as `KOVO_CONTAINER_SCRATCH_DIR` for the race. */
  readonly scratchDir: string
  /** Enabled, healthy, credentialed profiles (priority order) from the startup snapshot; empty = no LLM port. */
  readonly llmPool: readonly ArenaProfileRef[]
}

/** Sortable, path-safe race id: `arena-<UTC yyyymmddThhmmss>-<pid>`. */
function newArenaRunId(nowMs: number, pid: number): string {
  const stamp = new Date(nowMs)
    .toISOString()
    .replace(/[-:]/g, '')
    .replace(/\.\d+Z$/, '')
  return `arena-${stamp}-${pid}`
}

/** Source data dir of an LLM race: explicit `--data-dir`, else `KOVO_DATA_DIR`, else an existing `~/guardian-data`. */
export function resolveArenaSourceDataDir(
  opts: { readonly noLlm: boolean; readonly dataDir: string | null },
  env: NodeJS.ProcessEnv,
): string | null {
  if (opts.noLlm) return null
  if (opts.dataDir) return resolve(opts.dataDir)
  // Keep `node --test` hermetic unless `--data-dir` is explicitly passed.
  if (env.NODE_TEST_CONTEXT) return null
  const envDir = env.KOVO_DATA_DIR?.trim()
  if (envDir) return resolve(envDir)
  const defaultDir = join(homedir(), 'guardian-data')
  return existsSync(join(defaultDir, 'kovo.sqlite')) ? defaultDir : null
}

/** Remove `dir` only when it is empty (a run that wrote nothing leaves no trace); other failures are reported. */
function removeIfEmpty(dir: string): void {
  try {
    rmdirSync(dir)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code !== 'ENOTEMPTY' && code !== 'EEXIST' && code !== 'ENOENT')
      console.error(`[arena-race] run-dir prune failed for ${dir} (${code ?? String(err)})`)
  }
}

/**
 * Create the race run dir, pin `KOVO_CONTAINER_SCRATCH_DIR`, and load the profile pool from ONE snapshot of
 * `sourceDataDir` (removed before returning; never the source's process lock). At process exit the scratch dir and
 * the run dir are pruned when (and only when) the race left them empty.
 */
export function prepareArenaRunDir(input: {
  readonly runDir: string | null
  readonly sourceDataDir: string | null
  readonly profileFilter: string
  readonly env: NodeJS.ProcessEnv
}): ArenaRunDir {
  const runDir = resolve(
    input.runDir ??
      join(homedir(), '.cache', 'kovo', 'arena', newArenaRunId(Date.now(), process.pid)),
  )
  const scratchDir = join(runDir, 'scratch')
  mkdirSync(scratchDir, { recursive: true, mode: 0o700 })
  input.env.KOVO_CONTAINER_SCRATCH_DIR = scratchDir
  process.once('exit', () => {
    removeIfEmpty(scratchDir)
    removeIfEmpty(runDir)
  })
  if (input.sourceDataDir === null) return { runDir, scratchDir, llmPool: [] }
  const snapshot = snapshotDataDir(input.sourceDataDir, runDir, 'data-snapshot-')
  try {
    return {
      runDir,
      scratchDir,
      llmPool: resolveArenaProfilePool(snapshot.dir, input.profileFilter),
    }
  } finally {
    snapshot.cleanup()
  }
}

/**
 * Ordered enabled, healthy, credentialed profile pool of `dataDir` (empty when it holds no `kovo.sqlite`). The lookup
 * never runs startup run recovery (`autoRecover: false`): it must not fail or reclaim another process's runs.
 */
export function resolveArenaProfilePool(
  dataDir: string,
  profileFilter?: string | null,
): ArenaProfileRef[] {
  const resolvedDir = resolve(dataDir)
  if (!existsSync(join(resolvedDir, 'kovo.sqlite'))) return []
  const store = new Store(resolvedDir, { autoRecover: false })
  try {
    return selectProfilePool(privateModelProfiles(store), profileFilter).map(p => ({
      name: p.name,
      endpoint: p.endpoint.replace(/\/+$/, ''),
      model: p.model,
    }))
  } finally {
    store.close()
  }
}
