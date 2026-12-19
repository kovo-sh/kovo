/**
 * Host-local live fast-test timing overlay: the self-maintaining layer above the checked-in seed.
 *
 * Every completed fast-test run (full, `--shard k/N`, or scoped) folds its passing, non-timed-out per-file samples
 * into `$XDG_CACHE_HOME/kovo/fast-test-timings-live.json` (default `~/.cache/kovo/`; `KOVO_FAST_TEST_TIMINGS=<path>`
 * relocates it, `0` / `off` disables it) as an exponential moving average, and drops every entry whose test file no
 * longer exists. Readers (run-fast-tests.sh LPT order, preflight-test-select.ts, gate-shard-balance.mts placement)
 * layer it over the seed, so fresh durations win without a commit and deleted tests never weigh a median.
 * Timings only steer scheduling and placement, never which files run or a verdict.
 *
 * Schema `{ version: 1, files: { <test>: ms }, cpuMs: { <test>: ms } }` (keys sorted); the write is atomic
 * (same-directory temp file + rename). Concurrent writers serialize in run-fast-tests.sh (one-slot lock).
 */
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'

/** The checked-in timing seed (repo-relative): fast-test-timings-refresh.mts is its one writer. */
export const TIMINGS_SEED_REL = 'scripts/fast-test-timings.json'
export const LIVE_TIMINGS_FILE = 'fast-test-timings-live.json'
/** EMA weight of the newest sample: one contended run moves an entry by 30%, so drift heals within ~5 runs. */
export const LIVE_TIMINGS_EMA_ALPHA = 0.3

export type LiveTimingsLocation =
  | { readonly kind: 'enabled'; readonly path: string }
  | { readonly kind: 'disabled' }

export interface LiveTimings {
  readonly files: Map<string, number>
  readonly cpuMs: Map<string, number>
}

/** One finished file of a fast-test run; `cpuMs` is null when the runner could not measure it. */
export interface LiveTimingSample {
  readonly file: string
  readonly ms: number
  readonly cpuMs: number | null
}

/** Where this host's overlay lives (`KOVO_FAST_TEST_TIMINGS` override; `0` / `off` = disabled). */
export function liveTimingsLocation(
  env: Readonly<Record<string, string | undefined>>,
): LiveTimingsLocation {
  const override = env.KOVO_FAST_TEST_TIMINGS?.trim()
  if (override === '0' || override === 'off') return { kind: 'disabled' }
  if (override) return { kind: 'enabled', path: override }
  const cacheHome = env.XDG_CACHE_HOME?.trim() || join(env.HOME?.trim() || homedir(), '.cache')
  return { kind: 'enabled', path: join(cacheHome, 'kovo', LIVE_TIMINGS_FILE) }
}

function msMap(values: unknown): Map<string, number> {
  if (!values || typeof values !== 'object') return new Map()
  return new Map(
    Object.entries(values).filter(
      (e): e is [string, number] => typeof e[1] === 'number' && Number.isFinite(e[1]) && e[1] >= 0,
    ),
  )
}

/** The overlay at `path`; missing = empty, unreadable = empty plus a stderr warning (scheduling only, never fatal). */
export function readLiveTimings(path: string): LiveTimings {
  if (!existsSync(path)) return { files: new Map(), cpuMs: new Map() }
  try {
    const raw = JSON.parse(readFileSync(path, 'utf8')) as {
      files?: unknown
      cpuMs?: unknown
    } | null
    return { files: msMap(raw?.files), cpuMs: msMap(raw?.cpuMs) }
  } catch (err) {
    process.stderr.write(
      `fast-test-timings-live: ignoring unreadable ${path} (${(err as Error).message})\n`,
    )
    return { files: new Map(), cpuMs: new Map() }
  }
}

/** EMA step: the first sample seeds the entry, later samples move it by LIVE_TIMINGS_EMA_ALPHA (whole ms). */
export function emaMs(prev: number | undefined, sample: number): number {
  return Math.round(prev === undefined ? sample : prev + LIVE_TIMINGS_EMA_ALPHA * (sample - prev))
}

/**
 * Fold `samples` into `prev` (EMA per file; a sample without CPU time drops the file's stale CPU entry) and drop
 * every entry whose test file `fileExists` reports gone. Pure: returns new maps.
 */
export function mergeLiveTimings(
  prev: LiveTimings,
  samples: readonly LiveTimingSample[],
  fileExists: (file: string) => boolean,
): LiveTimings {
  const files = new Map(prev.files)
  const cpuMs = new Map(prev.cpuMs)
  for (const s of samples) {
    if (!Number.isFinite(s.ms) || s.ms < 0) continue
    files.set(s.file, emaMs(files.get(s.file), s.ms))
    if (s.cpuMs !== null && Number.isFinite(s.cpuMs) && s.cpuMs >= 0)
      cpuMs.set(s.file, emaMs(cpuMs.get(s.file), s.cpuMs))
    else cpuMs.delete(s.file)
  }
  for (const file of [...files.keys(), ...cpuMs.keys()]) {
    if (fileExists(file)) continue
    files.delete(file)
    cpuMs.delete(file)
  }
  return { files, cpuMs }
}

const sortedRecord = (m: ReadonlyMap<string, number>): Record<string, number> =>
  Object.fromEntries([...m].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))

/** Atomically publish the overlay (same-directory temp file + rename). */
export function writeLiveTimingsAtomic(path: string, timings: LiveTimings): void {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.tmp.${process.pid}`
  const body = {
    version: 1,
    files: sortedRecord(timings.files),
    cpuMs: sortedRecord(timings.cpuMs),
  }
  try {
    writeFileSync(tmp, `${JSON.stringify(body, null, 1)}\n`)
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}
