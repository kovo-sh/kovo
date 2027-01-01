/**
 * Canonical Kovo filesystem layout resolver (PATH-UNIFY wave 1).
 *
 * One pure function — `resolveKovoPaths(env, host)` — owns every host directory Kovo reads or writes:
 * persistent data (sqlite, artifacts), credentials, durable state (kill switch, bootstrap URL, lab
 * crash records, ledgers), and disposable cache / scratch. Callers never hand-join `'credentials'`,
 * `~/.config/kovo`, `os.tmpdir()`, or `.kovo`; they read the resolved layout.
 *
 * Two named profiles pick the defaults (each directory is still overridden by its own env key):
 *   - `product`  (default): XDG — `$XDG_DATA_HOME/kovo`, `$XDG_STATE_HOME/kovo`, `$XDG_CACHE_HOME/kovo`.
 *     A legacy `./.kovo` data dir is kept (never silently abandoned) only when it already holds a
 *     store (`kovo.sqlite`), and the resolver returns a one-line migration notice for the operator.
 *   - `operator`: `~/guardian-data` data dir and `~/.config/kovo` state dir (the fleet convention).
 *
 * Pure with respect to env: the env snapshot is injected; host probes (`home`, `cwd`, `exists`) are
 * injectable for tests and default to the live process. Lives under `core/config/` (G5-exempt).
 */
import { createHash } from 'node:crypto'
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join, resolve } from 'node:path'

/** Env keys this resolver owns (registered in `KOVO_CONFIG_KEYS` by `schema.ts`). */
export const KOVO_PATH_ENV_KEYS = Object.freeze({
  pathProfile: 'KOVO_PATH_PROFILE',
  dataDir: 'KOVO_DATA_DIR',
  stateDir: 'KOVO_STATE_DIR',
  cacheDir: 'KOVO_CACHE_DIR',
  tmpDir: 'KOVO_TMPDIR',
  labStateDir: 'KOVO_LAB_STATE_DIR',
} as const)

export type KovoPathProfile = 'product' | 'operator'

export interface KovoPaths {
  readonly profile: KovoPathProfile
  /** Persistent store root (sqlite, artifacts, OOB relay). Absolute. */
  readonly dataDir: string
  /** Owner-only credential files for `dataDir` (always `kovoCredentialsDir(dataDir)`). */
  readonly credentialsDir: string
  /** Durable non-data host state (kill switch, bootstrap URL, ledgers). Absolute. */
  readonly stateDir: string
  /** Disposable, rebuildable caches. Absolute. */
  readonly cacheDir: string
  /** Disk-backed scratch (never the `/tmp` tmpfs by default). Absolute. */
  readonly tmpDir: string
  /** Lab crash-recovery records: durable, owner-only, never under scratch. Absolute. */
  readonly labStateDir: string
  /** Operator-facing notice when a legacy `./.kovo` store is still in use, else `null`. */
  readonly legacyDataDirNotice: string | null
}

export interface KovoPathHost {
  readonly home: () => string
  readonly cwd: () => string
  readonly exists: (path: string) => boolean
}

type PathEnv = Readonly<Record<string, string | undefined>>

const LIVE_HOST: KovoPathHost = Object.freeze({
  home: homedir,
  cwd: () => process.cwd(),
  exists: existsSync,
})

/** Store file whose presence marks `./.kovo` as a real legacy data dir (not just repo scratch). */
const LEGACY_STORE_MARKER = 'kovo.sqlite'
const LEGACY_DATA_DIR = '.kovo'

/** The single derivation of the credential directory for a data dir; every credential caller uses it. */
export function kovoCredentialsDir(dataDir: string): string {
  return join(dataDir, 'credentials')
}

/**
 * Where the server of a data dir keeps its kill switch and its start link. It makes this folder before it opens the database, and a file
 * comes or goes in it only once the server listens.
 */
export function kovoServeStateDir(stateDir: string, dataDir: string): string {
  const key = createHash('sha256').update(resolve(dataDir)).digest('hex')
  return join(stateDir, 'serve', key)
}

function envValue(env: PathEnv, key: string): string | null {
  const raw = env[key]?.trim()
  return raw ? raw : null
}

/** Fail fast on an unknown profile: a typo must never silently pick a different data dir. */
export function parseKovoPathProfile(raw: string | undefined): KovoPathProfile {
  const value = raw?.trim() ?? ''
  if (value === '' || value === 'product') return 'product'
  if (value === 'operator') return 'operator'
  throw new Error(
    `${KOVO_PATH_ENV_KEYS.pathProfile} must be "product" or "operator" (got ${JSON.stringify(value)}).`,
  )
}

function xdgDir(env: PathEnv, key: string, home: string, fallback: readonly string[]): string {
  const configured = envValue(env, key)
  // XDG Base Directory spec: relative values are invalid and must be ignored.
  return configured && isAbsolute(configured) ? configured : join(home, ...fallback)
}

function resolveDataDir(
  env: PathEnv,
  profile: KovoPathProfile,
  host: KovoPathHost,
): { dir: string; notice: string | null } {
  const explicit = envValue(env, KOVO_PATH_ENV_KEYS.dataDir)
  if (explicit) return { dir: resolve(host.cwd(), explicit), notice: null }
  if (profile === 'operator') return { dir: join(host.home(), 'guardian-data'), notice: null }
  const xdgData = join(xdgDir(env, 'XDG_DATA_HOME', host.home(), ['.local', 'share']), 'kovo')
  const legacy = resolve(host.cwd(), LEGACY_DATA_DIR)
  if (host.exists(join(legacy, LEGACY_STORE_MARKER))) {
    const notice =
      `Using legacy data dir ${legacy}; move it to ${xdgData} or set ` +
      `${KOVO_PATH_ENV_KEYS.dataDir}=${legacy} to keep it explicitly.`
    return { dir: legacy, notice }
  }
  return { dir: xdgData, notice: null }
}

/**
 * Data dir only (hot path for `buildSafetyConfig`): touches just the profile / data / XDG-data keys,
 * so an invalid state / cache override can never break every safety-config read.
 */
export function resolveKovoDataDir(env: PathEnv, host: KovoPathHost = LIVE_HOST): string {
  return resolveDataDir(env, parseKovoPathProfile(env[KOVO_PATH_ENV_KEYS.pathProfile]), host).dir
}

/** Absolute env override; relative overrides fail fast (they would silently follow the cwd). */
function absoluteOverride(env: PathEnv, key: string): string | null {
  const value = envValue(env, key)
  if (value === null) return null
  if (!isAbsolute(value))
    throw new Error(`${key} must be an absolute path (got ${JSON.stringify(value)}).`)
  return value
}

/** Pure: env snapshot (+ host probes) → the full, absolute Kovo directory layout. */
export function resolveKovoPaths(env: PathEnv, host: KovoPathHost = LIVE_HOST): KovoPaths {
  const profile = parseKovoPathProfile(env[KOVO_PATH_ENV_KEYS.pathProfile])
  const home = host.home()
  const data = resolveDataDir(env, profile, host)
  const stateDir =
    absoluteOverride(env, KOVO_PATH_ENV_KEYS.stateDir) ??
    (profile === 'operator'
      ? join(home, '.config', 'kovo')
      : join(xdgDir(env, 'XDG_STATE_HOME', home, ['.local', 'state']), 'kovo'))
  const cacheDir =
    absoluteOverride(env, KOVO_PATH_ENV_KEYS.cacheDir) ??
    join(xdgDir(env, 'XDG_CACHE_HOME', home, ['.cache']), 'kovo')
  return Object.freeze({
    profile,
    dataDir: data.dir,
    credentialsDir: kovoCredentialsDir(data.dir),
    stateDir,
    cacheDir,
    tmpDir: absoluteOverride(env, KOVO_PATH_ENV_KEYS.tmpDir) ?? join(cacheDir, 'tmp'),
    labStateDir:
      absoluteOverride(env, KOVO_PATH_ENV_KEYS.labStateDir) ?? join(stateDir, 'lab-state'),
    legacyDataDirNotice: data.notice,
  })
}
