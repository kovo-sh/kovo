/**
 * `scripts/serve.ts` host-state layout (PATH-UNIFY wave 1), resolved through the canonical
 * `src/server/core/config/kovo-paths.ts` resolver.
 *
 * Durable serve state (the global kill-switch file and the owner-only `bootstrap-url`) lives under
 * `<stateDir>/serve/<sha256(dataDir)>/` instead of inside the data dir. Keying by the resolved data dir
 * keeps two servers on one host (e.g. parallel test servers sharing `$HOME`) from ever sharing a kill
 * switch or a bootstrap URL. An engaged kill switch from the legacy `<dataDir>/kill-switch.json` is
 * migrated (never silently dropped), and a stale legacy `<dataDir>/bootstrap-url` is removed.
 */
import { createHash } from 'node:crypto'
import {
  chmodSync,
  constants,
  copyFileSync,
  existsSync,
  mkdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import {
  kovoCredentialsDir,
  resolveKovoPaths,
  type KovoPaths,
} from '../../src/server/core/config/kovo-paths.ts'
import { consumeBootstrapSecret } from './serve-local-session.ts'

const KILL_SWITCH_FILE = 'kill-switch.json'
const BOOTSTRAP_URL_FILE = 'bootstrap-url'

export interface ServeStatePaths {
  readonly paths: KovoPaths
  /** Absolute data dir this server serves (the store / session / bootstrap-secret dir). */
  readonly dataDir: string
  /** Per-instance durable state dir: `<stateDir>/serve/<sha256(dataDir)>`. */
  readonly instanceStateDir: string
  readonly killSwitchFile: string
  readonly bootstrapUrlFile: string
}

/** Resolve the serve layout for `dataDir` (defaults to the resolver's data dir). */
export function resolveServeStatePaths(
  env: Readonly<Record<string, string | undefined>>,
  dataDir?: string,
): ServeStatePaths {
  const paths = resolveKovoPaths(env)
  const dir = resolve(dataDir ?? paths.dataDir)
  const instanceStateDir = join(
    paths.stateDir,
    'serve',
    createHash('sha256').update(dir).digest('hex'),
  )
  return Object.freeze({
    paths,
    dataDir: dir,
    instanceStateDir,
    killSwitchFile: join(instanceStateDir, KILL_SWITCH_FILE),
    bootstrapUrlFile: join(instanceStateDir, BOOTSTRAP_URL_FILE),
  })
}

/**
 * Create the owner-only instance state dir, migrate a legacy `<dataDir>/kill-switch.json` (an engaged
 * switch must survive the move), and drop a stale legacy `<dataDir>/bootstrap-url`.
 */
export function prepareServeState(serve: ServeStatePaths): void {
  mkdirSync(serve.instanceStateDir, { recursive: true, mode: 0o700 })
  chmodSync(serve.instanceStateDir, 0o700)
  const legacyKillSwitch = join(serve.dataDir, KILL_SWITCH_FILE)
  if (existsSync(legacyKillSwitch) && !existsSync(serve.killSwitchFile)) {
    // Copy + unlink (not rename): the data dir and state dir may sit on different mounts (EXDEV).
    copyFileSync(legacyKillSwitch, serve.killSwitchFile, constants.COPYFILE_EXCL)
    chmodSync(serve.killSwitchFile, 0o600)
    rmSync(legacyKillSwitch)
  }
  rmSync(join(serve.dataDir, BOOTSTRAP_URL_FILE), { force: true })
}

/** Write the one-time bootstrap URL owner-only (0600) for headless / UI automation. */
export function writeServeBootstrapUrl(serve: ServeStatePaths, url: string): void {
  writeFileSync(serve.bootstrapUrlFile, `${url}\n`, { mode: 0o600 })
  chmodSync(serve.bootstrapUrlFile, 0o600)
}

/** Consume the single-use bootstrap secret AND its state-dir `bootstrap-url` (L-44 hygiene). */
export function consumeServeBootstrap(serve: ServeStatePaths): void {
  consumeBootstrapSecret(serve.dataDir)
  rmSync(serve.bootstrapUrlFile, { force: true })
}

/** `serve.ts --print-paths`: the resolved layout as one JSON object (no secrets, no file contents). */
export function formatServePaths(serve: ServeStatePaths): string {
  const { paths } = serve
  return JSON.stringify({
    profile: paths.profile,
    dataDir: serve.dataDir,
    credentialsDir: kovoCredentialsDir(serve.dataDir),
    stateDir: paths.stateDir,
    cacheDir: paths.cacheDir,
    tmpDir: paths.tmpDir,
    labStateDir: paths.labStateDir,
    killSwitchFile: serve.killSwitchFile,
    bootstrapUrlFile: serve.bootstrapUrlFile,
    legacyDataDirNotice: paths.legacyDataDirNotice,
  })
}
