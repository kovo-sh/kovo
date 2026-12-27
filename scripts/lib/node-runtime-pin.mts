/**
 * The fleet's ONE Node runtime pin: `[tools] node = "<x.y.z>"` in the repo-root `mise.toml` (the single source
 * of truth). Gate tools spawn children with `process.execPath`, so whichever `node` launched them decides every
 * test verdict; a host whose PATH resolves a different node must fail closed with a distinct, non-repairable
 * `NODE_RUNTIME_MISMATCH running=<v> pinned=<v> node=<path>` reason, never a test failure.
 *
 * Enforcement signal (env-independent): the pin is enforced only on hosts where the pinned mise install
 * (`<mise data dir>/installs/node/<pin>/bin/node`) exists, i.e. hosts that CAN run the pin. Elsewhere (GitHub
 * Actions, whose workflow pins its own runtime via actions/setup-node) the check prints ONE
 * `NODE_RUNTIME_PIN_UNENFORCED` warning line and passes. No CI env var is consulted, so a fixture that launches
 * a gate tool with a minimal env cannot flip the verdict. The pool / train host preflight is stricter
 * (`hostPinVerdict`): there a missing pinned install fails closed too, warning-only on GitHub Actions alone.
 *
 * Node selection is `scripts/lib/prefer-mise-node.sh` (sourced by the gate runners): it asks `--select` for the
 * pinned install's bin dir and splices it into PATH right before the resolved node.
 *
 * CLI (`node scripts/lib/node-runtime-pin.mts [--select]`):
 *   (no flag) exit 0 on the pinned runtime or an unenforced host, else the mismatch line on stderr and exit
 *             NODE_RUNTIME_MISMATCH_EXIT.
 *   --select  print the pinned install's bin dir when this node is off the pin and the install exists, else
 *             nothing (exit 0 either way).
 * The pin file is resolved from this module's realpath, so a checkout that symlinks `scripts/` still reads its
 * owning repo's pin.
 */
import { spawnSync } from 'node:child_process'
import { accessSync, constants, existsSync, readFileSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, delimiter, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const NODE_RUNTIME_MISMATCH = 'NODE_RUNTIME_MISMATCH'
export const NODE_RUNTIME_PIN_UNENFORCED = 'NODE_RUNTIME_PIN_UNENFORCED'
/** EX_CONFIG: the runtime, not the code under test, is wrong. */
export const NODE_RUNTIME_MISMATCH_EXIT = 78
const PIN_FILE = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'mise.toml')
const VERSION_RE = /^\d+\.\d+\.\d+$/

/** The exact `node` version pinned in `[tools]` of `pinFile`; throws when absent or not an exact x.y.z. */
export function readNodePin(pinFile: string = PIN_FILE): string {
  let section = ''
  for (const raw of readFileSync(pinFile, 'utf8').split('\n')) {
    const line = raw.replace(/#.*$/, '').trim()
    const header = /^\[([^\]]+)\]$/.exec(line)
    if (header) section = (header[1] ?? '').trim()
    const pin = section === 'tools' ? /^node\s*=\s*"([^"]*)"$/.exec(line) : null
    const version = pin?.[1]
    if (version !== undefined && VERSION_RE.test(version)) return version
    if (version !== undefined)
      throw new Error(`${pinFile}: [tools] node must be an exact x.y.z version, got "${version}"`)
  }
  throw new Error(`${pinFile}: no [tools] node pin`)
}

export interface PinnedRuntime {
  version: string
  execPath: string
  /** Mise data dir (`$MISE_DATA_DIR`, else `~/.local/share/mise`) holding `installs/node/<pin>`. */
  miseDataDir: string
}

/** The mise data dir of this process: a non-empty `MISE_DATA_DIR`, else the mise default under the home dir. */
export function miseDataDir(env: Record<string, string | undefined> = process.env): string {
  return env.MISE_DATA_DIR || join(homedir(), '.local', 'share', 'mise')
}

/** `<dataDir>/installs/node/<pin>/bin` when its `node` is executable, else null (host cannot run the pin). */
export function pinnedNodeBinDir(dataDir: string, pinFile: string = PIN_FILE): string | null {
  const bin = join(dataDir, 'installs', 'node', readNodePin(pinFile), 'bin')
  try {
    accessSync(join(bin, 'node'), constants.X_OK)
    return bin
  } catch {
    return null // no executable pinned install: this host cannot run the pin
  }
}

export type PinCheck =
  | { kind: 'pinned' }
  | { kind: 'unenforced'; line: string }
  | { kind: 'mismatch'; line: string; pinnedBin: string }

/** Classify `runtime` against the pin: on it, off it on a host without the install, or off it with the install. */
export function checkNodePin(runtime: PinnedRuntime, pinFile: string = PIN_FILE): PinCheck {
  const pinned = `v${readNodePin(pinFile)}`
  if (runtime.version === pinned) return { kind: 'pinned' }
  const pinnedBin = pinnedNodeBinDir(runtime.miseDataDir, pinFile)
  const where = `running=${runtime.version} pinned=${pinned} node=${runtime.execPath}`
  if (pinnedBin === null) {
    const install = join(runtime.miseDataDir, 'installs', 'node', pinned.slice(1))
    return {
      kind: 'unenforced',
      line: `${NODE_RUNTIME_PIN_UNENFORCED} ${where}: no pinned mise install at ${install}`,
    }
  }
  return { kind: 'mismatch', line: `${NODE_RUNTIME_MISMATCH} ${where}`, pinnedBin }
}

/**
 * A pool / train host preflight's verdict (`scripts/preflight-node-capabilities.ts`): such a host MUST run the pin, so
 * an `unenforced` host (no pinned install) fails closed like a mismatch: a devbox silently on another node would key
 * every cross-host memo unmatchably. Only GitHub Actions (`GITHUB_ACTIONS=true`, whose workflow pins its runtime via
 * actions/setup-node) keeps the warning-only verdict for a host off the pin.
 */
export type HostPinVerdict =
  | { kind: 'pinned' }
  | { kind: 'warn'; line: string }
  | { kind: 'fail'; reason: 'mismatch' | 'install_missing'; line: string }

export function hostPinVerdict(
  check: PinCheck,
  env: Record<string, string | undefined>,
): HostPinVerdict {
  if (check.kind === 'pinned') return check
  if (env.GITHUB_ACTIONS === 'true') return { kind: 'warn', line: check.line }
  switch (check.kind) {
    case 'mismatch':
      return { kind: 'fail', reason: 'mismatch', line: check.line }
    case 'unenforced':
      return { kind: 'fail', reason: 'install_missing', line: check.line }
    default:
      return check satisfies never
  }
}

/** Where a dispatched worker's `node` / `npm` / `npx` come from: the pinned bin dir, or why the host has none. */
export type WorkerNodeBin = { kind: 'pinned'; binDir: string } | { kind: 'missing'; line: string }

/**
 * The pinned Node bin dir a worker child's PATH must start with (`scripts/dispatch-worker.mjs` `resolveWorkerEnv`):
 * the mise install under `miseDataDir(env)`, else the dispatcher's own bin dir when its node IS exactly the pin
 * (a fixture with a scratch HOME, or a host whose pinned node is not a mise install). Anything else is `missing`:
 * the dispatcher refuses the worker with NODE_RUNTIME_MISMATCH and never falls back to the system node.
 */
export function resolveWorkerNodeBin(
  env: Record<string, string | undefined>,
  runtime: { version: string; execPath: string } = process,
  pinFile: string = PIN_FILE,
): WorkerNodeBin {
  const pin = readNodePin(pinFile)
  const dataDir = miseDataDir(env)
  const installed = pinnedNodeBinDir(dataDir, pinFile)
  if (installed !== null) return { kind: 'pinned', binDir: installed }
  if (runtime.version === `v${pin}`) return { kind: 'pinned', binDir: dirname(runtime.execPath) }
  const install = join(dataDir, 'installs', 'node', pin)
  return {
    kind: 'missing',
    line:
      `${NODE_RUNTIME_MISMATCH} running=${runtime.version} pinned=v${pin} node=${runtime.execPath}: ` +
      `no pinned mise install at ${install}; remediation: mise install node@${pin}`,
  }
}

/**
 * The PATH a worker child gets: `binDir` first, then the inherited PATH minus mise's command-wrapper dir. A command
 * the worker starts through a wrapper would run under a PATH mise rebuilt, with the system dirs before the pin.
 */
export function workerPath(binDir: string, env: Record<string, string | undefined>): string {
  const wrappers = join(miseDataDir(env), 'command-wrappers', 'bin')
  const inherited = (env.PATH ?? '').split(delimiter).filter(d => d && resolve(d) !== wrappers)
  return [binDir, ...inherited].join(delimiter)
}

/** The command that starts a worker CLI without mise in between, or why there is none. */
export type WorkerLauncher = { kind: 'direct'; bin: string } | { kind: 'unresolved'; line: string }

const isExecutable = (path: string): boolean => {
  try {
    accessSync(path, constants.X_OK)
    return true
  } catch {
    return false // absent or not executable: not a launch candidate
  }
}

/**
 * Resolve a worker CLI (`claude`, `codex`, `opencode`; a path or a bare PATH name) past mise. A mise command wrapper
 * and a mise shim are both links to the mise binary, which rebuilds PATH before it execs the tool and can put the
 * system dirs ahead of the pinned Node. Such a launcher becomes the binary `mise which` names (the same install mise
 * would exec); when mise names none it is `unresolved`, never started through mise. Any other command is unchanged.
 */
export function resolveWorkerLauncher(
  bin: string,
  env: Record<string, string | undefined>,
): WorkerLauncher {
  const candidates = bin.includes('/')
    ? [bin]
    : (env.PATH ?? '')
        .split(delimiter)
        .filter(Boolean)
        .map(d => join(d, bin))
  const launcher = candidates.find(isExecutable)
  if (launcher === undefined) return { kind: 'direct', bin } // the spawn itself reports the missing command
  const mise = realpathSync(launcher)
  if (basename(mise) !== 'mise') return { kind: 'direct', bin }
  const tool = basename(bin)
  const which = spawnSync(mise, ['which', tool], { env, encoding: 'utf8' })
  const real = which.status === 0 ? which.stdout.trim() : ''
  if (real && isExecutable(real) && basename(realpathSync(real)) !== 'mise')
    return { kind: 'direct', bin: real }
  const why =
    which.error?.message ?? (which.stderr.trim().split('\n').at(-1) || `exit ${which.status}`)
  return {
    kind: 'unresolved',
    line:
      `${NODE_RUNTIME_MISMATCH} launcher=${launcher}: mise would rebuild the worker's PATH and \`mise which ${tool}\` ` +
      `names no real binary (${why}); remediation: mise install ${tool}`,
  }
}

export const processRuntime = (): PinnedRuntime => ({
  version: process.version,
  execPath: process.execPath,
  miseDataDir: miseDataDir(),
})

// Importers (e.g. `node -e <src> <arg>`) may carry a non-file argv[1]: only an existing path can be this CLI.
const invokedAs = process.argv[1]
if (
  invokedAs &&
  existsSync(invokedAs) &&
  realpathSync(invokedAs) === fileURLToPath(import.meta.url)
) {
  const check = checkNodePin(processRuntime())
  if (process.argv[2] === '--select') {
    if (check.kind === 'mismatch') process.stdout.write(`${check.pinnedBin}\n`)
  } else if (check.kind === 'unenforced') {
    process.stderr.write(`${check.line}\n`)
  } else if (check.kind === 'mismatch') {
    process.stderr.write(`${check.line}\n`)
    process.exitCode = NODE_RUNTIME_MISMATCH_EXIT
  }
}
