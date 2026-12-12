/**
 * The fleet's ONE Node runtime pin: `[tools] node = "<x.y.z>"` in the repo-root `mise.toml` (the single source
 * of truth). Gate tools spawn children with `process.execPath`, so whichever `node` launched them decides every
 * test verdict; a host whose PATH resolves a different node must fail closed with a distinct, non-repairable
 * `NODE_RUNTIME_MISMATCH running=<v> pinned=<v> node=<path>` reason, never a test failure.
 *
 * GitHub Actions runs pin their own runtime (`actions/setup-node` in .github/workflows/verify.yml, the
 * `engines` floor lane), so the fleet pin is not asserted there.
 *
 * CLI (`node scripts/lib/node-runtime-pin.mts`): exit 0 on the pinned runtime, else prints the mismatch line to
 * stderr and exits NODE_RUNTIME_MISMATCH_EXIT. The pin file is resolved from this module's realpath, so a
 * checkout that symlinks `scripts/` still reads its owning repo's pin.
 */
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const NODE_RUNTIME_MISMATCH = 'NODE_RUNTIME_MISMATCH'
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
  env: Record<string, string | undefined>
}

/**
 * The mismatch line for `runtime` against the pin, or null when it runs the pinned version (or under GitHub
 * Actions, whose workflow pins the runtime).
 */
export function nodeRuntimeMismatch(
  runtime: PinnedRuntime,
  pinFile: string = PIN_FILE,
): string | null {
  if (runtime.env.GITHUB_ACTIONS === 'true') return null
  const pinned = `v${readNodePin(pinFile)}`
  if (runtime.version === pinned) return null
  return `${NODE_RUNTIME_MISMATCH} running=${runtime.version} pinned=${pinned} node=${runtime.execPath}`
}

/** Throws the mismatch line when this process does not run the pinned node. */
export function assertPinnedNode(
  runtime: PinnedRuntime = {
    version: process.version,
    execPath: process.execPath,
    env: process.env,
  },
): void {
  const mismatch = nodeRuntimeMismatch(runtime)
  if (mismatch) throw new Error(mismatch)
}

// Importers (e.g. `node -e <src> <arg>`) may carry a non-file argv[1]: only an existing path can be this CLI.
const invokedAs = process.argv[1]
if (
  invokedAs &&
  existsSync(invokedAs) &&
  realpathSync(invokedAs) === fileURLToPath(import.meta.url)
) {
  try {
    assertPinnedNode()
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`)
    process.exitCode = NODE_RUNTIME_MISMATCH_EXIT
  }
}
