/**
 * pool-capabilities: per-node capabilities a job can require on top of its cost profile (scripts/pool-scheduler.mjs).
 *
 * A job kind (scripts/lib/pool-profiles.mjs) is the predicted COST of a job; a job's worker BACKEND is orthogonal to
 * that cost (a codex `coding-worker` costs what a Claude one does) but only runs on a node that has the backend's CLI
 * + auth. `requiredCap` (pool-scheduler `selectNode` opts, run-batch job field, `pick --require-cap`) names that
 * capability; a node that does not advertise it is refused with `requires_<cap>` before headroom selection.
 *
 * The codex CLI is detected the way scripts/lib/dispatch-codex.mjs `resolveCodexBin` resolves it on the node that
 * runs the job: `$KOVO_DISPATCH_CODEX_BIN`, the mise command wrapper, the mise shim, or `codex` on PATH (remote probes
 * and remote jobs both prepend pool-scheduler `REMOTE_PATH_PREFIX`, which includes the mise shims dir).
 *
 * Zero dependencies.
 */
import { accessSync, constants as fsConstants } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'

export const CODEX_CAPABILITY = 'codex'
export const CODEX_BIN_ENV = 'KOVO_DISPATCH_CODEX_BIN'
export const CODEX_MISE_WRAPPER_REL = '.local/share/mise/command-wrappers/bin/codex'
export const CODEX_MISE_SHIM_REL = '.local/share/mise/shims/codex'

/** Capability name -> the probed node-state flag that advertises it (CAPS column order). */
const NODE_CAPABILITY_FLAGS = Object.freeze({
  claude: 'hasClaude',
  codex: 'hasCodex',
  docker: 'hasDocker',
  kvm: 'hasKvm',
} as const)
export type NodeCapability = keyof typeof NODE_CAPABILITY_FLAGS

type NodeState = { name: string } & Partial<
  Record<(typeof NODE_CAPABILITY_FLAGS)[NodeCapability], boolean>
>

/** Remote probe fragment (POSIX sh): `x=1` when the codex CLI resolves on the node. Field: REMOTE_CODEX_PROBE_FIELD. */
export const REMOTE_CODEX_PROBE_SH =
  `x=0; { command -v codex || [ -x "$HOME/${CODEX_MISE_WRAPPER_REL}" ] || [ -x "$HOME/${CODEX_MISE_SHIM_REL}" ]; } ` +
  '>/dev/null 2>&1 && x=1'
export const REMOTE_CODEX_PROBE_FIELD = '$x'

/** Throws `ErrorClass` unless `cap` is a known node capability. */
export function assertNodeCapability(
  cap: string,
  ErrorClass: new (m: string) => Error = Error,
): NodeCapability {
  if (!Object.hasOwn(NODE_CAPABILITY_FLAGS, cap)) {
    throw new ErrorClass(
      `unknown node capability "${cap}" (known: ${Object.keys(NODE_CAPABILITY_FLAGS).join(', ')})`,
    )
  }
  return cap as NodeCapability
}

/** Capabilities a probed node advertises, in NODE_CAPABILITY_FLAGS order. */
export function nodeCapabilities(node: NodeState): NodeCapability[] {
  return (Object.keys(NODE_CAPABILITY_FLAGS) as NodeCapability[]).filter(
    c => node[NODE_CAPABILITY_FLAGS[c]] === true,
  )
}

/** Split `nodes` into those advertising `requiredCap` and `{ node, reason: requires_<cap> }` refusals. */
export function partitionByCapability<T extends NodeState>(
  nodes: T[],
  requiredCap?: string | null,
) {
  if (!requiredCap) return { capable: nodes, rejected: [] as { node: string; reason: string }[] }
  const flag = NODE_CAPABILITY_FLAGS[assertNodeCapability(requiredCap)]
  const capable = nodes.filter(n => n[flag] === true)
  const rejected = nodes
    .filter(n => n[flag] !== true)
    .map(n => ({ node: n.name, reason: `requires_${requiredCap}` }))
  return { capable, rejected }
}

const canExec = (path: string) => {
  try {
    accessSync(path, fsConstants.X_OK)
    return true
  } catch {
    return false // not executable / absent: this candidate does not provide codex
  }
}

/** Local `hasCodex`: the same candidates dispatch-codex `resolveCodexBin` spawns. */
export function localCodexAvailable(
  env: NodeJS.ProcessEnv = process.env,
  { home = homedir(), exec = canExec }: { home?: string; exec?: (path: string) => boolean } = {},
): boolean {
  const onPath = (bin: string) =>
    String(env.PATH ?? '')
      .split(delimiter)
      .some(d => d && exec(join(d, bin)))
  const fromEnv = env[CODEX_BIN_ENV]?.trim()
  if (fromEnv) return fromEnv.includes('/') ? exec(fromEnv) : onPath(fromEnv)
  return (
    exec(join(home, CODEX_MISE_WRAPPER_REL)) ||
    exec(join(home, CODEX_MISE_SHIM_REL)) ||
    onPath('codex')
  )
}
