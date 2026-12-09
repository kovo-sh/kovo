/**
 * pool-capabilities: per-node capabilities a job can require on top of its cost profile (scripts/pool-scheduler.mjs).
 *
 * A job kind (scripts/lib/pool-profiles.mjs) is the predicted COST of a job; a job's worker BACKEND is orthogonal to
 * that cost (a codex `coding-worker` costs what a Claude one does) but only runs on a node that has the backend's CLI
 * + auth. `requiredCap` (pool-scheduler `selectNode` opts, run-batch job field, `pick --require-cap`) names that
 * capability; a node that does not advertise it is refused with `requires_<cap>` before headroom selection.
 *
 * `codex` is LOCAL-ONLY policy (CODEX-LOCAL-ONLY, scripts/lib/dispatch-codex.mjs): only the local node can advertise
 * it, detected the way dispatch-codex `resolveCodexBin` resolves the binary it spawns (`$KOVO_DISPATCH_CODEX_BIN`, the
 * mise command wrapper, the mise shim, or `codex` on PATH). Remote probes never set `hasCodex`.
 * `kvm` needs `/dev/kvm` readable AND writable by the probing user AND `qemu-system-x86_64` on PATH (a root-only
 * device node or a host without qemu cannot run a VM gauntlet): `localKvmAvailable` / REMOTE_KVM_PROBE_SH.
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

export const KVM_DEVICE = '/dev/kvm'
export const KVM_QEMU_BIN = 'qemu-system-x86_64'

/** Remote probe fragment (POSIX sh): `k=1` when /dev/kvm is R/W for the probing user and qemu resolves on PATH. */
export const REMOTE_KVM_PROBE_SH = `k=0; [ -r ${KVM_DEVICE} ] && [ -w ${KVM_DEVICE} ] && command -v ${KVM_QEMU_BIN} >/dev/null 2>&1 && k=1`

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

const canAccess = (path: string, mode: number) => {
  try {
    accessSync(path, mode)
    return true
  } catch {
    return false // absent / not permitted for this user: the candidate does not provide the capability
  }
}
const canExec = (path: string) => canAccess(path, fsConstants.X_OK)
const canReadWrite = (path: string) => canAccess(path, fsConstants.R_OK | fsConstants.W_OK)
const onPathWith = (env: NodeJS.ProcessEnv, exec: (path: string) => boolean, bin: string) =>
  String(env.PATH ?? '')
    .split(delimiter)
    .some(d => d && exec(join(d, bin)))

/** Local `hasKvm`: /dev/kvm R/W for this user AND qemu-system-x86_64 executable on PATH (REMOTE_KVM_PROBE_SH parity). */
export function localKvmAvailable(
  env: NodeJS.ProcessEnv = process.env,
  {
    rw = canReadWrite,
    exec = canExec,
  }: { rw?: (path: string) => boolean; exec?: (path: string) => boolean } = {},
): boolean {
  return rw(KVM_DEVICE) && onPathWith(env, exec, KVM_QEMU_BIN)
}

/** Local `hasCodex`: the same candidates dispatch-codex `resolveCodexBin` spawns. */
export function localCodexAvailable(
  env: NodeJS.ProcessEnv = process.env,
  { home = homedir(), exec = canExec }: { home?: string; exec?: (path: string) => boolean } = {},
): boolean {
  const onPath = (bin: string) => onPathWith(env, exec, bin)
  const fromEnv = env[CODEX_BIN_ENV]?.trim()
  if (fromEnv) return fromEnv.includes('/') ? exec(fromEnv) : onPath(fromEnv)
  return (
    exec(join(home, CODEX_MISE_WRAPPER_REL)) ||
    exec(join(home, CODEX_MISE_SHIM_REL)) ||
    onPath('codex')
  )
}
