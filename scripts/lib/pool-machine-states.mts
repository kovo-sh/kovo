/**
 * Which machines take jobs, as a file on every full worker: `~/.config/kovo/pool-machine-states.json` (mode 0600), so a
 * launcher that runs on a worker sees that a machine is drained, disabled or tests-only. Foundry points
 * `KOVO_COMPUTE_POOL_PATH` at it.
 *
 * It never replaces the worker's own single-entry compute-pool.json (lib/pool-node-registry.mts): Kovo code on the
 * worker takes every machine named there for one it may use.
 *
 * kovo-pool-sync.mjs ships it in every mode; `--states-only` ships just this file. Each write carries a new `writtenAt`,
 * so a sync always writes, and a reader can tell how old the list is. Only a changed machine list is drift.
 */
import { createHash } from 'node:crypto'
import { loadPoolConfig, nodeLifecycle, poolSource, readPoolSpec } from './pool-registry.mts'
import type { NodeLifecycle } from './pool-registry.mts'
import { syncNodeStateFile } from './pool-sync-state-files.mts'
import type {
  StampedStateFile,
  StateFileCell,
  StateFileSpec,
  StateFileSyncCtx,
} from './pool-sync-state-files.mts'

const MACHINE_STATES_FILE: StateFileSpec = [
  'machineStates',
  'pool-machine-states.json',
  'MACHINE_STATES',
]
/** The `writtenAt` line of the document below: a pattern that JavaScript and `sed -E` read alike. */
const STAMP_LINE = '^  "writtenAt": "[0-9TZ:.-]+",$'
/** One ssh call of `--states-only`: a worker that accepts the connection and then hangs must not stop the timer. */
const STATES_SSH_TIMEOUT_MS = 30_000

type RegistryIo = Pick<
  NonNullable<Parameters<typeof loadPoolConfig>[0]>,
  'env' | 'readFile' | 'exists'
>

/** One machine as a worker sees it. Every field is always set, and nothing else of the registry entry travels. */
interface MachineState {
  readonly name: string
  readonly host: string
  readonly state: NodeLifecycle
  readonly disabled: boolean
  readonly testsOnly: boolean
  readonly interactive: boolean
  readonly brokerNode: boolean
  readonly os: 'linux' | 'darwin'
}

/** Every machine of the registry in effect, parked ones included. */
function machineStates(io: RegistryIo): MachineState[] {
  // One read of the registry text: the parsed nodes carry no `disabled`, so it comes from the raw entry beside each.
  const source = poolSource(io)
  const entries = source ? readPoolSpec(source.text, source.source).list : []
  const nodes = loadPoolConfig({
    ...io,
    ...(source ? { env: { ...io.env, KOVO_COMPUTE_POOL: source.text } } : {}),
    includeDisabled: true,
    includeBrokerNodes: true,
    includeTestsOnlyNodes: true,
    warn: () => {}, // the caller's own registry read already printed them
  })
  return nodes.map((n, i) => ({
    name: n.name,
    host: n.host ?? n.name,
    state: nodeLifecycle(n),
    disabled: (entries[i] as { disabled?: unknown } | undefined)?.disabled === true,
    testsOnly: n.testsOnly === true,
    interactive: n.interactive === true,
    brokerNode: n.brokerNode === true,
    os: n.os ?? 'linux',
  }))
}

function machineStatesFile(io: RegistryIo): StampedStateFile {
  const doc = { schemaVersion: 1, writtenAt: new Date().toISOString(), nodes: machineStates(io) }
  const text = `${JSON.stringify(doc, null, 2)}\n`
  const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
  return {
    b64: Buffer.from(text, 'utf8').toString('base64'),
    digest: sha256(text),
    stampLine: STAMP_LINE,
    unstampedDigest: sha256(text.replace(new RegExp(`${STAMP_LINE}\n`, 'm'), '')),
  }
}

/** A sync target; `ownRegistry` is null for a tests-only machine and for a host the registry does not list. */
interface TargetNode {
  readonly name: string
  readonly host: string
  readonly ownRegistry: object | null
}

/**
 * Ship the list to one worker. `registryIo` is asked right before the write: a full sync takes minutes, and a list read at
 * its start would put a machine that was drained meanwhile back to online.
 */
export async function syncNodeMachineStates<N extends Pick<TargetNode, 'ownRegistry'>>(
  node: N,
  ctx: StateFileSyncCtx<N>,
  registryIo: () => RegistryIo,
): Promise<StateFileCell> {
  if (!node.ownRegistry) return { state: 'skip', detail: 'not_a_full_worker' }
  let file: StampedStateFile
  try {
    file = machineStatesFile(registryIo())
  } catch (err) {
    return { state: 'error', detail: err instanceof Error ? err.message : String(err) }
  }
  return syncNodeStateFile(node, ctx, MACHINE_STATES_FILE, file)
}

type Run = (
  cmd: string,
  args: readonly string[],
  opts: { readonly input?: string; readonly env?: NodeJS.ProcessEnv; readonly timeout?: number },
) => Promise<{ code: number | null; stdout: string; stderr: string; stdinError?: string | null }>

const STATUS = {
  ok: 'converged',
  skip: 'skipped',
  synced: 'synced',
  drift: 'drifted',
  missing: 'drifted',
  error: 'error',
} as const satisfies Record<StateFileCell['state'], string>

/** `ssh` itself exits 255; a call ended by its time limit, or an ssh that never started, has no exit code. */
const sshFailure = (detail: string | null): string | null =>
  detail?.endsWith('_exit_255')
    ? 'ssh_unreachable'
    : detail?.endsWith('_exit_null')
      ? 'ssh_no_answer'
      : detail

/** `--states-only`: this one file to every full worker, in parallel, each with its own outcome. */
export async function syncMachineStatesOnly({
  nodes,
  registryIo,
  check,
  run,
  sshBin,
  sshBase,
}: {
  readonly nodes: readonly TargetNode[]
  readonly registryIo: () => RegistryIo
  readonly check: boolean
  readonly run: Run
  readonly sshBin: string
  readonly sshBase: readonly string[]
}) {
  // Its own connections: ending the ControlMaster shared with a full sync would cut that sync's running commands.
  const opts = ['-o', 'ControlMaster=no', '-o', 'ControlPath=none', ...sshBase]
  const ctx: StateFileSyncCtx<TargetNode> = {
    check,
    local: { stateFiles: {} },
    ssh: (node, script, { input }) =>
      run(sshBin, [...opts, '--', node.host, script], { input, timeout: STATES_SSH_TIMEOUT_MS }),
  }
  const results = await Promise.all(
    nodes.map(async node => {
      const cell = await syncNodeMachineStates(node, ctx, registryIo)
      return {
        node: node.name,
        host: node.host,
        status: STATUS[cell.state],
        error: cell.state === 'error' ? sshFailure(cell.detail) : null,
        machineStates: cell,
      }
    }),
  )
  const ok = results.every(r => r.status !== 'error' && r.status !== 'drifted')
  return { ok, exitCode: ok ? 0 : 1, nodes: results }
}

export function formatMachineStates(
  res: Awaited<ReturnType<typeof syncMachineStatesOnly>> & { readonly mode: string },
): string {
  const rows = res.nodes.map(n =>
    [`${n.node}:`, n.status, n.error ?? n.machineStates.detail].filter(Boolean).join(' '),
  )
  return `${[`[kovo-pool-sync] ${res.mode} machine states:`, ...rows].join('\n')}\n`
}
