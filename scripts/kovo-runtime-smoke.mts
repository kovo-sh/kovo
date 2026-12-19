#!/usr/bin/env node
/**
 * `kovo-runtime-smoke`: the per-runtime one-container smoke check (`INFRA-GUARD: a`, `$0`, < 5 s on a warm engine).
 * Boots ONE disposable non-root worker container (`kovo-worker:v4` / `KOVO_WORKER_IMAGE` / `--image`) through the
 * production worker primitives, mounts a temp scratch, runs `echo KOVO_SMOKE_OK` inside it and removes it (`--rm`);
 * see `scripts/lib/runtime-container-smoke.mts` for every step and failure reason.
 *
 * Usage: node scripts/kovo-runtime-smoke.mts [--runtime auto|podman|docker] [--host local|<ssh-node>]
 *          [--image <img>] [--remote-repo <dir>] [--timeout-ms <ms>] [--json]
 *          [--record [--node <name>] [--smoke-records <path>]]
 *        node scripts/kovo-runtime-smoke.mts --invalidate <settlement> --node <name> [--smoke-records <path>]
 *   --runtime      `auto` (default): the worker endpoint's engine (`DOCKER_HOST`, else the active Docker CLI context);
 *                  `podman` / `docker`: probe through that CLI, and fail closed unless the engine drives it.
 *   --host         `local` (default) or an ssh destination: the same smoke runs in that node's checkout.
 *   --remote-repo  The node's checkout (default: the pool's canonical repo dir).
 *   --timeout-ms   Wall-clock deadline of the whole smoke (default 60000).
 *   --json         One line: `{ ok, runtime, image, elapsedMs, reason? }`.
 *   --record       Also store the verdict (pass OR fail) atomically in the coordinator's runtime smoke ledger
 *                  (scripts/lib/runtime-smoke-gate.mts) that fleet placement admits nodes from, keyed by `--node`
 *                  (default: the registry node behind `--host`, else the host; `local`: `KOVO_POOL_NODE`, else the
 *                  hostname) with the node's declared registry `sandboxRuntime`.
 *   --smoke-records  The ledger file (default `${KOVO_STATE_DIR:-~/.config/kovo}/runtime-smoke-records.json`).
 *   --invalidate   Void `--node`'s recorded smoke after a dead-shell settlement (`sandbox_unavailable` |
 *                  `sandbox_dead_shell_mid_run` | `infra_dead_shell`); no smoke runs. Placement refuses the node
 *                  until a fresh `--record`.
 * Exit: 0 pass, 1 smoke failed (fail closed) or the ledger write failed, 2 usage error.
 */
import { hostname } from 'node:os'
import { pathToFileURL } from 'node:url'
import { CANONICAL_LAYOUT, findRemoteNode } from './lib/kovo-paths.mts'
import { loadPoolConfig } from './lib/pool-registry.mts'
import {
  runRuntimeContainerSmoke,
  SMOKE_RUNTIME_REQUESTS,
  type RuntimeSmokeOptions,
  type RuntimeSmokeResult,
  type SmokeRuntimeRequest,
} from './lib/runtime-container-smoke.mts'
import {
  DEAD_SHELL_SETTLEMENTS,
  type DeadShellSettlement,
  invalidateRuntimeSmoke,
  isDeadShellSettlement,
  recordRuntimeSmokeResult,
  runtimeSmokeRecordsPath,
  smokeWorkerImage,
} from './lib/runtime-smoke-gate.mts'

const SMOKE_DEADLINE_MS = 60_000
const USAGE =
  'usage: kovo-runtime-smoke [--runtime auto|podman|docker] [--host local|<ssh-node>] [--image <img>] ' +
  '[--remote-repo <dir>] [--timeout-ms <ms>] [--json] [--record [--node <name>] [--smoke-records <path>]]\n' +
  '       kovo-runtime-smoke --invalidate <settlement> --node <name> [--smoke-records <path>]'

class UsageError extends Error {}

/** Where a verdict goes: stdout only, or also the placement ledger (`--record`). */
type RecordTarget =
  | { readonly kind: 'none' }
  | { readonly kind: 'ledger'; readonly node: string | null; readonly statePath: string }

type CliArgs =
  | {
      readonly kind: 'smoke'
      readonly options: RuntimeSmokeOptions
      readonly json: boolean
      readonly record: RecordTarget
    }
  | {
      readonly kind: 'invalidate'
      readonly node: string
      readonly reason: DeadShellSettlement
      readonly statePath: string
    }

const isRuntimeRequest = (v: string): v is SmokeRuntimeRequest =>
  SMOKE_RUNTIME_REQUESTS.some(r => r === v)

function parseArgs(argv: readonly string[], env: NodeJS.ProcessEnv): CliArgs {
  let runtime: SmokeRuntimeRequest = 'auto'
  let host = 'local'
  let image = smokeWorkerImage(env)
  let remoteRepo = CANONICAL_LAYOUT.repo
  let timeoutMs = SMOKE_DEADLINE_MS
  let json = false
  let record = false
  let node: string | null = null
  let statePath: string | null = null
  let invalidate: DeadShellSettlement | null = null
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i]!
    const value = (): string => {
      const v = argv[++i]
      if (v === undefined || v.startsWith('--')) throw new UsageError(`${flag} requires a value`)
      return v
    }
    if (flag === '--json') json = true
    else if (flag === '--record') record = true
    else if (flag === '--node') node = value()
    else if (flag === '--smoke-records') statePath = value()
    else if (flag === '--invalidate') {
      const v = value()
      if (!isDeadShellSettlement(v))
        throw new UsageError(`--invalidate must be ${DEAD_SHELL_SETTLEMENTS.join('|')}, got ${v}`)
      invalidate = v
    } else if (flag === '--runtime') {
      const v = value()
      if (!isRuntimeRequest(v))
        throw new UsageError(`--runtime must be auto|podman|docker, got ${v}`)
      runtime = v
    } else if (flag === '--host') host = value()
    else if (flag === '--image') image = value()
    else if (flag === '--remote-repo') remoteRepo = value()
    else if (flag === '--timeout-ms') {
      const v = Number(value())
      if (!Number.isInteger(v) || v <= 0)
        throw new UsageError('--timeout-ms must be a positive integer')
      timeoutMs = v
    } else throw new UsageError(`unknown argument ${flag}`)
  }
  const ledgerPath = statePath ?? runtimeSmokeRecordsPath(env)
  if (invalidate !== null) {
    if (node === null) throw new UsageError('--invalidate requires --node')
    if (record) throw new UsageError('--invalidate excludes --record (no smoke runs)')
    return { kind: 'invalidate', node, reason: invalidate, statePath: ledgerPath }
  }
  if (!record && (node !== null || statePath !== null))
    throw new UsageError('--node / --smoke-records require --record or --invalidate')
  const where =
    host === 'local'
      ? ({ kind: 'local' } as const)
      : ({ kind: 'ssh', node: host, remoteRepo } as const)
  return {
    kind: 'smoke',
    options: { runtime, image, host: where, timeoutMs, env },
    json,
    record: record ? { kind: 'ledger', node, statePath: ledgerPath } : { kind: 'none' },
  }
}

/** Store `result` under the registry node behind the smoke host, with the runtime that node declares. */
function recordVerdict(
  result: RuntimeSmokeResult,
  options: RuntimeSmokeOptions,
  target: Extract<RecordTarget, { kind: 'ledger' }>,
): string {
  const registry = loadPoolConfig({ env: options.env })
  const named =
    target.node ??
    (options.host.kind === 'ssh'
      ? options.host.node
      : options.env.KOVO_POOL_NODE?.trim() || hostname())
  const entry =
    registry.find(n => n.name === named) ??
    (options.host.kind === 'ssh' && target.node === null ? findRemoteNode(registry, named) : null)
  const node = entry?.name ?? named
  recordRuntimeSmokeResult(
    { node, sandboxRuntime: entry?.sandboxRuntime ?? 'none', result, recordedAt: Date.now() },
    target.statePath,
  )
  return node
}

function render(r: RuntimeSmokeResult): string {
  const head = `[kovo-runtime-smoke] ${r.ok ? 'PASS' : 'FAIL'} runtime=${r.runtime} image=${r.image}`
  return `${head} elapsedMs=${r.elapsedMs}${r.ok ? '' : ` reason=${r.reason}`}`
}

async function main(argv: readonly string[], env: NodeJS.ProcessEnv): Promise<number> {
  let args: CliArgs
  try {
    args = parseArgs(argv, env)
  } catch (err) {
    if (!(err instanceof UsageError)) throw err
    process.stderr.write(`kovo-runtime-smoke: ${err.message}\n${USAGE}\n`)
    return 2
  }
  if (args.kind === 'invalidate') {
    const changed = invalidateRuntimeSmoke(args.node, args.reason, args.statePath)
    process.stderr.write(
      `[kovo-runtime-smoke] ${changed ? 'INVALIDATED' : 'NO_RECORD'} node=${args.node} reason=${args.reason}\n`,
    )
    return 0
  }
  const result = await runRuntimeContainerSmoke(args.options)
  process.stdout.write(`${args.json ? JSON.stringify(result) : render(result)}\n`)
  if (args.record.kind === 'ledger') {
    try {
      const node = recordVerdict(result, args.options, args.record)
      process.stderr.write(`[kovo-runtime-smoke] RECORDED node=${node} ok=${result.ok}\n`)
    } catch (err) {
      process.stderr.write(
        `[kovo-runtime-smoke] RECORD_FAILED ${err instanceof Error ? err.message : String(err)}\n`,
      )
      return 1
    }
  }
  return result.ok ? 0 : 1
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  process.exitCode = await main(process.argv.slice(2), process.env)
}
