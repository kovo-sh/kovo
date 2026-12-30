/**
 * Shared admission for every container-engine command (lab, relay and sandbox worker), including streaming attach
 * sessions and synchronous exit-time cleanup. A rejected command never launches the CLI or increments the admission
 * counter. The endpoint policy follows the role: lab / relay argv reach a local Unix socket only; worker argv reach
 * the validated worker endpoint (local socket, active CLI context, or an allow-listed DooD proxy).
 */
import { spawnSync } from 'node:child_process'
import { channel } from 'node:diagnostics_channel'
import { addAbortListener } from 'node:events'
import { TARGET_LOG_READ_MAX_BYTES } from '../../core/budgets/run-safety-budgets-lab.ts'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import { spawnDisposable, type DisposableChild } from '../disposable-handles.ts'
import {
  cachedWorkerPortabilityPlan,
  resolveWorkerDockerHost,
  workerDockerCliEnv,
  workerEngineCli,
  type EngineCli,
} from '../sandbox/worker-backend-portability.ts'
import { sqliteListingOf } from './lab-sqlite-archive.ts'
import { assertSandboxRuleArgv, type SandboxRuleRole } from './sandbox-rule.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

const allowlistChecked = channel('lab.sandbox_rule.allowlist_checked')

/**
 * The engine CLI per role. Lab argv speak the Docker CLI (its `--config <dir>` global option has no Podman equivalent)
 * over the Docker-compat API of whatever engine serves the local socket. Relay and worker argv carry the
 * engine-specific identity plan (`--userns keep-id` exists only on Podman), so they run on the plan's engine CLI.
 */
function engineCli(role: SandboxRuleRole, env: NodeJS.ProcessEnv): EngineCli {
  const cliEnv = workerDockerCliEnv(env, resolveWorkerDockerHost(env))
  switch (role) {
    case 'lab':
    case 'relay':
      if (!/^unix:\/\/\/[^/?#\r\n][^?#\r\n]*$/.test(cliEnv.DOCKER_HOST ?? '')) {
        throw new Error('Kovo LabRunner requires a local Docker Unix socket.')
      }
      return role === 'lab'
        ? { binary: 'docker', env: cliEnv }
        : workerEngineCli(cachedWorkerPortabilityPlan(env), cliEnv)
    case 'worker':
      return workerEngineCli(cachedWorkerPortabilityPlan(env), cliEnv)
    default:
      return assertNever(role)
  }
}

function admitEngineArgv(argv: readonly string[], role: SandboxRuleRole, env: NodeJS.ProcessEnv) {
  const verb = assertSandboxRuleArgv(argv, role)
  const cli = engineCli(role, env)
  allowlistChecked.publish({ by: 1, verb })
  return { verb, cli }
}

/**
 * Spawn an admitted engine argv with piped stdio (stdin streaming for attach sessions) in a process group that
 * `host` reaps on disposal. Throws synchronously (nothing launched) when the grammar or endpoint rejects it.
 */
export function spawnEngineArgv(
  host: TeardownHost,
  argv: readonly string[],
  role: SandboxRuleRole,
  env: NodeJS.ProcessEnv,
): DisposableChild {
  const args = [...argv]
  const { cli } = admitEngineArgv(args, role, env)
  return spawnDisposable(host, cli.binary, args, {
    env: cli.env,
    stdio: ['pipe', 'pipe', 'pipe'],
  })
}

/** An engine command that ended unsuccessfully, with how it ended kept apart from what it printed. */
export class EngineArgvExitError extends Error {
  static {
    brandAcrossModuleCopies(this, 'EngineArgvExitError')
  }

  /** The CLI's exit status (`null`: a signal ended the CLI itself). */
  readonly exitCode: number | null
  /** The command's trimmed stderr (empty for `logs`, whose stderr is withheld container output). */
  readonly stderr: string

  constructor(message: string, exitCode: number | null, stderr: string) {
    super(message)
    this.name = 'EngineArgvExitError'
    this.exitCode = exitCode
    this.stderr = stderr
  }
}

/** The newest bytes of an engine command's output (`logs` merges stderr), with how much was cut from the head. */
export interface EngineArgvTail {
  readonly bytes: Buffer
  /** Bytes were dropped from the head: the first line of `bytes` may be partial. */
  readonly truncated: boolean
  readonly totalBytes: number
}

/** Tail-keep chunk ring: holds at most `max` bytes plus the one chunk being compacted, never the whole stream. */
class TailBytes {
  private readonly chunks: Buffer[] = []
  private size = 0
  total = 0
  private readonly max: number

  constructor(max: number) {
    this.max = max
  }

  push(chunk: Buffer): void {
    this.total += chunk.length
    this.chunks.push(chunk)
    this.size += chunk.length
    while (this.chunks.length > 1 && this.size - this.chunks[0]!.length >= this.max)
      this.size -= this.chunks.shift()!.length
  }

  bytes(): Buffer {
    const all = Buffer.concat(this.chunks)
    return all.length > this.max ? all.subarray(all.length - this.max) : all
  }
}

/**
 * Run an admitted engine argv in a process group that is reaped on completion or cancellation. A `logs` read replays an
 * unbounded container stream, so it is kept to `TARGET_LOG_READ_MAX_BYTES` and fails closed past it (whole text or
 * nothing: a cut tail is `runEngineArgvTail`'s typed `truncated`, never a silently clipped string).
 */
export async function runEngineArgv(
  argv: readonly string[],
  signal: AbortSignal | undefined,
  role: SandboxRuleRole,
  env: NodeJS.ProcessEnv,
): Promise<string> {
  const logs = assertSandboxRuleArgv(argv, role) === 'logs'
  const maxBytes = logs ? TARGET_LOG_READ_MAX_BYTES : Number.POSITIVE_INFINITY
  const out = await runEngineArgvTail(argv, signal, role, env, maxBytes)
  if (out.truncated)
    throw new Error(
      `Docker command failed (logs): output past ${maxBytes} bytes (${out.totalBytes} bytes)`,
    )
  return out.bytes.toString('utf8')
}

/**
 * `runEngineArgv` keeping only the newest `maxBytes` of output (and of the failure stderr): a long log streams through
 * a bounded tail-keep ring instead of buffering whole, and the cut is reported (`truncated`), never silent. The output of a
 * command that shows files is the list of the SQLite ones (`sqliteListingOf`).
 */
export async function runEngineArgvTail(
  argv: readonly string[],
  signal: AbortSignal | undefined,
  role: SandboxRuleRole,
  env: NodeJS.ProcessEnv,
  maxBytes: number,
): Promise<EngineArgvTail> {
  signal?.throwIfAborted()
  const args = [...argv]
  const { verb, cli } = admitEngineArgv(args, role, env)
  signal?.throwIfAborted()
  await using teardown = new AsyncDisposableStack()
  const { child } = spawnDisposable(teardown, cli.binary, args, {
    env: cli.env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const stdout = new TailBytes(maxBytes)
  const stderr = new TailBytes(maxBytes)
  // `logs` replays the container's stderr on the CLI's stderr: it is body output, merged in arrival order (`2>&1`).
  const stderrIsPayload = verb === 'logs'
  const listing = child.stdout && sqliteListingOf(args, child.stdout)
  if (listing === null) child.stdout?.on('data', (chunk: Buffer) => stdout.push(chunk))
  /** Why the listing is not whole, null when it is. */
  const cut = listing?.then(
    files => (stdout.push(Buffer.from(files)), null),
    (err: unknown) => (err instanceof Error ? err.message : String(err)),
  )
  child.stderr?.on('data', (chunk: Buffer) => {
    stderr.push(chunk)
    if (stderrIsPayload) stdout.push(chunk)
  })
  return await new Promise<EngineArgvTail>((resolvePromise, reject) => {
    if (signal) teardown.use(addAbortListener(signal, () => reject(signal.reason)))
    child.once('error', reject)
    child.once('close', async (code, exitSignal) => {
      const broken = (await cut) ?? null
      // An archive tells itself that it is whole.
      if (broken === null && (code === 0 || args[0] === 'cp')) {
        const bytes = stdout.bytes()
        return resolvePromise({
          bytes,
          truncated: bytes.length < stdout.total,
          totalBytes: stdout.total,
        })
      }
      const status = code === null ? `signal ${exitSignal ?? 'unknown'}` : `exit ${code}`
      // A failed `logs` stderr is the container's own output (secrets, PII): withheld, never an error message.
      const stderrText = stderrIsPayload ? '' : stderr.bytes().toString('utf8').trim()
      const detail = stderrIsPayload
        ? `${status} (container output withheld)`
        : stderrText || broken || status
      const message = `Docker command failed (${verb}): ${detail}`
      reject(new EngineArgvExitError(message, code, stderrText))
    })
  })
}

/** Best-effort exit-time reaping under `role`. An empty response leaves reconciliation to the next startup. */
export function runEngineArgvSyncAs(
  argv: readonly string[],
  role: SandboxRuleRole,
  timeoutMs: number,
  env: NodeJS.ProcessEnv,
): string {
  try {
    const args = [...argv]
    const { cli } = admitEngineArgv(args, role, env)
    const result = spawnSync(cli.binary, args, {
      env: cli.env,
      timeout: timeoutMs,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    if (result.error) throw result.error
    return result.status === 0 ? result.stdout : ''
  } catch (error) {
    console.warn(`[${role}] Synchronous Docker cleanup failed:`, error)
    return ''
  }
}

/** Lab exit-time reaping (`runEngineArgvSyncAs` under the `lab` role). */
export function runEngineArgvSync(
  argv: readonly string[],
  timeoutMs: number,
  env: NodeJS.ProcessEnv,
): string {
  return runEngineArgvSyncAs(argv, 'lab', timeoutMs, env)
}

function assertNever(value: never): never {
  throw new Error(`Unhandled sandbox-rule role ${JSON.stringify(value)}`)
}
