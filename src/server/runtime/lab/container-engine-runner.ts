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
import { err, isErr, mapResult, ok, unwrapOrThrow } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import { spawnDisposable, type DisposableChild } from '../disposable-handles.ts'
import {
  cachedWorkerPortabilityPlan,
  resolveWorkerDockerHost,
  workerDockerCliEnv,
  workerEngineCli,
  type EngineCli,
} from '../sandbox/worker-backend-portability.ts'
import {
  sqliteFilesShownBy,
  type SqliteFileQuery,
  type SqliteListing,
} from './lab-sqlite-archive.ts'
import { assertSandboxRuleArgv, type SandboxRuleRole } from './sandbox-rule.ts'
import { engineArgvError, type EngineArgvFailure } from './engine-argv-exit-error.ts'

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
export async function askEngineArgv(
  argv: readonly string[],
  signal: AbortSignal | undefined,
  role: SandboxRuleRole,
  env: NodeJS.ProcessEnv,
): Promise<Result<string, EngineArgvFailure>> {
  const logs = assertSandboxRuleArgv(argv, role) === 'logs'
  const maxBytes = logs ? TARGET_LOG_READ_MAX_BYTES : Number.POSITIVE_INFINITY
  return mapResult(await tailOf(argv, signal, role, env, maxBytes), out => {
    if (out.truncated)
      throw new Error(
        `Docker command failed (logs): output past ${maxBytes} bytes (${out.totalBytes} bytes)`,
      )
    return out.bytes.toString('utf8')
  })
}

/** {@link askEngineArgv} for a caller that only passes a failure on. */
export async function runEngineArgv(...command: Parameters<typeof askEngineArgv>): Promise<string> {
  return unwrapOrThrow(await askEngineArgv(...command), engineArgvError)
}

/** How an engine command ended, once its output was read. */
interface EngineArgvEnd {
  readonly verb: string
  readonly code: number | null
  readonly exitSignal: NodeJS.Signals | null
  readonly stderr: string
}

/**
 * Runs an admitted engine argv to its end, in a process group that is reaped then or on cancellation. `read` is handed the child
 * as it starts, and takes what it wants of its output.
 */
async function runToItsEnd(
  argv: readonly string[],
  signal: AbortSignal | undefined,
  role: SandboxRuleRole,
  env: NodeJS.ProcessEnv,
  maxStderrBytes: number,
  read: (child: DisposableChild['child'], verb: string) => void,
): Promise<EngineArgvEnd> {
  signal?.throwIfAborted()
  const args = [...argv]
  const { verb, cli } = admitEngineArgv(args, role, env)
  signal?.throwIfAborted()
  await using teardown = new AsyncDisposableStack()
  const { child } = spawnDisposable(teardown, cli.binary, args, {
    env: cli.env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const stderr = new TailBytes(maxStderrBytes)
  child.stderr?.on('data', (chunk: Buffer) => stderr.push(chunk))
  read(child, verb)
  return await new Promise<EngineArgvEnd>((resolvePromise, reject) => {
    if (signal) teardown.use(addAbortListener(signal, () => reject(signal.reason)))
    child.once('error', reject)
    child.once('close', (code, exitSignal) =>
      resolvePromise({ verb, code, exitSignal, stderr: stderr.bytes().toString('utf8').trim() }),
    )
  })
}

/** How a command that did not exit 0 failed; `why` stands in for a stderr that says nothing. */
function engineArgvFailure(
  { verb, code, exitSignal, stderr }: EngineArgvEnd,
  why: string | null,
): EngineArgvFailure {
  const status = code === null ? `signal ${exitSignal ?? 'unknown'}` : `exit ${code}`
  // A failed `logs` stderr is the container's own output (secrets, PII): withheld, never an error message.
  const isPayload = verb === 'logs'
  const detail = isPayload ? `${status} (container output withheld)` : stderr || why || status
  const message = `Docker command failed (${verb}): ${detail}`
  if (code === null) return { kind: 'killed', message }
  return { kind: 'exited', code, stderr: isPayload ? '' : stderr, message }
}

/**
 * `runEngineArgv` keeping only the newest `maxBytes` of output (and of the failure stderr): a long log streams through
 * a bounded tail-keep ring instead of buffering whole, and the cut is reported (`truncated`), never silent.
 */
export async function runEngineArgvTail(
  ...command: Parameters<typeof tailOf>
): Promise<EngineArgvTail> {
  return unwrapOrThrow(await tailOf(...command), engineArgvError)
}

async function tailOf(
  argv: readonly string[],
  signal: AbortSignal | undefined,
  role: SandboxRuleRole,
  env: NodeJS.ProcessEnv,
  maxBytes: number,
): Promise<Result<EngineArgvTail, EngineArgvFailure>> {
  const stdout = new TailBytes(maxBytes)
  const keep = (chunk: Buffer): void => stdout.push(chunk)
  const end = await runToItsEnd(argv, signal, role, env, maxBytes, (child, verb) => {
    child.stdout?.on('data', keep)
    // `logs` replays the container's stderr on the CLI's stderr: it is body output, merged in arrival order (`2>&1`).
    if (verb === 'logs') child.stderr?.on('data', keep)
  })
  if (end.code !== 0) return err(engineArgvFailure(end, null))
  const bytes = stdout.bytes()
  return ok({ bytes, truncated: bytes.length < stdout.total, totalBytes: stdout.total })
}

/**
 * The SQLite files that `query` shows, read from its output as it streams (`DbPlantExecutor.listSqliteFiles` of every executor over
 * an engine CLI): nothing of the output is kept but their names, so a listing or an archive of any length is read whole.
 */
export async function listSqliteFiles(
  query: SqliteFileQuery,
  signal: AbortSignal,
  env: NodeJS.ProcessEnv,
): Promise<SqliteListing> {
  let listing: Promise<Result<readonly string[], string>> = Promise.resolve(ok([]))
  const end = await runToItsEnd(query.argv, signal, 'lab', env, Number.POSITIVE_INFINITY, child => {
    listing = sqliteFilesShownBy(query, child.stdout!).then(ok, (why: unknown) =>
      err(why instanceof Error ? why.message : String(why)),
    )
  })
  const files = await listing
  if (isErr(files)) {
    if (end.code !== 0) return err(engineArgvFailure(end, files.error))
    const message = `Docker command failed (${end.verb}): ${end.stderr || files.error}`
    return err({ kind: 'cut_output', message })
  }
  // An archive tells itself that it is whole.
  if (end.code !== 0 && query.shows === 'heads') return err(engineArgvFailure(end, null))
  return files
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
