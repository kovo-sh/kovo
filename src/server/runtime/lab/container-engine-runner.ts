/**
 * The ONE lab container-engine spawn choke point: every engine argv is admitted by the SANDBOX-RULE default-deny
 * grammar (`assertSandboxRuleArgv`) before the engine CLI is spawned, and each admitted argv increments
 * `lab.sandbox_rule.allowlist_checked`. A rejected argv throws before any process exists.
 */
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import { spawnDisposable, type DisposableChild } from '../disposable-handles.ts'
import { dockerEnv } from '../sandbox/worker-backend.ts'
import {
  assertSandboxRuleArgv,
  type SandboxRuleRole,
  type SandboxRuleVerb,
} from './sandbox-rule.ts'

export type SandboxRuleCounter = 'lab.sandbox_rule.allowlist_checked'

/** Counter sink (shape-compatible with `RunGraph.trace.count`) the choke point reports admitted argvs to. */
export interface SandboxRuleTelemetry {
  count(counter: SandboxRuleCounter, by: number): void
}

export interface EngineArgvRequest {
  readonly verb: SandboxRuleVerb
  /** Full engine argv (optional `--config <dir>`, the verb, then its arguments); never shell-joined. */
  readonly argv: readonly string[]
  readonly role: SandboxRuleRole
  readonly signal: AbortSignal
  readonly telemetry: SandboxRuleTelemetry
  /** Process env the engine CLI env (validated `DOCKER_HOST`, CLI config, `PATH`) is derived from. */
  readonly env: NodeJS.ProcessEnv
}

export interface EngineSpawnRequest extends EngineArgvRequest {
  /** Owns the engine CLI process group: its deferred step SIGTERMs (then SIGKILLs) the group. */
  readonly teardown: TeardownHost
}

const CONTAINER_ENGINE_BINARY = 'docker'

/** Engine CLI env, restricted to a local Unix-socket endpoint (never a TCP / SSH daemon). */
function engineEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const cliEnv = dockerEnv(env)
  if (!/^unix:\/\/\/[^/?#\r\n][^?#\r\n]*$/.test(cliEnv.DOCKER_HOST ?? '')) {
    throw new Error('SANDBOX-RULE: the container engine endpoint must be a local Unix socket.')
  }
  return cliEnv
}

/**
 * Validate `request.argv` against the SANDBOX-RULE grammar, count it, then spawn the engine CLI (stdio piped) in its
 * own process group bound to `request.teardown`.
 */
export function spawnEngineArgv(request: EngineSpawnRequest): DisposableChild {
  request.signal.throwIfAborted()
  assertSandboxRuleArgv(request.verb, request.argv, request.role)
  const env = engineEnv(request.env)
  request.telemetry.count('lab.sandbox_rule.allowlist_checked', 1)
  return spawnDisposable(request.teardown, CONTAINER_ENGINE_BINARY, request.argv, {
    signal: request.signal,
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  })
}

/** Run an admitted engine argv to completion; resolves stdout, rejects with stderr (or the exit status). */
export async function runEngineArgv(request: EngineArgvRequest): Promise<string> {
  const teardown: Array<() => void | Promise<void>> = []
  const { child, killGroup } = spawnEngineArgv({
    ...request,
    teardown: { defer: step => void teardown.push(step) },
  })
  // An abort-time kill failure resurfaces from the `finally` teardown below (it re-runs the same group kill).
  const onAbort = (): void => void killGroup('SIGTERM').catch(() => undefined)
  request.signal.addEventListener('abort', onAbort, { once: true })
  const stdoutChunks: Buffer[] = []
  const stderrChunks: Buffer[] = []
  child.stdin?.end()
  child.stdout?.on('data', (chunk: Buffer) => stdoutChunks.push(chunk))
  child.stderr?.on('data', (chunk: Buffer) => stderrChunks.push(chunk))
  try {
    return await new Promise<string>((resolvePromise, reject) => {
      child.once('error', err => reject(request.signal.aborted ? request.signal.reason : err))
      child.once('close', (code, signal) => {
        if (request.signal.aborted) return reject(request.signal.reason)
        if (code === 0) return resolvePromise(Buffer.concat(stdoutChunks).toString('utf8'))
        const stderr = Buffer.concat(stderrChunks).toString('utf8').trim()
        const status = code === null ? `signal ${signal ?? 'unknown'}` : `exit ${code}`
        reject(new Error(`Container engine command failed (${request.verb}): ${stderr || status}`))
      })
    })
  } finally {
    request.signal.removeEventListener('abort', onAbort)
    for (const step of teardown.splice(0)) await step()
  }
}
