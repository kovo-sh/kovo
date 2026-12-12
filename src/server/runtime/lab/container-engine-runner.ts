/**
 * The ONE lab container-engine spawn choke point: every engine argv is admitted by the SANDBOX-RULE default-deny
 * grammar (`assertSandboxRuleArgv`) before the engine CLI is spawned, and each admitted argv increments
 * `lab.sandbox_rule.allowlist_checked`. A rejected argv throws before any process exists.
 */
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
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

const CONTAINER_ENGINE_BINARY = 'docker'

/** Engine CLI env, restricted to a local Unix-socket endpoint (never a TCP / SSH daemon). */
function engineEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const cliEnv = dockerEnv(env)
  if (!/^unix:\/\/\/[^/?#\r\n][^?#\r\n]*$/.test(cliEnv.DOCKER_HOST ?? '')) {
    throw new Error('SANDBOX-RULE: the container engine endpoint must be a local Unix socket.')
  }
  return cliEnv
}

/** Validate `request.argv` against the SANDBOX-RULE grammar, count it, then spawn the engine CLI (stdio piped). */
export function spawnEngineArgv(request: EngineArgvRequest): ChildProcessWithoutNullStreams {
  request.signal.throwIfAborted()
  assertSandboxRuleArgv(request.verb, request.argv, request.role)
  const env = engineEnv(request.env)
  request.telemetry.count('lab.sandbox_rule.allowlist_checked', 1)
  return spawn(CONTAINER_ENGINE_BINARY, [...request.argv], {
    signal: request.signal,
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  })
}

/** Run an admitted engine argv to completion; resolves stdout, rejects with stderr (or the exit status). */
export function runEngineArgv(request: EngineArgvRequest): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    const proc = spawnEngineArgv(request)
    proc.stdin.end()
    const stdoutChunks: Buffer[] = []
    const stderrChunks: Buffer[] = []
    proc.stdout.on('data', (chunk: Buffer) => stdoutChunks.push(chunk))
    proc.stderr.on('data', (chunk: Buffer) => stderrChunks.push(chunk))
    proc.once('error', err => reject(request.signal.aborted ? request.signal.reason : err))
    proc.once('close', (code, signal) => {
      if (code === 0) {
        resolvePromise(Buffer.concat(stdoutChunks).toString('utf8'))
        return
      }
      const stderr = Buffer.concat(stderrChunks).toString('utf8').trim()
      const status = code === null ? `signal ${signal ?? 'unknown'}` : `exit ${code}`
      reject(
        new Error(
          `Container engine command failed (${request.argv.slice(0, 3).join(' ')}): ${stderr || status}`,
        ),
      )
    })
  })
}
