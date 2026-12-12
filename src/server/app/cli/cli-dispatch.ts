/**
 * Agent-facing `kovo` subcommand dispatch (c58 Wave 2c): `kovo doctor --json`, `kovo auth capture <url> --json`,
 * `kovo retest --wait --json` and `kovo agent-help`. `scripts/cli.ts` routes these here ahead of the `kovo scan`
 * parser; each prints exactly ONE redacted `kovo.agent/v1` envelope (`emitAgentEnvelope`) and its exit code is the
 * envelope's `exitCode`. A failure while binding the host ports is itself an `error` envelope, never a bare stack.
 *
 * This module is the composition root for the commands' injected ports: the container engine goes through the
 * SANDBOX-RULE runner (`runEngineArgv`), env reads through `runtimeConfigEnv()`, and the model-source doctor probe
 * resolves the per-invocation env model profile in memory (`resolveInMemoryEnvModelProfile`) — it never writes a
 * credential to disk.
 */
import { constants as fsConstants, existsSync } from 'node:fs'
import { access, readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import type { AgentExitCode } from '../../../shared/agent-contract/index.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { readModelEnvBootstrapConfig, runtimeConfigEnv } from '../../core/config/index.ts'
import { kovoCredentialsDir, resolveKovoDataDir } from '../../core/config/kovo-paths.ts'
import type { ConfigEnv } from '../../core/config/schema.ts'
import type { NamedSecret } from '../../redact.ts'
import { loadGate6ProveArtifact } from '../../remediation/patch-workflow-gate6-prove.ts'
import { runEngineArgv } from '../../runtime/lab/container-engine-runner.ts'
import { resolveInMemoryEnvModelProfile } from '../../runtime/llm/env-model-bootstrap.ts'
import { privateModelProfiles } from '../../runtime/llm/model-settings.ts'
import { Store } from '../../store.ts'
import { type AgentEnvelopeSink, emitAgentEnvelope } from './agent-envelope.ts'
import { detectAuthCaptureDisplay, runAuthCaptureCli } from './auth-capture-cli.ts'
import {
  createDoctorProbes,
  type DoctorFinding,
  type DoctorProbe,
  runDoctorCli,
} from './doctor-cli.ts'
import { runRetestCli } from './retest-cli.ts'

/** Wall-clock budget for each `kovo doctor` probe (the engine `info` round trip dominates). */
const DOCTOR_PROBE_TIMEOUT_MS = 15_000
const AGENT_SKILL_URL = new URL('../../../../docs/agent/SKILL.md', import.meta.url)
const AGENT_SKILL_REL = 'docs/agent/SKILL.md'

const AGENT_COMMANDS = Object.freeze({
  doctor: 'kovo doctor',
  auth: 'kovo auth capture',
  retest: 'kovo retest',
  'agent-help': 'kovo agent-help',
} as const)
type AgentCommand = keyof typeof AGENT_COMMANDS

/** Process I/O the dispatcher writes to; `scripts/cli.ts` binds `process.stdout` and the operator abort signal. */
export interface AgentCliIo {
  readonly stdout: { write(chunk: string): unknown }
  readonly signal: AbortSignal
}

function isAgentCommand(name: string | undefined): name is AgentCommand {
  return name !== undefined && Object.hasOwn(AGENT_COMMANDS, name)
}

/** Every exact provider key this invocation can see, so no envelope can echo one. */
function envModelSecrets(env: ConfigEnv): NamedSecret[] {
  return readModelEnvBootstrapConfig(env).providerKeys.map(k => ({
    value: k.key.reveal(),
    placeholder: `[redacted:${k.envKey}]`,
  }))
}

async function readTextOrNull(path: string): Promise<string | null> {
  try {
    return await readFile(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/** Writable when the nearest existing ancestor is writable by this user (the dir is created `0700` on first use). */
async function dirWritable(dir: string): Promise<boolean> {
  let probe = dir
  while (!existsSync(probe) && dirname(probe) !== probe) probe = dirname(probe)
  return access(probe, fsConstants.W_OK).then(
    () => true,
    () => false,
  )
}

/** The saved, credential-resolved model profiles of an EXISTING data dir (a missing store is never created here). */
function savedModelProfiles(dataDir: string) {
  if (!existsSync(join(dataDir, 'kovo.sqlite'))) return []
  const store = new Store(dataDir, { autoRecover: false })
  try {
    return privateModelProfiles(store)
  } finally {
    store.close()
  }
}

/** Which model source a model-backed step would use; key NAMES only, never values. */
function modelSourceProbe(env: ConfigEnv): DoctorProbe {
  return {
    code: 'model_source',
    required: false,
    run: async (): Promise<DoctorFinding> => {
      const outcome = resolveInMemoryEnvModelProfile(
        env,
        savedModelProfiles(resolveKovoDataDir(env)),
      )
      const shadowed = outcome.telemetry.envKeysShadowed
      const shadowNote = shadowed.length ? `; shadowed: ${shadowed.join(', ')}` : ''
      switch (outcome.kind) {
        case 'env_in_memory':
          return {
            status: 'pass',
            detail: `${outcome.telemetry.precedence}: ${outcome.provider} key from env, in memory for this invocation only${shadowNote}`,
          }
        case 'saved_profiles':
          return {
            status: 'pass',
            detail: `${outcome.telemetry.precedence}: ${outcome.profiles.length} saved profile(s)${shadowNote}`,
          }
        case 'invalid_env':
          return {
            status: 'fail',
            detail: `invalid model env (${outcome.reason}): ${outcome.detail}`,
            remediation: 'Fix the provider key / KOVO_MODEL env pair named above.',
            command: null,
          }
        case 'unconfigured':
          return {
            status: 'warn',
            detail: 'no model source: model-backed steps exit env_missing ($0 steps still run)',
            remediation:
              'Export OPENROUTER_API_KEY / ANTHROPIC_API_KEY (or OPENAI_API_KEY / GEMINI_API_KEY with KOVO_MODEL).',
            command: null,
          }
        default:
          return assertNever(outcome)
      }
    },
  }
}

async function containerEngine(
  args: readonly string[],
  signal: AbortSignal,
  env: ConfigEnv,
): Promise<{ exitCode: number | null; stdout: string }> {
  try {
    return { exitCode: 0, stdout: await runEngineArgv(args, signal, 'lab', { ...env }) }
  } catch (err) {
    if (signal.aborted) throw err
    return { exitCode: (err as NodeJS.ErrnoException).code === 'ENOENT' ? null : 1, stdout: '' }
  }
}

async function runDoctor(
  argv: readonly string[],
  io: AgentCliIo,
  sink: AgentEnvelopeSink,
  env: ConfigEnv,
) {
  const probes = createDoctorProbes({
    env,
    repoDir: process.cwd(),
    readText: readTextOrNull,
    dirWritable,
    containerEngine: (args, signal) => containerEngine(args, signal, env),
  })
  return runDoctorCli(argv, {
    probes: [...probes, modelSourceProbe(env)],
    sink,
    signal: io.signal,
    now: Date.now,
    probeTimeoutMs: DOCTOR_PROBE_TIMEOUT_MS,
  })
}

async function runAuth(
  argv: readonly string[],
  io: AgentCliIo,
  sink: AgentEnvelopeSink,
  env: ConfigEnv,
) {
  return runAuthCaptureCli(argv, {
    display: detectAuthCaptureDisplay(env, process.platform),
    browser: {
      // The hardened Chromium launcher is headless + egress-proxied only; a headed capture never bypasses it.
      capture: async () => {
        throw new Error(
          'headed browser capture is not available from the CLI in this build; capture the persona from the ' +
            'dashboard auth-capture flow instead',
        )
      },
    },
    credentialsDir: kovoCredentialsDir(resolveKovoDataDir(env)),
    signal: io.signal,
    sink,
    now: Date.now,
  })
}

async function runRetest(
  argv: readonly string[],
  io: AgentCliIo,
  sink: AgentEnvelopeSink,
  env: ConfigEnv,
) {
  const dataDir = resolveKovoDataDir(env)
  return runRetestCli(argv, {
    artifactOrigin: async (runId, findingId) => {
      if (!existsSync(join(dataDir, 'kovo.sqlite'))) return null
      const store = new Store(dataDir, { autoRecover: false })
      try {
        return loadGate6ProveArtifact(store, runId, findingId)?.targetOrigin ?? null
      } finally {
        store.close()
      }
    },
    retest: async () => {
      throw new Error(
        'single-finding $0 retest is not exposed to the CLI in this build; run Verify Fix for the finding from ' +
          'the dashboard',
      )
    },
    signal: io.signal,
    sink,
    now: Date.now,
  })
}

/** `kovo agent-help`: the canonical agent guide verbatim (markdown), or wrapped in an envelope with `--json`. */
async function runAgentHelp(argv: readonly string[], io: AgentCliIo, sink: AgentEnvelopeSink) {
  const startedAt = Date.now()
  const telemetry = () => ({ durationMs: Math.max(0, Date.now() - startedAt), runId: null })
  let json: boolean
  try {
    json =
      parseArgs({ args: [...argv], options: { json: { type: 'boolean' } }, strict: true }).values
        .json === true
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    return emitAgentEnvelope(
      {
        command: AGENT_COMMANDS['agent-help'],
        status: 'usage',
        data: { path: AGENT_SKILL_REL },
        warnings: [{ code: 'usage', message: err.message }],
        remediation: [
          { code: 'usage', message: 'Usage: kovo agent-help [--json]', command: 'kovo agent-help' },
        ],
        telemetry: telemetry(),
      },
      sink,
    ).exitCode
  }
  const markdown = await readFile(fileURLToPath(AGENT_SKILL_URL), 'utf8')
  if (!json) {
    io.stdout.write(markdown.endsWith('\n') ? markdown : `${markdown}\n`)
    return 0
  }
  return emitAgentEnvelope(
    {
      command: AGENT_COMMANDS['agent-help'],
      status: 'ok',
      data: { path: AGENT_SKILL_REL, markdown },
      warnings: [],
      remediation: [],
      telemetry: telemetry(),
    },
    sink,
  ).exitCode
}

async function runAgentCommand(
  command: AgentCommand,
  argv: readonly string[],
  io: AgentCliIo,
  sink: AgentEnvelopeSink,
): Promise<AgentExitCode> {
  const env = runtimeConfigEnv()
  switch (command) {
    case 'doctor':
      return (await runDoctor(argv, io, sink, env)).exitCode
    case 'auth':
      return (await runAuth(argv, io, sink, env)).exitCode
    case 'retest':
      return (await runRetest(argv, io, sink, env)).exitCode
    case 'agent-help':
      return runAgentHelp(argv, io, sink)
    default:
      return assertNever(command)
  }
}

/**
 * Route `argv` to an agent-facing subcommand; `null` when `argv[0]` is not one (the caller falls through to
 * `kovo scan`). `auth` keeps its `capture` positional so the command module validates the full subcommand.
 */
export async function dispatchAgentCli(
  argv: readonly string[],
  io: AgentCliIo,
): Promise<AgentExitCode | null> {
  const [name, ...rest] = argv
  if (!isAgentCommand(name)) return null
  const startedAt = Date.now()
  const sink: AgentEnvelopeSink = {
    stdout: io.stdout,
    secrets: envModelSecrets(runtimeConfigEnv()),
  }
  try {
    return await runAgentCommand(name, rest, io, sink)
  } catch (err) {
    const interrupted = io.signal.aborted
    return emitAgentEnvelope(
      {
        command: AGENT_COMMANDS[name],
        status: interrupted ? 'interrupted' : 'error',
        data: {},
        warnings: [
          {
            code: interrupted ? 'interrupted' : 'host_error',
            message: err instanceof Error ? err.message : String(err),
          },
        ],
        remediation: [],
        telemetry: { durationMs: Math.max(0, Date.now() - startedAt), runId: null },
      },
      sink,
    ).exitCode
  }
}
