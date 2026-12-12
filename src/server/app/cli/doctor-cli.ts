/**
 * `kovo doctor --json` (c58 M5): run the agent-facing environment checks in parallel and print ONE redacted
 * `kovo.agent/v1` envelope (`emitAgentEnvelope`). Every probe gets its own abort signal bounded by the caller's
 * operator budget (`probeTimeoutMs`); a probe that times out is reported as `timeout`, never as a pass.
 *
 * Status algebra: every required check passes -> `ok` (0); a required check fails or times out -> `env_missing` (4);
 * a non-required failure or warning is surfaced as a warning only. The caller's own signal aborting -> `interrupted`.
 *
 * Side effects (container engine CLI, filesystem) are injected ports ({@link DoctorCliPorts}) so the command is
 * testable at `$0` and the dispatcher (`scripts/cli.ts`) owns the concrete spawn.
 */
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import type {
  AgentEnvelope,
  AgentRemediation,
  AgentWarning,
} from '../../../shared/agent-contract/index.ts'
import { LAB_BOOT_SPEC_PATH, labBootSpecSchema } from '../../../shared/agent-contract/index.ts'
import { isLocalLabAllowed } from '../../core/config/index.ts'
import type { ConfigEnv } from '../../core/config/schema.ts'
import { resolveKovoDataDir } from '../../core/config/kovo-paths.ts'
import { type AgentEnvelopeSink, emitAgentEnvelope } from './agent-envelope.ts'

const COMMAND = 'kovo doctor'

/** One probe outcome; a non-pass names the exact fix (`command` is a mechanical `kovo ...`/shell fix, else `null`). */
export type DoctorFinding =
  | { readonly status: 'pass'; readonly detail: string }
  | {
      readonly status: 'warn' | 'fail'
      readonly detail: string
      readonly remediation: string
      readonly command: string | null
    }

export interface DoctorProbe {
  /** Stable snake_case check code (envelope `warnings[].code` / `remediation[].code`). */
  readonly code: string
  /** A required check failing makes the environment unusable (`env_missing`). */
  readonly required: boolean
  readonly run: (signal: AbortSignal) => Promise<DoctorFinding>
}

export interface DoctorCheckResult {
  readonly code: string
  readonly required: boolean
  readonly status: 'pass' | 'warn' | 'fail' | 'timeout'
  readonly detail: string
  readonly durationMs: number
}

interface DoctorRunBudget {
  /** Operator wall-clock budget per probe (ms); must be positive. */
  readonly probeTimeoutMs: number
  /** Caller cancellation (Ctrl-C); aborts every in-flight probe. */
  readonly signal: AbortSignal
  readonly now: () => number
}

/** Run every probe in parallel, each under its own timeout; results keep probe order. A thrown probe is a `fail`. */
export async function runDoctorChecks(
  probes: readonly DoctorProbe[],
  budget: DoctorRunBudget,
): Promise<{ results: DoctorCheckResult[]; findings: Map<string, DoctorFinding> }> {
  if (!(budget.probeTimeoutMs > 0))
    throw new RangeError('doctor probeTimeoutMs must be a positive budget')
  const findings = new Map<string, DoctorFinding>()
  const results = await Promise.all(
    probes.map(async (probe): Promise<DoctorCheckResult> => {
      const startedAt = budget.now()
      const timeout = AbortSignal.timeout(budget.probeTimeoutMs)
      const signal = AbortSignal.any([budget.signal, timeout])
      const settled = await raceAbort(probe.run(signal), signal).then(
        finding => ({ kind: 'finding' as const, finding }),
        (err: unknown) => ({ kind: 'error' as const, err }),
      )
      const durationMs = Math.max(0, budget.now() - startedAt)
      const base = { code: probe.code, required: probe.required, durationMs }
      if (settled.kind === 'finding') {
        findings.set(probe.code, settled.finding)
        return { ...base, status: settled.finding.status, detail: settled.finding.detail }
      }
      if (timeout.aborted && !budget.signal.aborted) {
        return { ...base, status: 'timeout', detail: `probe exceeded ${budget.probeTimeoutMs}ms` }
      }
      const reason = settled.err instanceof Error ? settled.err.message : String(settled.err)
      return { ...base, status: 'fail', detail: `probe error: ${reason}` }
    }),
  )
  return { results, findings }
}

function raceAbort<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason)
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason)
    signal.addEventListener('abort', onAbort, { once: true })
    work.then(
      value => (signal.removeEventListener('abort', onAbort), resolve(value)),
      (err: unknown) => (signal.removeEventListener('abort', onAbort), reject(err)),
    )
  })
}

// ------------------------------------------------------------------------------------------------ default probes

/** Host side effects the default probes need; the dispatcher binds the real process / filesystem. */
export interface DoctorProbePorts {
  readonly env: ConfigEnv
  /** Repo the agent runs `kovo` from (its `.kovo/lab-boot.json` is validated). */
  readonly repoDir: string
  /** UTF-8 file text, `null` when the file does not exist (any other read error throws). */
  readonly readText: (path: string) => Promise<string | null>
  /** Whether `dir` exists (or can be created) and is writable by this user. */
  readonly dirWritable: (dir: string) => Promise<boolean>
  /** Container engine CLI (`docker <args>`); `exitCode: null` when the binary is missing or was killed. */
  readonly containerEngine: (
    args: readonly string[],
    signal: AbortSignal,
  ) => Promise<{ readonly exitCode: number | null; readonly stdout: string }>
}

const pass = (detail: string): DoctorFinding => ({ status: 'pass', detail })

/** The agent-facing environment checks: container engine, data dir, local-lab opt-in, `.kovo/lab-boot.json`. */
export function createDoctorProbes(ports: DoctorProbePorts): DoctorProbe[] {
  return [
    {
      code: 'container_engine',
      required: true,
      run: async signal => {
        const res = await ports.containerEngine(['info', '--format', '{{.ServerVersion}}'], signal)
        const version = res.stdout.trim()
        if (res.exitCode === 0 && version) return pass(`container engine server ${version}`)
        return {
          status: 'fail',
          detail: `container engine unreachable (exit ${res.exitCode ?? 'none'})`,
          remediation:
            'Install and start Docker (26+) and make its socket reachable for this user.',
          command: 'docker info',
        }
      },
    },
    {
      code: 'data_dir',
      required: true,
      run: async () => {
        const dir = resolveKovoDataDir(ports.env)
        if (await ports.dirWritable(dir)) return pass(`data dir ${dir} is writable`)
        return {
          status: 'fail',
          detail: `data dir ${dir} is not writable`,
          remediation: 'Point KOVO_DATA_DIR at a writable directory owned by this user.',
          command: null,
        }
      },
    },
    {
      code: 'local_lab_opt_in',
      required: false,
      run: async () =>
        isLocalLabAllowed(ports.env)
          ? pass('loopback lab targets are allowed')
          : {
              status: 'warn',
              detail: 'loopback lab targets are refused (KOVO_ALLOW_LOCAL_LAB is not set)',
              remediation: 'Set KOVO_ALLOW_LOCAL_LAB=1 to scan or retest a local lab.',
              command: null,
            },
    },
    {
      code: 'lab_boot_spec',
      required: false,
      run: async () =>
        labBootSpecFinding(await ports.readText(join(ports.repoDir, LAB_BOOT_SPEC_PATH))),
    },
  ]
}

function labBootSpecFinding(text: string | null): DoctorFinding {
  if (text === null) {
    return {
      status: 'warn',
      detail: `${LAB_BOOT_SPEC_PATH} not found`,
      remediation: `Add ${LAB_BOOT_SPEC_PATH} (mode managed or attached) so kovo can boot or attach the lab.`,
      command: null,
    }
  }
  const parsed = parseJsonText(text)
  if (!parsed.ok) return invalidLabBootSpec(parsed.error)
  const spec = labBootSpecSchema.safeParse(parsed.value)
  if (spec.success) return pass(`${LAB_BOOT_SPEC_PATH} is valid (mode ${spec.data.mode})`)
  return invalidLabBootSpec(spec.error.issues[0]?.message ?? 'schema mismatch')
}

function invalidLabBootSpec(issue: string): DoctorFinding {
  return {
    status: 'fail',
    detail: `${LAB_BOOT_SPEC_PATH} is invalid: ${issue}`,
    remediation: `Fix ${LAB_BOOT_SPEC_PATH} to match the kovo.lab-boot/v1 schema.`,
    command: null,
  }
}

function parseJsonText(text: string): { ok: true; value: unknown } | { ok: false; error: string } {
  try {
    return { ok: true, value: JSON.parse(text) as unknown }
  } catch (err) {
    if (err instanceof SyntaxError) return { ok: false, error: err.message }
    throw err
  }
}

// ------------------------------------------------------------------------------------------------ command

export interface DoctorCliPorts extends DoctorRunBudget {
  readonly probes: readonly DoctorProbe[]
  readonly sink: AgentEnvelopeSink
}

/** `kovo doctor [--json]`: the envelope is the only output; the process exit code is its `exitCode`. */
export async function runDoctorCli(
  argv: readonly string[],
  ports: DoctorCliPorts,
): Promise<AgentEnvelope> {
  const startedAt = ports.now()
  const telemetry = () => ({ durationMs: Math.max(0, ports.now() - startedAt), runId: null })
  try {
    parseArgs({ args: [...argv], options: { json: { type: 'boolean' } }, strict: true })
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    return emitAgentEnvelope(
      {
        command: COMMAND,
        status: 'usage',
        data: { checks: [] },
        warnings: [{ code: 'usage', message: err.message }],
        remediation: [
          { code: 'usage', message: 'Usage: kovo doctor [--json]', command: 'kovo doctor --json' },
        ],
        telemetry: telemetry(),
      },
      ports.sink,
    )
  }
  const { results, findings } = await runDoctorChecks(ports.probes, ports)
  const warnings: AgentWarning[] = []
  const remediation: AgentRemediation[] = []
  for (const result of results) {
    if (result.status === 'pass') continue
    warnings.push({ code: result.code, message: `${result.status}: ${result.detail}` })
    const finding = findings.get(result.code)
    if (finding && finding.status !== 'pass') {
      remediation.push({
        code: result.code,
        message: finding.remediation,
        command: finding.command,
      })
    }
  }
  const requiredBroken = results.some(
    r => r.required && (r.status === 'fail' || r.status === 'timeout'),
  )
  const status = ports.signal.aborted ? 'interrupted' : requiredBroken ? 'env_missing' : 'ok'
  return emitAgentEnvelope(
    {
      command: COMMAND,
      status,
      data: { checks: results.map(r => ({ ...r })) },
      warnings,
      remediation,
      telemetry: telemetry(),
    },
    ports.sink,
  )
}
