/**
 * Local-lab doctor (c58 M4-2): independent async probes run in parallel, each under its own `AbortSignal` bounded by
 * the operator's timeout. A probe that outlives the timeout reports `status: 'timeout'` (it is never awaited past
 * it); latency is reported as informational `durationMs` telemetry only — no pass/fail latency threshold.
 */
import { performance } from 'node:perf_hooks'
import { assertNever } from '../../../shared/run-status.ts'
import { isLocalLabAllowed } from '../../core/config/index.ts'
import {
  labBridgeIpv4Policy,
  probeContainerRuntimeProfile,
  resolveEngineEndpoint,
} from '../sandbox/container-runtime-profile.ts'
import type { EngineEndpoint, RuntimeProfileDeps } from '../sandbox/container-runtime-profile.ts'
import { dockerHostTargetsComposeProxy } from './lab-runner-base.ts'

export type DoctorProbeStatus = 'pass' | 'warn' | 'fail'
export type DoctorCheckStatus = DoctorProbeStatus | 'timeout'

/** What a probe concluded: measured facts plus an operator remediation when not `pass`. */
export type DoctorFinding =
  | { readonly status: 'pass'; readonly facts: Readonly<Record<string, unknown>> }
  | {
      readonly status: 'warn' | 'fail'
      readonly facts: Readonly<Record<string, unknown>>
      readonly remediation: string
    }

export interface DoctorProbe {
  readonly code: string
  /** Must honour `signal` (abort in-flight I/O); the runner stops waiting once it aborts either way. */
  readonly run: (signal: AbortSignal) => Promise<DoctorFinding>
}

export interface DoctorCheckResult {
  readonly code: string
  readonly status: DoctorCheckStatus
  readonly facts: Readonly<Record<string, unknown>>
  readonly remediation: string | null
  /** Informational wall-clock telemetry; never compared against a threshold. */
  readonly durationMs: number
}

export interface DoctorRunOptions {
  /** Operator-supplied per-probe timeout. */
  readonly timeoutMs: number
}

class DoctorProbeTimeout extends Error {
  constructor(code: string, timeoutMs: number) {
    super(`doctor probe ${code} exceeded the operator timeout (${timeoutMs} ms)`)
    this.name = 'DoctorProbeTimeout'
  }
}

async function runOne(probe: DoctorProbe, timeoutMs: number): Promise<DoctorCheckResult> {
  const started = performance.now()
  const controller = new AbortController()
  let timer: ReturnType<typeof setTimeout> | undefined
  const timedOut = new Promise<'timeout'>(resolve => {
    timer = setTimeout(() => {
      controller.abort(new DoctorProbeTimeout(probe.code, timeoutMs))
      resolve('timeout')
    }, timeoutMs)
  })
  const elapsed = () => Math.round(performance.now() - started)
  try {
    const outcome = await Promise.race([probe.run(controller.signal), timedOut])
    if (outcome === 'timeout') {
      return {
        code: probe.code,
        status: 'timeout',
        facts: { timeoutMs },
        remediation:
          `The ${probe.code} probe did not answer within ${timeoutMs} ms: check that the container engine socket ` +
          'is responsive (a stalled daemon or VM), or rerun with a larger timeout.',
        durationMs: elapsed(),
      }
    }
    return {
      code: probe.code,
      status: outcome.status,
      facts: outcome.facts,
      remediation: outcome.status === 'pass' ? null : outcome.remediation,
      durationMs: elapsed(),
    }
  } catch (error) {
    if (controller.signal.aborted) {
      return {
        code: probe.code,
        status: 'timeout',
        facts: { timeoutMs },
        remediation: `The ${probe.code} probe was aborted at the ${timeoutMs} ms operator timeout.`,
        durationMs: elapsed(),
      }
    }
    return {
      code: probe.code,
      status: 'fail',
      facts: { error: error instanceof Error ? `${error.name}: ${error.message}` : String(error) },
      remediation: `The ${probe.code} probe threw; fix the reported error and rerun the doctor.`,
      durationMs: elapsed(),
    }
  } finally {
    clearTimeout(timer)
  }
}

/** Run every probe concurrently, each bounded by `timeoutMs`; results keep the probes' order. */
export async function runDoctorChecks(
  probes: readonly DoctorProbe[],
  options: DoctorRunOptions,
): Promise<DoctorCheckResult[]> {
  if (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0) {
    throw new RangeError(`doctor timeoutMs must be a positive number (got ${options.timeoutMs})`)
  }
  return Promise.all(probes.map(probe => runOne(probe, options.timeoutMs)))
}

// ---------------------------------------------------------------------------------------------------------------
// Local-lab probes
// ---------------------------------------------------------------------------------------------------------------

function refusalFinding(endpoint: EngineEndpoint & { readonly kind: 'refused' }): DoctorFinding {
  if (dockerHostTargetsComposeProxy(endpoint.raw)) {
    return {
      status: 'fail',
      facts: { endpoint: endpoint.raw, code: 'LAB_REQUIRES_HOST_DOCKER' },
      remediation:
        'DOCKER_HOST targets the compose docker-proxy, whose allowlist denies the network/volume/build verbs the ' +
        'lab needs: run the local lab against a host engine Unix socket.',
    }
  }
  switch (endpoint.code) {
    case 'PLAINTEXT_TCP_ENGINE':
      return {
        status: 'fail',
        facts: { endpoint: endpoint.raw, code: endpoint.code },
        remediation:
          'Plaintext tcp:// engine endpoints (e.g. :2375) are unauthenticated: point DOCKER_HOST at a local ' +
          'unix:// engine socket.',
      }
    case 'UNTRUSTED_ENGINE_ENDPOINT':
    case 'UNSUPPORTED_ENGINE_ENDPOINT':
      return {
        status: 'fail',
        facts: { endpoint: endpoint.raw, code: endpoint.code, detail: endpoint.detail },
        remediation:
          'Point DOCKER_HOST (or the active Docker context) at a local unix:// engine socket.',
      }
    default:
      return assertNever(endpoint.code, 'Unhandled EngineEndpointRefusal')
  }
}

/** The local-lab doctor probe set: operator opt-in, engine endpoint, and the server-probed runtime profile. */
export function labDoctorProbes(deps: RuntimeProfileDeps): DoctorProbe[] {
  return [
    {
      code: 'local_lab_opt_in',
      run: async () =>
        isLocalLabAllowed(deps.env)
          ? { status: 'pass', facts: { allowLocalLab: true } }
          : {
              status: 'warn',
              facts: { allowLocalLab: false },
              remediation: 'Set KOVO_ALLOW_LOCAL_LAB=1 to let Kovo launch local-lab containers.',
            },
    },
    {
      code: 'engine_endpoint',
      run: async () => {
        const endpoint = resolveEngineEndpoint(deps)
        return endpoint.kind === 'refused'
          ? refusalFinding(endpoint)
          : { status: 'pass', facts: { endpoint: endpoint.raw, socketPath: endpoint.socketPath } }
      },
    },
    {
      code: 'engine_runtime_profile',
      run: async signal => {
        const probe = await probeContainerRuntimeProfile(deps, signal)
        switch (probe.kind) {
          case 'profiled':
            return {
              status: 'pass',
              facts: { ...probe.profile, labBridgeIpv4: labBridgeIpv4Policy(probe.profile).kind },
            }
          case 'refused':
            return refusalFinding(probe.endpoint)
          case 'unreachable':
            return {
              status: 'fail',
              facts: { socketPath: probe.socketPath, path: probe.path, error: probe.error },
              remediation: `Start the container engine and make sure ${probe.socketPath} is reachable by this user.`,
            }
          case 'unrecognized':
            return {
              status: 'fail',
              facts: { socketPath: probe.socketPath, components: probe.components },
              remediation:
                'The engine API reported neither a Docker Engine nor a Podman Engine component; use Docker 26+ ' +
                'or Podman with its Docker-compatible API service.',
            }
          default:
            return assertNever(probe, 'Unhandled RuntimeProfileProbe')
        }
      },
    },
  ]
}
