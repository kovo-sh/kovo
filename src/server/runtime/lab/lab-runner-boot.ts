/**
 * `LabRunner.startLabTarget` boot steps carved out of the `lab-runner.ts` facade: Compose parse (+ env synthesis),
 * pre-seed HTTP endpoint discovery, and c57 `t=0` boot-env resolution.
 *
 * The run's host loopback forwarder is bound BEFORE any target container launches, so the primary origin
 * (`http://127.0.0.1:<port>`) is known at `t=0`; {@link resolveLabBootEnv} substitutes `$ref(origin:<service>)` slots
 * in container env with it. Every other `$ref(…)` kind needs live apply state (minted secrets, captures) that does
 * not exist before boot, so it fails closed instead of reaching the container as a literal.
 */
import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { readRecipeRefs, seedDrift } from '../../../domain/seed-recipe.ts'
import { COMPOSE_PARSER_LIMITS, synthesizeComposeEnv } from '../../compose-parse.ts'
import type { ParsedComposeDocument } from '../../compose-parse.ts'
import { waitForHealthCheck } from '../../lab-proxy.ts'
import type { DockerRunner, LabConfig, LabServiceSpec } from '../../lab-proxy.ts'
import {
  LAB_SERVICE_MEMORY_DEFAULT_CEILING_BYTES,
  MAX_LAB_CONTAINER_MEMORY_BYTES,
  MAX_LAB_CONTAINER_NANO_CPUS,
  MAX_LAB_CONTAINER_PIDS,
} from '../../run-safety-budgets.ts'
import { parseDockerMemoryLimitMb } from './lab-proxy-compose.ts'
import { LAB_DB_VOLUMES_ENV } from './lab-proxy-spec.ts'
import { parseComposeInWorker } from '../sandbox/untrusted-compute-pool.ts'
import { writeLabProxyTarget } from './lab-proxy-relay.ts'
import { withLabContainerExitDiagnostics } from './lab-container-exit-diagnostics.ts'
import { safeResolveUnderRoot } from './lab-runner-repo-sandbox.ts'
import type { LaunchedLabService, StartLabTargetParams } from './lab-runner-types.ts'
import {
  LAB_HEALTH_PATH_DEFAULT,
  discoverLabHttpEndpoint,
  readImageExposedTcpPorts,
} from './oss-onboarder.ts'
import type { LabHttpEndpoint } from './oss-onboarder.ts'
import { SeedApplyDriftError } from './seed-apply-drift.ts'

/** Run event on the lab store; lab callers may hand a container-registry-only store (`LabContainerStore`). */
export function labRunEvent(
  storage: StartLabTargetParams['storage'],
  runId: string,
  kind: string,
  message: string,
  detail: Record<string, unknown>,
): void {
  if (typeof storage?.event === 'function') storage.event(runId, kind, message, detail)
}

/**
 * Boot env with every `$ref(origin:<service>)` slot replaced by its `t=0` origin. Values without a slot pass through
 * byte-identical; an unknown origin or any non-origin `$ref` kind throws the drift as a {@link SeedApplyDriftError}.
 */
export function resolveLabBootEnv(
  env: Readonly<Record<string, string>>,
  origins: ReadonlyMap<string, string>,
): Record<string, string> {
  const out = new Map<string, string>()
  for (const [key, value] of Object.entries(env)) {
    const path = `$boot.env.${key}`
    let resolved = value
    const refs = readRecipeRefs(value, path)
    if (!refs.ok) throw new SeedApplyDriftError(refs.error)
    for (const { ref } of refs.value) {
      const origin = ref.kind === 'origin' ? origins.get(ref.path) : undefined
      if (origin === undefined)
        throw new SeedApplyDriftError(
          seedDrift(
            'step',
            'REF_UNRESOLVED',
            path,
            `${ref.kind} ref is not resolvable at lab boot (t=0)`,
          ).error,
        )
      resolved = resolved.split(ref.raw).join(origin)
    }
    out.set(key, resolved)
  }
  return Object.fromEntries(out)
}

/** Read + parse the Compose file; required `${VAR}`s with no value get `.env.example` values or synthesized secrets. */
export async function parseLabCompose(
  params: StartLabTargetParams,
  labConfig: LabConfig,
  safeComposeEnv: Record<string, string | undefined>,
): Promise<ParsedComposeDocument | undefined> {
  const composeFile = labConfig.dockerComposeFile?.trim()
  if (!composeFile) return undefined
  const composePath = safeResolveUnderRoot(params.repoDir, composeFile)
  if (!existsSync(composePath)) {
    throw new Error(`Docker Compose file not found: ${labConfig.dockerComposeFile}`)
  }
  const composeYaml = readFileSync(composePath, 'utf8')
  const examplePath = safeResolveUnderRoot(
    params.repoDir,
    join(dirname(composeFile), '.env.example'),
  )
  const envExample =
    existsSync(examplePath) && statSync(examplePath).size <= COMPOSE_PARSER_LIMITS.maxBytes
      ? readFileSync(examplePath, 'utf8')
      : undefined
  // Per-run 256-bit seed: synthesized secrets are fresh per run and deterministic within it.
  const synthesis = synthesizeComposeEnv({
    composeYaml,
    env: safeComposeEnv,
    ...(envExample !== undefined ? { envExample } : {}),
    seed: randomBytes(32).toString('hex'),
  })
  if (synthesis.fromExample.length + synthesis.synthesized.length > 0) {
    labRunEvent(
      params.storage,
      params.runId,
      'lab.compose_env.synthesized',
      'Synthesized missing compose env vars',
      {
        fromExample: synthesis.fromExample.length,
        synthesized: synthesis.synthesized.length,
      },
    )
  }
  // Isolate untrusted compose YAML parsing inside bounded worker_threads pool (H-38).
  return parseComposeInWorker(composeYaml, { env: synthesis.env, signal: params.signal })
}

/**
 * Pre-seed image-agnostic endpoint discovery: configured port/path win, otherwise the `PORT` env default + image
 * `EXPOSE` ports at the root.
 */
export async function proveLabRuntime(
  docker: DockerRunner,
  params: StartLabTargetParams,
  input: {
    proxyDir: string
    primary: LaunchedLabService
    origin: string
    portCandidate: number
    explicitPort: number | undefined
    explicitHealthPath: string | undefined
    healthTimeoutMs: number
  },
): Promise<LabHttpEndpoint> {
  const exposed =
    input.explicitPort === undefined
      ? await readImageExposedTcpPorts(docker, input.primary.imageName, params.signal)
      : { ports: [], inspectFailed: false }
  const endpoint = await discoverLabHttpEndpoint({
    ports: [...new Set([input.portCandidate, ...exposed.ports])],
    healthPath: input.explicitHealthPath || LAB_HEALTH_PATH_DEFAULT,
    retarget: port => writeLabProxyTarget(input.proxyDir, input.primary.containerName, port),
    probe: (path, timeoutMs, startedAtMs) =>
      waitForHealthCheck(
        input.origin,
        path,
        timeoutMs,
        { kind: 'target', startedAtMs },
        params.signal,
      ),
    timeoutMs: input.healthTimeoutMs,
    signal: params.signal,
  }).catch(async (err: unknown) => {
    // A cold boot that never answers surfaces its container state + log tail before the stack is torn down.
    if (params.signal?.aborted) throw err
    throw await withLabContainerExitDiagnostics(docker, input.primary.containerName, err)
  })
  labRunEvent(
    params.storage,
    params.runId,
    'lab.http_endpoint.discovered',
    'Lab HTTP endpoint discovered',
    {
      attempts: endpoint.attempts,
      exposedPorts: exposed.ports.length,
      imageInspectFailed: exposed.inspectFailed,
      portFromConfig: input.explicitPort !== undefined,
      healthPathFromConfig: input.explicitHealthPath !== undefined,
      port: endpoint.port,
    },
  )
  return endpoint
}

/** Default (sidecar) and bounded resource limits for local-lab target containers; the primary default is larger. */
export const DEFAULT_LAB_MEMORY_LIMIT = '512m'
export const MAX_LAB_MEMORY_LIMIT_MB = LAB_SERVICE_MEMORY_DEFAULT_CEILING_BYTES / 1024 ** 2
export const DEFAULT_LAB_CPUS = '1.0'
export const MAX_LAB_CPUS = MAX_LAB_CONTAINER_NANO_CPUS / 1_000_000_000
// kovo-cap: physical:LAB_CONTAINER_PIDS (unset-default and operator-unset clamp of the cgroup pids ceiling)
export const DEFAULT_LAB_PIDS_LIMIT = 128
// kovo-cap: physical:LAB_CONTAINER_PIDS (operator-unset clamp of the cgroup pids ceiling)
export const MAX_LAB_PIDS_LIMIT = 512
/** Per-image build deadline when `labConfig.buildTimeoutMs` is unset (each Dockerfile build is bounded separately). */
export const DEFAULT_LAB_BUILD_TIMEOUT_MS = 120_000
export const DEFAULT_LAB_HEALTH_TIMEOUT_MS = 30_000
/** Whole-boot slack beyond builds + health: image pulls, proxy socket wait, container starts. */
const LAB_BOOT_OVERHEAD_MS = 120_000

/**
 * Whole-boot deadline for `startLabTarget`, derived from the operator's lab budgets so the outer boot signal never
 * aborts a build the per-build `buildTimeoutMs` still allows (every declared service may build its own image).
 */
export function labBootTimeoutMs(
  labConfig: Pick<LabConfig, 'buildTimeoutMs' | 'healthTimeoutMs' | 'services'>,
): number {
  const builds = Math.max(1, labConfig.services?.length ?? 0)
  return (
    builds * (labConfig.buildTimeoutMs ?? DEFAULT_LAB_BUILD_TIMEOUT_MS) +
    (labConfig.healthTimeoutMs ?? DEFAULT_LAB_HEALTH_TIMEOUT_MS) +
    LAB_BOOT_OVERHEAD_MS
  )
}

/** The most memory and PIDs one lab container may be given: the operator's `KOVO_LAB_MAX_*`, else the registered defaults. */
function labResourceCeilings(env: NodeJS.ProcessEnv): { memoryMb: number; pids: number } {
  const memoryMb = parseDockerMemoryLimitMb(env.KOVO_LAB_MAX_MEMORY_LIMIT)
  // Operator ceiling for real multi-service OSS stacks (JVM / worker pools), mirroring KOVO_LAB_MAX_MEMORY_LIMIT.
  const pids = Number(env.KOVO_LAB_MAX_PIDS_LIMIT)
  return {
    memoryMb: memoryMb
      ? Math.max(128, Math.min(MAX_LAB_CONTAINER_MEMORY_BYTES / 1024 ** 2, memoryMb))
      : MAX_LAB_MEMORY_LIMIT_MB,
    pids:
      Number.isInteger(pids) && pids > 0
        ? Math.max(32, Math.min(MAX_LAB_CONTAINER_PIDS, pids))
        : MAX_LAB_PIDS_LIMIT,
  }
}

/** One cgroup limit of a running container, as its engine reports it. */
export type ContainerQuota =
  | { readonly kind: 'limited'; readonly amount: number }
  | { readonly kind: 'unlimited' }

/** The cgroup limits a running container holds: memory in bytes, CPU in whole CPUs, and PIDs. */
export interface ContainerQuotas {
  readonly memoryBytes: ContainerQuota
  readonly cpus: ContainerQuota
  readonly pids: ContainerQuota
}

/** A live container's own limits as a lab container's: each clamped to its ceiling, an unlimited one at the ceiling. */
export function mirrorContainerQuotas(
  { memoryBytes, cpus, pids }: ContainerQuotas,
  env: NodeJS.ProcessEnv,
): LabServiceResourceLimits {
  const ceilings = labResourceCeilings(env)
  return resolveLabServiceResourceLimits(
    {
      memoryLimit:
        memoryBytes.kind === 'limited' ? `${memoryBytes.amount}b` : `${ceilings.memoryMb}m`,
      cpus: String(cpus.kind === 'limited' ? cpus.amount : MAX_LAB_CPUS),
      pidsLimit: pids.kind === 'limited' ? pids.amount : ceilings.pids,
    },
    {},
    env,
  )
}

export interface LabServiceResourceLimits {
  readonly memoryLimit: string
  readonly cpus: string
  readonly pidsLimit: number
}

/** Resolve bounded memory, CPU, and PIDs limits for a local-lab service container. */
export function resolveLabServiceResourceLimits(
  service: Pick<LabServiceSpec, 'memoryLimit' | 'cpus' | 'pidsLimit'>,
  labConfig: Pick<LabConfig, 'memoryLimit' | 'cpus' | 'pidsLimit'>,
  env: NodeJS.ProcessEnv,
): LabServiceResourceLimits {
  const { memoryMb: maxMemMb, pids: maxPids } = labResourceCeilings(env)
  const rawMemory = (service.memoryLimit ?? labConfig.memoryLimit ?? '').trim()
  const parsedMemMb = parseDockerMemoryLimitMb(rawMemory)
  const memoryLimit =
    parsedMemMb !== null
      ? `${Math.max(64, Math.min(maxMemMb, parsedMemMb))}m`
      : DEFAULT_LAB_MEMORY_LIMIT

  const rawCpus = Number((service.cpus ?? labConfig.cpus ?? '').trim())
  const fixedCpus = Math.max(0.25, Math.min(MAX_LAB_CPUS, rawCpus)).toFixed(2)
  const cpus =
    Number.isFinite(rawCpus) && rawCpus > 0
      ? fixedCpus.endsWith('.00')
        ? `${fixedCpus.slice(0, -3)}.0`
        : fixedCpus
      : DEFAULT_LAB_CPUS

  const rawPids = service.pidsLimit ?? labConfig.pidsLimit
  const pidsLimit =
    typeof rawPids === 'number' && Number.isFinite(rawPids) && rawPids > 0
      ? Math.max(32, Math.min(maxPids, Math.floor(rawPids)))
      : DEFAULT_LAB_PIDS_LIMIT

  return { memoryLimit, cpus, pidsLimit }
}

/**
 * DB backing of a lab service's writable data overlay. A seed-bound lab (`labConfig.seedRecipe`) puts its primary DB on
 * a named volume by default, so seeded object ids survive every `rebuildWithPatch` baseline clone; a patch swap keeps
 * the carried volume; `KOVO_LAB_DB_VOLUMES=1` opts an unseeded lab in; everything else stays on tmpfs.
 */
export function primaryDataBacking(input: {
  carried: boolean
  isPrimary: boolean
  labConfig: Pick<LabConfig, 'seedRecipe'>
  env: NodeJS.ProcessEnv
}): 'volume' | 'tmpfs' {
  if (input.carried) return 'volume'
  if (input.isPrimary && input.labConfig.seedRecipe !== undefined) return 'volume'
  return input.env[LAB_DB_VOLUMES_ENV] === '1' ? 'volume' : 'tmpfs'
}
