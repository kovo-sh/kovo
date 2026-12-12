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
import { collectRecipeRefs } from '../../../domain/seed-recipe.ts'
import { COMPOSE_PARSER_LIMITS, synthesizeComposeEnv } from '../../compose-parse.ts'
import type { ParsedComposeDocument } from '../../compose-parse.ts'
import { waitForHealthCheck } from '../../lab-proxy.ts'
import type { DockerRunner, LabConfig } from '../../lab-proxy.ts'
import { parseComposeInWorker } from '../sandbox/untrusted-compute-pool.ts'
import { writeLabProxyTarget } from './lab-proxy-relay.ts'
import { withLabDiscoveryTimeoutDiagnostics } from './lab-runner-base.ts'
import { safeResolveUnderRoot } from './lab-runner-repo-sandbox.ts'
import type { LaunchedLabService, StartLabTargetParams } from './lab-runner-types.ts'
import {
  LAB_HEALTH_PATH_CANDIDATES,
  discoverLabHttpEndpoint,
  readImageExposedTcpPorts,
} from './oss-onboarder.ts'
import type { LabHttpEndpoint } from './oss-onboarder.ts'
import { seedDrift } from './seed-apply.ts'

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
 * byte-identical; an unknown origin or any non-origin `$ref` kind throws typed `REF_UNRESOLVED` drift.
 */
export function resolveLabBootEnv(
  env: Readonly<Record<string, string>>,
  origins: ReadonlyMap<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [key, value] of Object.entries(env)) {
    const path = `$boot.env.${key}`
    let resolved = value
    for (const { ref } of collectRecipeRefs(value, path)) {
      const origin = ref.kind === 'origin' ? origins.get(ref.path) : undefined
      if (origin === undefined)
        throw seedDrift(
          'step',
          'REF_UNRESOLVED',
          path,
          `${ref.kind} ref is not resolvable at lab boot (t=0)`,
        )
      resolved = resolved.split(ref.raw).join(origin)
    }
    out[key] = resolved
  }
  return out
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
 * `EXPOSE` ports x the path set.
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
    paths: input.explicitHealthPath ? [input.explicitHealthPath] : LAB_HEALTH_PATH_CANDIDATES,
    retarget: port => writeLabProxyTarget(input.proxyDir, input.primary.containerName, port),
    probe: (path, timeoutMs, startedAtMs) =>
      waitForHealthCheck(input.origin, path, timeoutMs, startedAtMs, params.signal),
    timeoutMs: input.healthTimeoutMs,
    signal: params.signal,
  }).catch(async (err: unknown) => {
    // A cold boot that never answers surfaces its container state + log tail before the stack is torn down.
    if (params.signal?.aborted) throw err
    throw await withLabDiscoveryTimeoutDiagnostics(docker, input.primary.containerName, err)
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
