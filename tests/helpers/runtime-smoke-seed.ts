/**
 * Seed PASSING one-container runtime smokes (scripts/lib/runtime-smoke-gate.mts, the production ledger writer) for
 * `nodes` in `env`'s state dir, so fleet placement (warm-farm-placement `reserveSlot`) admits them. Each record names
 * the engine its declared `sandboxRuntime` drives and the worker image `env` boots: exactly what a real
 * `kovo-runtime-smoke.mts --record` pass stores.
 */
import type { SandboxRuntime } from '../../scripts/lib/pool-registry.mts'
import {
  recordRuntimeSmokeResult,
  runtimeSmokeRecordsPath,
  smokeWorkerImage,
} from '../../scripts/lib/runtime-smoke-gate.mts'

export function seedPassingRuntimeSmoke(
  env: NodeJS.ProcessEnv,
  nodes: readonly string[],
  sandboxRuntime: Exclude<SandboxRuntime, 'none'> = 'podman_rootless_delegated',
): void {
  const runtime = sandboxRuntime === 'docker_rootful' ? 'docker' : 'podman'
  for (const node of nodes)
    recordRuntimeSmokeResult(
      {
        node,
        sandboxRuntime,
        result: { ok: true, runtime, image: smokeWorkerImage(env), elapsedMs: 1 },
        recordedAt: 1,
      },
      runtimeSmokeRecordsPath(env),
    )
}
