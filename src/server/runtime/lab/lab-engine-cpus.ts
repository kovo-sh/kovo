/**
 * The CPUs of the engine a fork's containers run on (`layer: runtime`). Docker refuses a `run` whose `--cpus` exceeds its
 * own CPU count, and a fork's engine may have fewer than the lab ceiling (a small VM, Docker Desktop, a clone's guest) or
 * than its live container's `CpuQuota`, which no engine checks against its CPUs.
 */
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import type { ContainerQuotas } from './lab-runner-boot.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export type EngineCpus =
  | { readonly kind: 'reported'; readonly count: number }
  /** Its `info` names no CPU count: a limit rides as asked, and the engine itself judges it. */
  | { readonly kind: 'unreported' }

const count = z.number().int().positive()
/** The Docker API's `info` (Podman's compat API too), or Podman's native one. */
const engineCpusSchema = z.union([
  z.object({ NCPU: count }).transform(info => info.NCPU),
  z.object({ host: z.object({ cpus: count }) }).transform(info => info.host.cpus),
])

/** The CPU count in an engine's `info` document. */
export function engineCpusOf(info: string): EngineCpus {
  const text = info.trim()
  if (text === '') return { kind: 'unreported' }
  const read = engineCpusSchema.safeParse(JSON.parse(text))
  return read.success ? { kind: 'reported', count: read.data } : { kind: 'unreported' }
}

/** Ask the engine behind `docker` for its CPU count (an engine fault rejects). */
export async function readEngineCpus(
  docker: DockerRunner,
  signal: AbortSignal,
): Promise<EngineCpus> {
  const argv = ['info', '--format', '{{json .}}']
  assertSandboxRuleArgv(argv, 'lab')
  return engineCpusOf(await docker(argv, signal))
}

/** A live container's limits as a clone on `engine` can hold them: of the CPUs, never more than it has. */
export function quotasOnEngine(quotas: ContainerQuotas, engine: EngineCpus): ContainerQuotas {
  const { cpus } = quotas
  switch (engine.kind) {
    case 'reported': {
      const amount = cpus.kind === 'limited' ? Math.min(cpus.amount, engine.count) : engine.count
      return { ...quotas, cpus: { kind: 'limited', amount } }
    }
    case 'unreported':
      return quotas
    default:
      return assertNever(engine)
  }
}
