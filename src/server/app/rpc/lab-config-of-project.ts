/** The lab settings of a project as the lab runner takes them: a setting that is not set is left out. */
import type {
  LabConfig as ProjectLabConfig,
  LabServiceConfig,
} from '../../../domain/project-inputs.ts'
import type { LabConfig, LabServiceSpec } from '../../lab-runner.ts'

function labServiceOfProject({
  name,
  image,
  dockerfile,
  startCommand,
  internalPort,
  healthPath,
  env,
  memoryLimit,
  cpus,
  pidsLimit,
  dependsOn,
  ...unlisted
}: LabServiceConfig): LabServiceSpec {
  // A new setting does not compile until it is listed here.
  void (unlisted satisfies Record<string, never>)
  return {
    name,
    ...(image !== undefined ? { image } : {}),
    ...(dockerfile !== undefined ? { dockerfile } : {}),
    ...(startCommand !== undefined ? { startCommand } : {}),
    ...(internalPort !== undefined ? { internalPort } : {}),
    ...(healthPath !== undefined ? { healthPath } : {}),
    ...(env !== undefined ? { env } : {}),
    ...(memoryLimit !== undefined ? { memoryLimit } : {}),
    ...(cpus !== undefined ? { cpus } : {}),
    ...(pidsLimit !== undefined ? { pidsLimit } : {}),
    ...(dependsOn !== undefined ? { dependsOn } : {}),
  }
}

export function labConfigOfProject({
  enabled,
  healthPath,
  services,
  repo,
  startCommand,
  dockerfile,
  dockerComposeFile,
  internalPort,
  image,
  env,
  buildTimeoutMs,
  healthTimeoutMs,
  memoryLimit,
  cpus,
  pidsLimit,
  seedRecipe,
  iastEnabled,
  iastRuntime,
  // Not for the lab runner.
  seedCommand: _retired,
  allowPublicRegistryDeps: _ofPatchWork,
  ...unlisted
}: ProjectLabConfig): LabConfig {
  void (unlisted satisfies Record<string, never>)
  return {
    enabled,
    healthPath,
    ...(services !== undefined ? { services: services.map(labServiceOfProject) } : {}),
    ...(repo !== undefined ? { repo } : {}),
    ...(startCommand !== undefined ? { startCommand } : {}),
    ...(dockerfile !== undefined ? { dockerfile } : {}),
    ...(dockerComposeFile !== undefined ? { dockerComposeFile } : {}),
    ...(internalPort !== undefined ? { internalPort } : {}),
    ...(image !== undefined ? { image } : {}),
    ...(env !== undefined ? { env } : {}),
    ...(buildTimeoutMs !== undefined ? { buildTimeoutMs } : {}),
    ...(healthTimeoutMs !== undefined ? { healthTimeoutMs } : {}),
    ...(memoryLimit !== undefined ? { memoryLimit } : {}),
    ...(cpus !== undefined ? { cpus } : {}),
    ...(pidsLimit !== undefined ? { pidsLimit } : {}),
    ...(seedRecipe !== undefined ? { seedRecipe } : {}),
    ...(iastEnabled !== undefined ? { iastEnabled } : {}),
    ...(iastRuntime !== undefined ? { iastRuntime } : {}),
  }
}
