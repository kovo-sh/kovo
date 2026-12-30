/**
 * The literal tokens a run writes when its infrastructure failed, shared by the server code that writes them and
 * `scripts/lib/infra-error-counters.mts`, which counts them on hosts without `node_modules`. Keep this file import-free.
 */

/** The two dead-shell settlement reasons (the `sandboxDeadShell` class). */
export const DEAD_SHELL_REASONS = ['sandbox_dead_shell_mid_run', 'infra_dead_shell'] as const

/** The settlement / stderr token of an expected DB plant that skipped (the `dbPlantSkipped` class). */
export const DB_PLANT_SKIPPED_TOKEN = 'infra_db_plant_skipped'

/** Every worker sandbox startup refusal code (the `workerSandboxUnavailable` class). */
export const WORKER_SANDBOX_STARTUP_CODES = [
  'ROOTLESS_DOCKER_MOUNT_IDENTITY',
  'PODMAN_CLI_UNAVAILABLE',
  'VOLUME_SUBPATH_UNSUPPORTED',
  'REPOS_MOUNT_MISSING',
  'WORKER_IMAGE_MISSING',
  'CONTAINER_ENGINE_UNAVAILABLE',
  'CONTAINER_LIMITS_UNSUPPORTED',
] as const
