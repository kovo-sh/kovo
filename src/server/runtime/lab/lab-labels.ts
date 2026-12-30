/**
 * The Docker labels of a run's own resources. It imports nothing: the lab copy gate (`lab-copy-gate/main.ts`) loads the
 * SQLite client, and nothing is installed beside that program.
 */

/** Docker labels used to persist and reap every lab resource. */
export const LAB_LABELS = {
  lab: 'dev.kovo.lab',
  run: 'dev.kovo.run',
  service: 'dev.kovo.service',
  role: 'dev.kovo.role',
} as const

/** `dev.kovo.role` of a run's own SQLite client container (`db-plant-sqlite-client.ts`). */
export const LAB_SQLITE_HELPER_ROLE = 'sqlite-helper'

/**
 * The `run` labels of a run's own short-lived helper. It carries no `dev.kovo.service`, so a fork's stack closure reads
 * it as the run's infrastructure, never as a service of the target.
 */
export const labHelperRunLabels = (runId: string, role: string): readonly string[] => [
  ...['--label', `${LAB_LABELS.lab}=1`],
  ...['--label', `${LAB_LABELS.run}=${runId}`],
  ...['--label', `${LAB_LABELS.role}=${role}`],
]
