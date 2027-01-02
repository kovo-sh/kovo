/** The `watchForkSensors` port of a lab whose run has no sensor collector (test helper): it watches nothing and says so. */
import type { LabForkCoordinatorDeps } from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import { NOTHING_WATCHED } from '../../src/server/runtime/lab/lab-runner-sensors.ts'

export const unwatchedForks: LabForkCoordinatorDeps['watchForkSensors'] = async () =>
  NOTHING_WATCHED
