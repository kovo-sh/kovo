/**
 * Canonical test factory for the `DeleteExecutionControl` / `DeleteLabControl` ports
 * (SEAM-ADT-AUDIT: every port member is required, so mocks override only what a test exercises).
 */
import type { DeleteExecutionControl, DeleteLabControl } from '../../src/server/store.ts'

export function makeDeleteControls(
  overrides: { exec?: Partial<DeleteExecutionControl>; lab?: Partial<DeleteLabControl> } = {},
): { exec: DeleteExecutionControl; lab: DeleteLabControl } {
  const exec: DeleteExecutionControl = {
    wake: () => undefined,
    getLabTargetHandle: () => undefined,
    disposeRun: async () => null,
    isRunTrackedActive: () => false,
    forgetDeletedRun: () => undefined,
    ...overrides.exec,
  }
  const lab: DeleteLabControl = {
    getTarget: () => undefined,
    stopLabTarget: async () => undefined,
    ...overrides.lab,
  }
  return { exec, lab }
}
