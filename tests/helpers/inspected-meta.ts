import assert from 'node:assert/strict'
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import {
  type ContainerMeta,
  inspectContainerMeta,
} from '../../src/server/runtime/lab/lab-db-anchor.ts'

/** The metadata of a container whose document must be readable. */
export async function inspectedMeta(
  exec: DbPlantExecutor,
  id: string,
  signal: AbortSignal,
): Promise<ContainerMeta> {
  const read = await inspectContainerMeta(exec, id, signal)
  return read.kind === 'inspected' ? read.meta : assert.fail(read.detail)
}
