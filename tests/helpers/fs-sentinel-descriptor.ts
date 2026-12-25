/** The host-only 0600 descriptor an out-of-process lab launcher hands the scan (`lab-fs-sentinel-handoff.ts` reads it). */
import { writeFileSync } from 'node:fs'
import type { LabFsSentinelMountLocation } from '../../src/server/runtime/lab/lab-runner-types.ts'

export function writeLabFsSentinelDescriptor(
  path: string,
  { hostDir, readPath, writeDir, readOnly }: LabFsSentinelMountLocation,
  origin: string,
): void {
  const descriptor = {
    origin: new URL(origin).origin,
    hostDir,
    readPath,
    writeDir,
    access: readOnly === true ? 'pre_planted_read_only' : 'read_write',
    ...(readOnly === true ? { readOnly } : {}),
  }
  writeFileSync(path, `${JSON.stringify(descriptor)}\n`, { mode: 0o600, flag: 'wx' })
}
