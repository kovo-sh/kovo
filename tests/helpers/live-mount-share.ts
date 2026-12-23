import assert from 'node:assert/strict'
import type { LiveMountShare } from '../../src/server/runtime/lab/lab-fork-pg-mounts.ts'

/** Whether the engine attested that a fork's mounts reach a live server; an unsettled answer fails the test. */
export async function attestedShare(share: Promise<LiveMountShare>): Promise<boolean> {
  const settled = await share
  if (settled.kind === 'unattested') assert.fail(`${settled.fault}: ${settled.detail}`)
  return settled.kind !== 'unshared'
}
