/** Wait for a plane's code-graph build: the plane opens without it, so a test about the graph waits for its end itself. */
import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import { codeGraphStatus } from '../../src/server/engine/coding-swarm/code-graph-plane.ts'

/** Resolves once the build under `planeDir` published its graph or recorded why it could not. */
export async function codeGraphSettled(planeDir: string): Promise<void> {
  for (let waitedMs = 0; codeGraphStatus(planeDir).kind === 'pending'; waitedMs += 10) {
    assert.ok(waitedMs < 60_000, 'the code-graph build never settled')
    await sleep(10)
  }
}
