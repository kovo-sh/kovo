/**
 * gatePlacement's slot wait runs with nothing else on the event loop (the failed gate's child has closed). With the
 * production sharded-gate `sleep` (defaultShardedGateDeps), the wait must still re-poll and return the placement the
 * second round yields; an unref'd sleep timer lets Node drain the loop and exit 0 mid-wait with no result.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { describe, it } from 'node:test'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

const place = pathToFileURL(resolve('scripts/lib/merge-batch-base-rerun-place.mts')).href
const sharded = pathToFileURL(resolve('scripts/lib/remote-sharded-gate.mts')).href

const child = `
import { gatePlacement } from ${JSON.stringify(place)}
import { defaultShardedGateDeps } from ${JSON.stringify(sharded)}
const prod = defaultShardedGateDeps(() => Promise.reject(new Error('pool libs not used')))
let round = 0
const gate = {
  placeNodes: async () => (++round === 1
    ? { nodes: [], unplaced: ['node-a:gates_saturated'], demand: null }
    : { nodes: [{ name: 'node-a', host: 'h', leaseId: 'L1' }], unplaced: [], demand: null }),
  attachPollMs: async () => 50,
  sleep: prod.sleep,
  now: () => Date.now(),
}
const r = await gatePlacement(gate, { label: 'base-rerun', budgetMs: 10_000, say: l => console.error(l) })()
console.log('PLACED ' + JSON.stringify(r))
`

describe('base re-run gate slot wait with the production sleep', () => {
  it('keeps the process alive through the wait and returns the re-polled placement', () => {
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', child], {
      encoding: 'utf8',
      timeout: 5000,
    })
    assert.match(
      r.stderr,
      /BASE_RERUN_GATE_PLACEMENT label=base-rerun wait/,
      `child stderr: ${r.stderr}`,
    )
    assert.match(
      r.stdout,
      /PLACED \{"node":"node-a","host":"h","leaseId":"L1"\}/,
      `exit=${r.status} stdout=${JSON.stringify(r.stdout)}`,
    )
  })
})
