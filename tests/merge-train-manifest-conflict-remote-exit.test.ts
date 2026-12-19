/**
 * pmr-2bdbb823baa7: on the post-job remote route, `pool-scheduler remote-exec` exits 1 for transport faults (bundle
 * ship / pull-back failure, fatal throw, missing resultSha, ssh 75 / null code), the same code a ratchet generator
 * uses to refuse growth. The row tool's exit must come from its own attested rc (merge-train-row-tool-exit.mts), so
 * a transport-only status 1 is never read as `growth_refused` / a `violation`. The wrapper runs through a real `sh`.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  childVerdict,
  type ChildExit,
  gateVerdict,
  exitStatus,
} from '../scripts/lib/merge-infra-verdict.mts'
import { attestRowTool } from '../scripts/lib/merge-train-row-tool-exit.mts'

/** merge-train-generated-reset.mts' shrink-only fence: only the generator's own exit 1 is a refusal verdict. */
const ratchetFence = (exit: ChildExit) =>
  childVerdict(exit, 'row', code => (code === 1 ? 'refused' : null)).kind
/** merge-train-manifest-conflict.mts toolFail: gateVerdict over the exit. */
const toolFence = (exit: ChildExit) => gateVerdict(exitStatus(exit), 'row', () => 'violation').kind

/** Runs the attested argv for real (the remote shell's view) and returns its stderr. */
function runAttested(script: string) {
  const tool = attestRowTool(['sh', '-c', script])
  const r = spawnSync(tool.argv[0]!, tool.argv.slice(1), { encoding: 'utf8' })
  return { tool, status: r.status, stderr: r.stderr }
}

describe('remote row tool exit attestation', () => {
  it('a generator that really refused (exit 1) stays a conclusive verdict', () => {
    const { tool, status, stderr } = runAttested('echo refusing growth >&2; exit 1')
    assert.equal(status, 1, 'the wrapper keeps the tool status')
    const exit = tool.remoteExit(`[pool-scheduler] job_failed\n${stderr}`)
    assert.deepEqual(exit, { kind: 'exited', code: 1 })
    assert.equal(ratchetFence(exit), 'conclusive')
    assert.equal(toolFence(exit), 'conclusive')
  })

  it('remote-exec status 1 with no attested tool rc (transport fault) is inconclusive, never a refusal', () => {
    const { tool } = runAttested('exit 0')
    for (const stderr of [
      '[pool-scheduler] REMOTE_BUNDLE_KEPT host:/tmp/x/out.bundle',
      '\nremote-exec returned no resultSha',
      '[pool-scheduler] fatal: Error: boom',
      '',
    ]) {
      const exit = tool.remoteExit(stderr)
      assert.equal(ratchetFence(exit), 'inconclusive', stderr)
      assert.equal(toolFence(exit), 'inconclusive', stderr)
    }
  })

  it('a tool that passed before a failed readback / pull-back is inconclusive', () => {
    const { tool, stderr } = runAttested('exit 0')
    const exit = tool.remoteExit(`${stderr}\n[pool-scheduler] pull-back scp attempt 2/2 failed`)
    assert.equal(ratchetFence(exit), 'inconclusive')
  })

  it('a marker from another run (forged or stale nonce) is ignored', () => {
    const other = runAttested('exit 1')
    const { tool } = runAttested('exit 0')
    assert.equal(ratchetFence(tool.remoteExit(other.stderr)), 'inconclusive')
  })

  it('a tool killed by a signal is a crash, not a verdict', () => {
    const { tool, stderr } = runAttested('kill -9 $$')
    const exit = tool.remoteExit(stderr)
    assert.equal(exit.kind, 'signaled')
    assert.equal(ratchetFence(exit), 'inconclusive')
  })

  it('maps this node binary to `node` on the remote and keeps the rest of argv', () => {
    const tool = attestRowTool([process.execPath, '--experimental-strip-types', 'scripts/x.ts'])
    assert.deepEqual(tool.argv.slice(0, 2), ['sh', '-c'])
    assert.deepEqual(tool.argv.slice(4), ['node', '--experimental-strip-types', 'scripts/x.ts'])
  })
})
