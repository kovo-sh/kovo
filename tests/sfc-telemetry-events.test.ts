/**
 * Freezing `S_0` and cloning forks of it leave durable run events (`<5s`, `$0`, no Docker or KVM): the test publishes on
 * the lab's own channels, and the real run recorder and the real `ForkBootMeter` report what they heard.
 */
import assert from 'node:assert/strict'
import { channel } from 'node:diagnostics_channel'
import { test, type TestContext } from 'node:test'
import '../src/server/app/compose/compose-run.ts' // registers the run disposers
import type { CheckedOutForkEntropy } from '../src/server/core/ports/fork-entropy.ts'
import {
  disposeRunCloneRestores,
  ForkBootMeter,
} from '../src/server/engine/coding-swarm/fork-boot-meter.ts'
import type { ForkCheckoutSettled } from '../src/server/engine/coding-swarm/fork-boot-meter.ts'
import { recordRunForkLaunches } from '../src/server/orchestration/run-fork-launch-log.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { boundForkUniverse, FRESH_STATE, OWN_BOOT } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'

const copiesFrozen = channel('lab.fork.copies_frozen')
const opaqueFrozen = channel('lab.fork.opaque_s0_frozen')
const siblingReady = channel('lab.fork.opaque_sibling_ready')
const captured = channel('lab.fork.vm_template_captured')
const layerRefused = channel('lab.fork.vm_image_layer_refused')
const layerBuild = channel('lab.fork.vm_image_layer_build')
const served = channel('lab.fork.vm_clone_served')
const cloneFailed = channel('lab.fork.vm_clone_failed')
const coldDockerOnly = channel('lab.fork.snapshot_cold_docker_only')

const COPIES = { pausedMs: 137, copiedBytes: 4_096 }
const FROZEN = { siblings: ['app-a-kv-1'], appMounts: 1, pausedMs: 74 }
const READY = { sibling: 'app-a-kv-1', readiness: 'tcp_ports' }
const TEMPLATE = {
  ...{ templateId: 'tpl-1', storage: 'reflink', digest: 'opaque_only' },
  ...{ ramBytes: 4_096, captureMs: 1_200 },
  stepMs: {
    ...{ prepare: 50, boot: 250, images: 300, bringUp: 400 },
    ...{ state: 100, keepRam: 60, seal: 40 },
  },
  imageSource: { kind: 'loaded' },
  imageStages: [{ saveMs: 120, loadMs: 170, archiveBytes: 2_048 }],
}
const CLONE = {
  ...{ forkId: 'fork-1', templateId: 'tpl-1', restoreMs: 85, maxEventLoopDelayMs: 3 },
  stepMs: {
    ...{ templateCheck: 5, overlay: 10, relays: 5, launch: 20 },
    ...{ load: 15, continue: 5, guestCheck: 10, engine: 15 },
  },
}
const FAILED = { forkId: 'fork-2', templateId: 'tpl-1', reason: 'VM clone restore: timeout' }
const LAYER_REFUSED = { reason: 'seal' }
const LAYER_BUILD = { outcome: 'built', buildMs: 900 }
const COLD = 'kvm_absent: /dev/kvm'

function publishAll(runId: string): void {
  copiesFrozen.publish({ runId, ...COPIES })
  opaqueFrozen.publish({ by: 1, runId, ...FROZEN })
  siblingReady.publish({ by: 1, runId, ...READY })
  captured.publish({ by: 1, runId, ...TEMPLATE })
  layerRefused.publish({ by: 1, runId, ...LAYER_REFUSED })
  layerBuild.publish({ by: 1, runId, ...LAYER_BUILD })
  served.publish({ by: 1, runId, ...CLONE })
  cloneFailed.publish({ by: 1, runId, ...FAILED })
  coldDockerOnly.publish({ by: 1, runId, detail: COLD })
}

/** The meter keeps an untaken restore until its run ends. */
const endRuns = (t: TestContext) =>
  t.after(() => Promise.all(['run-1', 'run-2'].map(runId => disposeRunScope(runId))))

test('the freeze and VM snapshot steps of a run are recorded until it stops, and no other run’s', t => {
  endRuns(t)
  const events: unknown[][] = []
  const stop = recordRunForkLaunches('run-1', (...args) => void events.push(args))
  t.after(stop)
  publishAll('run-2')
  assert.deepEqual(events, [])
  publishAll('run-1')
  const expected = [
    ['lab.fork.copies_frozen', 'Installed lab frozen for its private copies.', COPIES],
    ['lab.fork.opaque_s0_frozen', 'Live siblings and app mounts frozen.', FROZEN],
    ['lab.fork.opaque_sibling_ready', 'Sibling clone serves its fork.', READY],
    ['lab.fork.vm_template_captured', 'VM template captured.', TEMPLATE],
    [
      'lab.fork.vm_image_layer_refused',
      'VM image layer unusable; the images are loaded instead.',
      LAYER_REFUSED,
    ],
    ['lab.fork.vm_image_layer_build', 'Background build of a VM image layer ended.', LAYER_BUILD],
    ['lab.fork.vm_clone_served', 'VM clone served.', CLONE],
    ['lab.fork.vm_clone_failed', 'VM clone failed; its fork boots cold.', FAILED],
    [
      'lab.fork.snapshot_cold_docker_only',
      'VM snapshot fallback to cold Docker.',
      { reason: COLD, detail: COLD },
    ],
  ]
  assert.deepEqual(events, expected)
  stop()
  publishAll('run-1')
  assert.deepEqual(events, expected)
})

test('a store that refuses an event costs a warning, never the publisher', t => {
  endRuns(t)
  const warn = t.mock.method(console, 'warn', () => {})
  const stop = recordRunForkLaunches('run-1', () => {
    throw new Error('store closed')
  })
  t.after(stop)
  publishAll('run-1')
  assert.deepEqual(
    warn.mock.calls.map(call => call.arguments[0]),
    [
      'lab.fork.copies_frozen',
      'lab.fork.opaque_s0_frozen',
      'lab.fork.opaque_sibling_ready',
      'lab.fork.vm_template_captured',
      'lab.fork.vm_image_layer_refused',
      'lab.fork.vm_image_layer_build',
      'lab.fork.vm_clone_served',
      'lab.fork.vm_clone_failed',
      'lab.fork.snapshot_cold_docker_only',
    ].map(kind => `[run-fork-launch-log] ${kind} event dropped: store closed`),
  )
})

const cloneOf = (cloneId: string): CheckedOutForkEntropy => ({
  ...{ kind: 'template_clone', templateId: 'tpl-1', cloneId },
  vmgenidUuid: '00000000-0000-4000-8000-000000000001',
})

const CHECKS = { vitalityMs: 4, readmitMs: 6 }

/** Metered checkouts that each deliver `fork-1` with the entropy asked for; answers what the meter reported. */
function metered(t: TestContext) {
  endRuns(t)
  const settled: ForkCheckoutSettled[] = []
  const meter = new ForkBootMeter({ monotonicNow: () => 0 }, s => void settled.push(s))
  return async (entropy: CheckedOutForkEntropy) => {
    const universe = meter.metered(
      boundForkUniverse({
        forkability: forkableAtS0,
        prewarm: async () => ({ kind: 'ready' }),
        fork: async () =>
          ({
            kind: 'forked',
            fork: { forkId: 'fork-1', servedFrom: 'ready_standby', ...CHECKS, entropy },
          }) as never,
      }),
    )
    assert.ok(universe.kind === 'bound')
    await universe.port.fork(new AbortController().signal, 'explore', FRESH_STATE)
    return settled.at(-1)
  }
}

const DELIVERED = {
  ...{ purpose: 'explore', waitMs: 0, outcome: 'delivered' },
  ...{ forkId: 'fork-1', servedFrom: 'ready_standby', ...CHECKS },
}

test('a delivered clone reports its grade, and its restore time once', async t => {
  const checkout = metered(t)
  served.publish({ by: 1, runId: 'run-1', ...CLONE })
  const clone = { ...DELIVERED, forkGrade: 'template_clone' }
  assert.deepEqual(await checkout(cloneOf('fork-1')), { ...clone, restoreMs: 85 })
  assert.deepEqual(await checkout(cloneOf('fork-1')), clone, 'the restore was taken')
})

test('an independent boot reports its grade and no restore time', async t => {
  const checkout = metered(t)
  served.publish({ by: 1, runId: 'run-1', ...CLONE, forkId: 'fork-2' })
  assert.deepEqual(await checkout(OWN_BOOT), { ...DELIVERED, forkGrade: 'independent_boot' })
})

test('the restore of a clone nobody took is dropped with its own run', async t => {
  const checkout = metered(t)
  served.publish({ by: 1, runId: 'run-1', ...CLONE })
  await disposeRunScope('run-2')
  assert.equal(((await checkout(cloneOf('fork-1'))) as { restoreMs?: number }).restoreMs, 85)
  served.publish({ by: 1, runId: 'run-1', ...CLONE })
  await disposeRunScope('run-1')
  assert.deepEqual(await checkout(cloneOf('fork-1')), {
    ...DELIVERED,
    forkGrade: 'template_clone',
  })
})

test('an untaken restore under an adopted lab’s id outlives the run’s own disposers and goes with the lab’s id', async t => {
  const checkout = metered(t)
  const forkRunId = 'lab-run-1'
  t.after(() => disposeRunCloneRestores(forkRunId))
  const clone = { ...DELIVERED, forkGrade: 'template_clone' }
  served.publish({ by: 1, runId: forkRunId, ...CLONE })
  await disposeRunScope('run-1')
  assert.deepEqual(await checkout(cloneOf('fork-1')), { ...clone, restoreMs: 85 })

  served.publish({ by: 1, runId: forkRunId, ...CLONE })
  disposeRunCloneRestores(forkRunId)
  assert.deepEqual(await checkout(cloneOf('fork-1')), clone)

  served.publish({ by: 1, runId: 'run-2', ...CLONE })
  disposeRunCloneRestores(forkRunId)
  assert.deepEqual(await checkout(cloneOf('fork-1')), { ...clone, restoreMs: 85 })
})
