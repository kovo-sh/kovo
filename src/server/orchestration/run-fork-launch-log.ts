/**
 * The run's durable record of how its forks came up (`layer: orchestration`): one `fork_launch.settled` event per fork
 * launch, from the lab's `lab.fork.launch_settled` channel, with how it ended and how long each stage took. `forkId` joins
 * it to the `fork_checkout.settled` event of the checkout it served; a standby nobody took has none.
 *
 * The freeze of the run's `S_0` adds one event with the live siblings it copied, and each clone of one that serves its fork
 * another. The VM snapshot path adds one event per captured template, per served clone, per clone that failed alone, and one when the
 * run falls back to cold Docker boots, each under its channel's own name. An
 * image layer the run found unusable adds one, and so does the end of a background build of one.
 *
 * Each freeze of an installed lab adds one event when the lab begins to stand still and one with how long it did, also when no copy
 * comes of it, and one with what was copied.
 *
 * An installed lab that lost its private copies for the rest of the run adds one event with the same words as the next one.
 *
 * Each distinct reason a drop tree could not be walked in the user namespace adds one event. The walk serves the whole process
 * and names no run, so every run being recorded gets it.
 *
 * Each reason an installed lab got no private copy is one `coverage.precondition_unmet` event: the coverage gaps of the
 * report repeat its words (`coverage-gaps.ts`).
 */
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import {
  LAB_COPIES_FROZEN,
  LAB_COPIES_LOST,
  LAB_COPIES_REFUSED,
} from '../runtime/lab/lab-fork-adapter-installed.ts'
import { USERNS_WALK_FAILED } from '../runtime/lab/fs-sentinel-userns.ts'
import { LAB_STANDS_STILL, LAB_STOOD_STILL } from '../runtime/lab/lab-copy-standstill.ts'
import {
  FORK_LAUNCH_SETTLED,
  type ForkLaunchSettled,
} from '../runtime/lab/lab-fork-launch-pipeline.ts'
import type { CloneRestoreStepMs } from '../runtime/lab/vm/vm-clone-materializer.ts'
import type { ImageLayerBuild, LayerRefusal } from '../runtime/lab/vm/vm-image-layer.ts'
import type { ImageSource, ImageStage } from '../runtime/lab/vm/vm-image-stage.ts'
import type { TemplateCaptureStepMs } from '../runtime/lab/vm/vm-template-builder.ts'

const OPAQUE_S0_FROZEN = 'lab.fork.opaque_s0_frozen'
const OPAQUE_SIBLING_READY = 'lab.fork.opaque_sibling_ready'
const VM_TEMPLATE_CAPTURED = 'lab.fork.vm_template_captured'
const VM_IMAGE_LAYER_REFUSED = 'lab.fork.vm_image_layer_refused'
const VM_IMAGE_LAYER_BUILD = 'lab.fork.vm_image_layer_build'
const VM_CLONE_SERVED = 'lab.fork.vm_clone_served'
const VM_CLONE_FAILED = 'lab.fork.vm_clone_failed'
const SNAPSHOT_COLD_DOCKER_ONLY = 'lab.fork.snapshot_cold_docker_only'

// What each freeze and VM snapshot channel's one publisher sends.
type OpaqueS0Frozen = {
  readonly runId: string
  readonly siblings: readonly string[]
  readonly appMounts: number
  readonly pausedMs: number
}
type OpaqueSiblingReady = {
  readonly runId: string
  readonly sibling: string
  readonly readiness: string
}
type VmTemplateCaptured = {
  readonly runId: string
  readonly templateId: string
  readonly storage: string
  /** The kind of the frozen `S_0` it was captured from. */
  readonly digest: string
  readonly ramBytes: number
  readonly captureMs: number
  readonly stepMs: TemplateCaptureStepMs
  readonly imageSource: ImageSource
  /** One entry per image staged into the guest, in order; none when it started on a layer that has them. */
  readonly imageStages: readonly ImageStage[]
}
type VmImageLayerRefused = { readonly runId: string; readonly reason: LayerRefusal }
type VmImageLayerBuild = { readonly runId: string } & ImageLayerBuild
type VmCloneServed = {
  readonly runId: string
  readonly forkId: string
  readonly templateId: string
  readonly restoreMs: number
  readonly stepMs: CloneRestoreStepMs
  /** The host's longest event-loop delay during the restore (`null`: it ended before the first sample). */
  readonly maxEventLoopDelayMs: number | null
}
type VmCloneFailed = {
  readonly runId: string
  readonly forkId: string
  readonly templateId: string
  readonly reason: string
}
/** The `precondition` of an event that says why the run got no private copy of its lab. */
export const LAB_COPY_PRECONDITION = 'a private copy of the lab'
type LabCopiesRefused = { readonly runId: string; readonly reason: string }
/** The report ends the sentence. */
const noCopyText = (reason: string): string =>
  `Kovo could not make a private copy of the lab: ${reason.endsWith('.') ? reason.slice(0, -1) : reason}`
type LabCopiesFrozen = {
  readonly runId: string
  readonly pausedMs: number
  readonly copiedBytes: number
}
type LabStandsStill = { readonly runId: string }
type LabStoodStill = { readonly runId: string; readonly stoodMs: number | null }
type UsernsWalkFailed = { readonly error: unknown }
type SnapshotColdDockerOnly = { readonly runId: string; readonly detail: string }

/** Record `runId`'s launches and VM snapshot steps until the answered function is called. */
export function recordRunForkLaunches(
  runId: string,
  event: (kind: string, message: string, detail: Record<string, unknown>) => void,
): () => void {
  const write = (kind: string, text: string, detail: () => Record<string, unknown>): void => {
    try {
      event(kind, text, detail())
    } catch (err) {
      // A throwing subscriber would end the process; the store may already be closed.
      const why = err instanceof Error ? err.message : String(err)
      console.warn(`[run-fork-launch-log] ${kind} event dropped: ${why}`)
    }
  }
  /** Write each of the run's messages on `channel` as one `kind` event; answers its unsubscribe. */
  const record = <M extends { readonly runId: string }>(
    channel: string,
    kind: string,
    text: string,
    detailOf: (message: M) => Record<string, unknown>,
  ): (() => void) => {
    const onMessage = (raw: unknown): void => {
      const message = raw as M // the channel's one publisher
      if (message.runId === runId) write(kind, text, () => detailOf(message))
    }
    subscribe(channel, onMessage)
    return () => void unsubscribe(channel, onMessage)
  }
  const reported = new Set<string>()
  const onCopiesRefused = (raw: unknown): void => {
    const { runId: of, reason } = raw as LabCopiesRefused // the channel's one publisher
    if (of !== runId || reported.has(reason)) return
    reported.add(reason)
    write('coverage.precondition_unmet', noCopyText(reason), () => ({
      precondition: LAB_COPY_PRECONDITION,
      classes: ['proofs of races and of changes only the database shows'],
    }))
  }
  subscribe(LAB_COPIES_REFUSED, onCopiesRefused)
  const onCopiesLost = (raw: unknown): void => {
    const { runId: of, reason } = raw as LabCopiesRefused // the channel's one publisher
    if (of === runId) write(LAB_COPIES_LOST, noCopyText(reason), () => ({}))
  }
  subscribe(LAB_COPIES_LOST, onCopiesLost)
  const walkFailures = new Set<string>()
  const onWalkFailed = (raw: unknown): void => {
    const { error } = raw as UsernsWalkFailed // the channel's one publisher
    const reason = error instanceof Error ? error.message : String(error)
    if (walkFailures.has(reason)) return // a proof lists one tree many times
    walkFailures.add(reason)
    write(USERNS_WALK_FAILED, 'A drop tree could not be read in the user namespace.', () => ({
      reason,
    }))
  }
  subscribe(USERNS_WALK_FAILED, onWalkFailed)
  const stops = [
    () => void unsubscribe(LAB_COPIES_REFUSED, onCopiesRefused),
    () => void unsubscribe(LAB_COPIES_LOST, onCopiesLost),
    () => void unsubscribe(USERNS_WALK_FAILED, onWalkFailed),
    record<ForkLaunchSettled>(
      FORK_LAUNCH_SETTLED,
      'fork_launch.settled',
      'Fork launch settled.',
      ({ forkId, mode, backend, outcome, launchMs, phases }) => ({
        ...{ forkId, mode, backend, outcome, launchMs },
        phases: phases.map(({ phase, startMs, ms }) => ({ phase, startMs, ms })),
      }),
    ),
    record<LabCopiesFrozen>(
      LAB_COPIES_FROZEN,
      LAB_COPIES_FROZEN,
      'Installed lab frozen for its private copies.',
      ({ pausedMs, copiedBytes }) => ({ pausedMs, copiedBytes }),
    ),
    record<LabStandsStill>(
      LAB_STANDS_STILL,
      LAB_STANDS_STILL,
      'The lab stands still while its data is copied.',
      () => ({}),
    ),
    record<LabStoodStill>(
      LAB_STOOD_STILL,
      LAB_STOOD_STILL,
      'The lab stood still while its data was copied.',
      ({ stoodMs }) => ({ stoodMs }),
    ),
    record<OpaqueS0Frozen>(
      OPAQUE_S0_FROZEN,
      OPAQUE_S0_FROZEN,
      'Live siblings and app mounts frozen.',
      ({ siblings, appMounts, pausedMs }) => ({ siblings, appMounts, pausedMs }),
    ),
    record<OpaqueSiblingReady>(
      OPAQUE_SIBLING_READY,
      OPAQUE_SIBLING_READY,
      'Sibling clone serves its fork.',
      ({ sibling, readiness }) => ({ sibling, readiness }),
    ),
    record<VmTemplateCaptured>(
      VM_TEMPLATE_CAPTURED,
      VM_TEMPLATE_CAPTURED,
      'VM template captured.',
      ({ templateId, storage, digest, ramBytes, captureMs, stepMs, ...images }) => ({
        ...{ templateId, storage, digest, ramBytes, captureMs, stepMs },
        ...{ imageSource: images.imageSource, imageStages: images.imageStages },
      }),
    ),
    record<VmImageLayerRefused>(
      VM_IMAGE_LAYER_REFUSED,
      VM_IMAGE_LAYER_REFUSED,
      'VM image layer unusable; the images are loaded instead.',
      ({ reason }) => ({ reason }),
    ),
    record<VmImageLayerBuild>(
      VM_IMAGE_LAYER_BUILD,
      VM_IMAGE_LAYER_BUILD,
      'Background build of a VM image layer ended.',
      ({ outcome, buildMs }) => ({ outcome, buildMs }),
    ),
    record<VmCloneServed>(
      VM_CLONE_SERVED,
      VM_CLONE_SERVED,
      'VM clone served.',
      ({ forkId, templateId, restoreMs, stepMs, maxEventLoopDelayMs }) => ({
        ...{ forkId, templateId, restoreMs, stepMs, maxEventLoopDelayMs },
      }),
    ),
    record<VmCloneFailed>(
      VM_CLONE_FAILED,
      VM_CLONE_FAILED,
      'VM clone failed; its fork boots cold.',
      ({ forkId, templateId, reason }) => ({ forkId, templateId, reason }),
    ),
    record<SnapshotColdDockerOnly>(
      SNAPSHOT_COLD_DOCKER_ONLY,
      SNAPSHOT_COLD_DOCKER_ONLY,
      'VM snapshot fallback to cold Docker.',
      ({ detail }) => ({ reason: detail, detail }),
    ),
  ]
  return () => {
    for (const stop of stops) stop()
  }
}
