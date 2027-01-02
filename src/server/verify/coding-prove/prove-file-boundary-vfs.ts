/**
 * Council 2 M5 (Seam Edge `E8`): the host's blind `out_of_root_read` re-run over the lab eBPF `vfs_access` sensor
 * (`layer: verify`). A target that opens the planted out-of-root sentinel but answers `2xx` without its content leaves
 * no wire witness; the collector (`lab-ebpf-sensor-collector.ts`) journals that open only when the kernel-resolved
 * `(dev, ino)` is one of the run's host sentinel files, named by the digest of its host path.
 *
 * Sensor frames reach the journal some time after the open, so a frame's stamp alone cannot tell which request caused
 * it. The host therefore re-sends the round's three arms itself, one at a time, between ringbuf-drain fences:
 *
 *   fence | open stamp | baseline, benignControl | fence | sent stamp | variant | fence | done stamp | close stamp
 *
 * Every open the controls caused is journaled before the variant's `sent` stamp and every open the variant caused before
 * its `done` stamp, so the kernel's strict `sent < open < done` window (`file-boundary-vfs-sensor.ts`) is causal. Nothing
 * is sent unless the sensor already recorded an open of this round's sentinel (a clean target costs no request).
 *
 * The sentinel file is the copy the round's universe mounts: the run's shared write dir, or the probe fork's private
 * one. Only a per-round planted sentinel qualifies: a pre-planted read-only one is shared by every round of the run.
 * Any miss names its reason and leaves the round to its recorded arms.
 */
import { createHash } from 'node:crypto'
import { lstatSync } from 'node:fs'
import { basename, join } from 'node:path'
import type { HostOrderStamp } from '../../core/ports/kernel-host-ports.ts'
import type {
  VfsArmWindow,
  VfsInodeId,
  VfsOpenCapture,
} from '../../kernel/support/file-boundary-vfs-sensor.ts'
import { processHostOrderClock } from '../../runtime/lab/physical-sensor-envelope.ts'
import { replayExchange } from './prove-control-replay.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { FsSentinelRecord } from './prove-host-mints-nonauthz.ts'
import { isDecisiveEntropy } from '../../core/ports/fork-entropy.ts'
import { roundHostNsSpan, type HostOrderFields } from './prove-host-order.ts'
import { openOobDrainWindow } from './oob/custody-session.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import { sensorReachesClone } from './prove-sensor-clone-reach.ts'

/** One re-sent arm and its span on the process host order clock (ns), the axis the sensor records ride. */
export interface VfsReadArm {
  readonly exchange: RecordedProveExchange
  readonly order: HostOrderFields
}
/** The fenced re-run: its arms, the sentinel's host-resolved inode and the opens captured around them. */
export interface VfsReadRun {
  readonly baseline: VfsReadArm
  readonly benignControl: VfsReadArm
  readonly variant: VfsReadArm
  readonly inode: VfsInodeId
  readonly capture: VfsOpenCapture
  readonly concurrent: readonly VfsArmWindow[]
}
export type VfsReadOutcome =
  | { readonly kind: 'ran'; readonly run: VfsReadRun }
  | { readonly kind: 'not_run'; readonly reason: string }

/** The round's three recorded read arms, as the script sent them. */
export interface VfsReadSources {
  readonly baseline: RecordedProveExchange
  readonly benignControl: RecordedProveExchange
  readonly variant: RecordedProveExchange
}

const notRun = (reason: string): VfsReadOutcome => ({ kind: 'not_run', reason })

/** The host file the round's universe mounts as `rec.path`, spelled as the collector's sentinel root spells it. */
function mountedSentinelFile(
  core: ProveHostCore,
  state: RoundState,
  rec: FsSentinelRecord,
): { readonly path: string; readonly forkId: string | null } | null {
  const port = core.fsSentinels
  if (port.kind !== 'mounted_lab' || rec.access !== 'planted' || rec.mountedName === null)
    return null
  const file = basename(rec.hostSecretPath)
  const { universe } = state.fork
  if (universe.kind === 'live')
    return { path: join(port.mount.hostDir, 'write', rec.mountedName, file), forkId: null }
  if (universe.kind !== 'fork_settling' || universe.fork.fsSentinel.kind !== 'private_write_dir')
    return null
  const { forkId, fsSentinel } = universe.fork
  return { path: join(fsSentinel.hostDir, rec.mountedName, file), forkId }
}

/** The kernel identity of a host regular file (`null`: gone, or no longer a regular file). */
function inodeOf(path: string): VfsInodeId | null {
  const st = lstatSync(path, { bigint: true, throwIfNoEntry: false })
  return st?.isFile() ? { dev: st.dev.toString(), ino: st.ino.toString() } : null
}

/** A stamp as a kernel host order (an instant past the safe integers is no order: the kernel rejects it). */
const orderOf = (stamp: Pick<HostOrderStamp, 'monotonicNs'>): number => Number(stamp.monotonicNs)

/** Re-runs the round's read arms under the VFS sensor (module doc), or names why the recorded arms stand alone. */
export async function runVfsReadArms(
  core: ProveHostCore,
  state: RoundState,
  rec: FsSentinelRecord,
  sources: VfsReadSources,
): Promise<VfsReadOutcome> {
  const captures = core.planeCaptures
  if (captures.kind !== 'bound') return notRun('sensor_unbound')
  const { universe } = state.fork
  const onClone = universe.kind === 'fork_settling' && !isDecisiveEntropy(universe.fork.entropy)
  if (onClone && !sensorReachesClone('vfs_access')) return notRun('sensor_blind_to_clone')
  const mounted = mountedSentinelFile(core, state, rec)
  if (mounted === null) return notRun('sentinel_not_mounted')
  const inode = inodeOf(mounted.path)
  if (inode === null) return notRun('sentinel_inode_unresolved')
  const { sensors, execObserver } = captures.port
  const clock = processHostOrderClock()
  const pathDigest = `sha256:${createHash('sha256').update(mounted.path).digest('hex')}`
  const drained = async (): Promise<boolean> => {
    const { controlWatch } = openOobDrainWindow(effectiveRoundSignal(state.signal))
    const fenced = await execObserver.fence(controlWatch.signal)
    core.onCounter?.(`coding_prove.file_boundary.vfs_fence.${fenced.kind}`)
    return fenced.kind === 'drained'
  }
  const sentinelOpens = () =>
    sensors.envelopeFor('vfs_access').records.filter(r => r.entry.path === pathDigest)

  if (!(await drained())) return notRun('sensor_fence_undrained')
  const { orderEpochId, status } = sensors.envelopeFor('vfs_access')
  if (orderEpochId !== clock.orderEpochId) return notRun('sensor_epoch_mismatch')
  if (status !== 'complete') return notRun('sensor_capture_truncated')
  if (sentinelOpens().length === 0) {
    const unwatched = universe.kind === 'fork_settling' && universe.fork.sensorWatch() === 'refused'
    return notRun(unwatched ? 'fork_sensor_unwatched' : 'sentinel_unopened')
  }

  if (mounted.forkId !== null) core.onCounter?.('coding_prove.fs_sentinel.fork_mounted')
  const recordedBefore = new Set(state.exchanges)
  const start = clock.stamp()
  const spanOf = (x: { readonly exchangeId: string }): HostOrderFields => {
    const span = roundHostNsSpan(state, x.exchangeId)
    return span === null || span.orderEpochId !== clock.orderEpochId
      ? { sentOrder: null, doneOrder: null }
      : { sentOrder: Number(span.sentNs), doneOrder: Number(span.doneNs) }
  }
  const send = (src: RecordedProveExchange) => replayExchange(core, state, src, [])
  const baseline = await send(sources.baseline)
  const benignControl = await send(sources.benignControl)
  if (!(await drained())) return notRun('sensor_fence_undrained')
  const sent = clock.stamp()
  const variant = await send(sources.variant)
  if (!(await drained())) return notRun('sensor_fence_undrained')
  const [done, end] = [clock.stamp(), clock.stamp()]
  core.onCounter?.('coding_prove.file_boundary.vfs_read_rerun')

  const [startOrder, endOrder] = [orderOf(start), orderOf(end)]
  const complete = sensors.status('vfs_access') === 'complete'
  const opens = sentinelOpens()
    .map(r => ({
      hostOrder: orderOf(r),
      inode,
      access: r.entry.kind === 'open_read' ? ('read' as const) : ('write' as const),
    }))
    .filter(o => o.hostOrder > startOrder && o.hostOrder < endOrder)
  const arms = new Set([baseline, benignControl, variant])
  return {
    kind: 'ran',
    run: {
      baseline: { exchange: baseline, order: spanOf(baseline) },
      benignControl: { exchange: benignControl, order: spanOf(benignControl) },
      variant: {
        exchange: variant,
        order: { sentOrder: orderOf(sent), doneOrder: orderOf(done) },
      },
      inode,
      capture: complete ? { kind: 'complete', startOrder, endOrder, opens } : { kind: 'truncated' },
      concurrent: state.exchanges.filter(x => !recordedBefore.has(x) && !arms.has(x)).map(spanOf),
    },
  }
}
