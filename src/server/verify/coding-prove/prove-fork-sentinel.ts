/**
 * FS sentinels of a round whose hops dial a fork universe (`layer: verify`): a fork never mounts the run's shared sentinel
 * write dir (every live service writes there), it mounts a private one at the same container path. The host therefore
 * mirrors each planted tree (`kovo-fs-*`: secret file + empty drop dir) into the fork the round enters, under the same
 * name, so every path `kovo.mint('fsSentinel')` handed out resolves inside the fork, and lists the FORK's drop dir.
 *
 * One listing sequence never spans universes: entering a fork drops the listings taken before it, and a listing after
 * the fork was released, or inside a fork without a sentinel mount, refuses (typed) instead of reading the live dir,
 * which that fork never wrote. Entering such a fork with a sentinel already planted refuses too: a read proof takes no
 * listing, so it would dial a fork that lacks the planted file and read as unconfirmed.
 */
import { chmodSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { FS_SENTINEL_UNAVAILABLE, type ProveForkUniverse } from './prove-host-ports.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { countDegradedSensor } from './prove-sensor-readiness.ts'

/** One sentinel tree the round planted in the lab's shared write dir (`name`: its entry there). */
export interface MirroredSentinel {
  readonly name: string
  readonly secretName: string
  readonly secret: string
  /** The host's drop listings of this sentinel, all of the universe the round is in. */
  readonly snapshots: { length: number }
}

/** The universe the round's sentinel listings read, and every tree a newly entered fork must carry. */
export interface ForkSentinelLedger {
  universe:
    | { readonly kind: 'live' }
    | { readonly kind: 'fork'; readonly fork: Pick<ProveForkUniverse, 'forkId' | 'fsSentinel'> }
    | { readonly kind: 'released' }
  readonly planted: MirroredSentinel[]
}

export const newForkSentinelLedger = (): ForkSentinelLedger => ({
  universe: { kind: 'live' },
  planted: [],
})

const SENTINEL_FORK_USAGE =
  'await kovo.fork(async () => { const s = kovo.mint("fsSentinel", { webRoot }); s.snapshot(); ... }): mint, send and ' +
  'snapshot inside the same fork'

const unavailable = (why: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(
    `kovo.mint("fsSentinel"): ${why}`,
    SENTINEL_FORK_USAGE,
    FS_SENTINEL_UNAVAILABLE,
  )

/** Writes one sentinel tree at `root`, readable and drop-writable by any container uid whatever the host umask. */
export function writeSentinelTree(root: string, secretName: string, secret: string): void {
  writeFileSync(join(root, secretName), secret, { mode: 0o444 })
  mkdirSync(join(root, 'drop'), { mode: 0o777 })
  chmodSync(root, 0o755)
  chmodSync(join(root, secretName), 0o444)
  chmodSync(join(root, 'drop'), 0o777)
}

function mirrorInto(hostDir: string, tree: MirroredSentinel): void {
  const root = join(realpathSync(hostDir), tree.name)
  mkdirSync(root)
  writeSentinelTree(root, tree.secretName, tree.secret)
}

/** The fork's private sentinel dir on the host; a fork without one refuses, naming why. */
function forkSentinelDirOf({
  forkId,
  fsSentinel: site,
}: Pick<ProveForkUniverse, 'forkId' | 'fsSentinel'>): string {
  switch (site.kind) {
    case 'private_write_dir':
      return site.hostDir
    case 'guest_witness':
      // The refused mint is what re-runs the round on an independent boot (`prove-sensor-clone-reach.ts`).
      throw unavailable(`fork ${forkId} keeps its FS sentinels in its guest, not in a host dir`)
    case 'not_armed':
      throw unavailable(`fork ${forkId} mounts no FS sentinel dir (not_armed)`)
    case 'not_carried':
      throw unavailable(`fork ${forkId} mounts no FS sentinel dir (not_carried: ${site.why})`)
    default:
      return assertNever(site, 'ProveForkUniverse.fsSentinel')
  }
}

/** {@link forkSentinelDirOf} for a tree the round planted: a fork that lacks the lab's mount is counted as degraded. */
function mirrorDirOf(
  fork: Pick<ProveForkUniverse, 'forkId' | 'fsSentinel'>,
  onCounter: ProveHostCore['onCounter'],
): string {
  const { fsSentinel: site } = fork
  if (site.kind === 'not_armed' || site.kind === 'not_carried')
    countDegradedSensor(onCounter, {
      ...{ sensor: 'fs_sentinel', plane: 'fork_sentinel_mount' },
      reason: site.kind === 'not_carried' ? `not_carried_${site.why}` : site.kind,
    })
  return forkSentinelDirOf(fork)
}

/**
 * The round's hops now dial `fork`: it carries every planted tree, and earlier listings (another universe's) drop. A
 * fork that cannot carry a planted tree refuses before the ledger moves, so no hop dials it.
 */
export function enterForkSentinels(
  ledger: ForkSentinelLedger,
  fork: Pick<ProveForkUniverse, 'forkId' | 'fsSentinel'>,
  onCounter: ProveHostCore['onCounter'],
): void {
  if (ledger.planted.length > 0) {
    const hostDir = mirrorDirOf(fork, onCounter)
    for (const tree of ledger.planted) mirrorInto(hostDir, tree)
  }
  for (const tree of ledger.planted) tree.snapshots.length = 0
  ledger.universe = { kind: 'fork', fork }
}

/** The round left its fork (about to be disposed, its drop dir with it): later listings refuse. */
export function leaveForkSentinels(ledger: ForkSentinelLedger): void {
  ledger.universe = { kind: 'released' }
}

/** Track a tree just planted in the shared write dir; inside a fork it is mirrored there at once. */
export function trackPlantedSentinel(
  ledger: ForkSentinelLedger,
  tree: MirroredSentinel,
  onCounter: ProveHostCore['onCounter'],
): void {
  const { universe } = ledger
  if (universe.kind === 'fork') mirrorInto(mirrorDirOf(universe.fork, onCounter), tree)
  ledger.planted.push(tree)
}

/** The host dir holding `name`'s drop entries in the round's universe (`liveDropDir` while no fork was entered). */
export function sentinelDropDirOf(
  ledger: ForkSentinelLedger,
  name: string,
  liveDropDir: string,
): string {
  const { universe } = ledger
  switch (universe.kind) {
    case 'live':
      return liveDropDir
    case 'fork':
      return join(realpathSync(forkSentinelDirOf(universe.fork)), name, 'drop')
    case 'released':
      throw unavailable('the round released its fork, and the sentinel drop dir with it')
    default:
      return assertNever(universe, 'ForkSentinelLedger.universe')
  }
}
