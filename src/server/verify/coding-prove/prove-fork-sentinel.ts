/**
 * FS sentinels of a round whose hops dial a fork universe (`layer: verify`): a fork never mounts the run's shared sentinel
 * write dir (every live service writes there), it mounts a private one at the same container path. The host therefore
 * mirrors each planted tree (`kovo-fs-*`: secret file + empty drop dir) into the fork the round enters, under the same
 * name, so every path `kovo.mint('fsSentinel')` handed out resolves inside the fork, and lists the FORK's drop dir.
 *
 * One listing sequence never spans universes: entering a fork drops the listings taken before it, and a listing after
 * the fork was released, or inside a fork without a sentinel mount, is a named failure instead of reading the live dir,
 * which that fork never wrote. Entering such a fork with a sentinel already planted refuses too: a read proof takes no
 * listing, so it would dial a fork that lacks the planted file and read as unconfirmed. The same holds for a read-only
 * lab's pre-planted sentinel: nothing is mirrored, so the fork must have been launched with the run's read file.
 */
import { chmodSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { err, mapResult, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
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
  /** Whether the round minted the lab's pre-planted read-only sentinel: a fork it enters must mount that file. */
  readsPrePlanted: boolean
}

export const newForkSentinelLedger = (): ForkSentinelLedger => ({
  universe: { kind: 'live' },
  planted: [],
  readsPrePlanted: false,
})

const SENTINEL_FORK_USAGE =
  'const s = kovo.mint("fsSentinel", { webRoot }); await kovo.fork(async () => { s.snapshot(); ... }): mint before ' +
  'kovo.fork(), so the round gets a fork that mounts the sentinel, then send and snapshot inside it'

type ForkSentinelSite = ProveForkUniverse['fsSentinel']

/** The fork holds no host dir for the round's sentinels. */
interface ForkWithoutSentinelDir {
  readonly kind: 'copy_without_dir'
  readonly forkId: string
  readonly site: Exclude<ForkSentinelSite, { readonly kind: 'private_write_dir' }>
}

/** Why the round's universe has no drop dir to list. */
export type NoSentinelDropDir = ForkWithoutSentinelDir | { readonly kind: 'copy_released' }

function noDropDirWhy(gap: NoSentinelDropDir): string {
  if (gap.kind === 'copy_released')
    return 'the round released its fork, and the sentinel drop dir with it'
  const { forkId, site } = gap
  switch (site.kind) {
    case 'read_only_mounted':
      return `fork ${forkId} mounts only the lab's pre-planted read sentinel, no drop dir`
    case 'template_clone':
      return `fork ${forkId} is a VM clone, and no host dir leads into its guest`
    case 'not_armed':
      return `fork ${forkId} mounts no FS sentinel dir (not_armed)`
    case 'not_carried':
      return `fork ${forkId} mounts no FS sentinel dir (not_carried: ${site.why})`
    default:
      return assertNever(site, 'ForkWithoutSentinelDir.site')
  }
}

/** What a proof script sees of the gap. */
export const noDropDirMisuse = (gap: NoSentinelDropDir): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(
    `kovo.mint("fsSentinel"): ${noDropDirWhy(gap)}`,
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

/** The fork's private sentinel dir on the host. */
const forkSentinelDirOf = ({
  forkId,
  fsSentinel: site,
}: Pick<ProveForkUniverse, 'forkId' | 'fsSentinel'>): Result<string, ForkWithoutSentinelDir> =>
  site.kind === 'private_write_dir'
    ? ok(site.hostDir)
    : err({ kind: 'copy_without_dir', forkId, site })

function countMissingMount(
  site: ForkSentinelSite,
  onCounter: ProveHostCore['onCounter'],
): void {
  if (site.kind === 'not_armed' || site.kind === 'not_carried')
    countDegradedSensor(onCounter, {
      ...{ sensor: 'fs_sentinel', plane: 'fork_sentinel_mount' },
      reason: site.kind === 'not_carried' ? `not_carried_${site.why}` : site.kind,
    })
}

/**
 * {@link forkSentinelDirOf} for a tree the round planted: a fork that lacks the lab's mount is counted as degraded. It
 * throws at the script: the mint refused inside a guest is what re-runs the round on an independent boot
 * (`prove-sensor-clone-reach.ts`).
 */
function mirrorDirOf(
  fork: Pick<ProveForkUniverse, 'forkId' | 'fsSentinel'>,
  onCounter: ProveHostCore['onCounter'],
): string {
  countMissingMount(fork.fsSentinel, onCounter)
  return unwrapOrThrow(forkSentinelDirOf(fork), noDropDirMisuse)
}

/** Refuses a fork without the run's pre-planted read file, as {@link mirrorDirOf} does (a private pair binds it too). */
function assertReadFileMounted(
  { forkId, fsSentinel: site }: Pick<ProveForkUniverse, 'forkId' | 'fsSentinel'>,
  onCounter: ProveHostCore['onCounter'],
): void {
  if (site.kind === 'read_only_mounted' || site.kind === 'private_write_dir') return
  countMissingMount(site, onCounter)
  throw noDropDirMisuse({ kind: 'copy_without_dir', forkId, site })
}

/**
 * The round's hops now dial `fork`: it carries every planted tree, and earlier listings (another universe's) drop. A
 * fork that cannot carry one, or lacks a pre-planted file the round reads, refuses before the ledger moves, so no hop
 * dials it.
 */
export function enterForkSentinels(
  ledger: ForkSentinelLedger,
  fork: Pick<ProveForkUniverse, 'forkId' | 'fsSentinel'>,
  onCounter: ProveHostCore['onCounter'],
): void {
  if (ledger.readsPrePlanted) assertReadFileMounted(fork, onCounter)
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

/** Track a mint of the lab's pre-planted read-only sentinel: the round's fork, entered now or later, must mount it. */
export function trackPrePlantedSentinel(
  ledger: ForkSentinelLedger,
  onCounter: ProveHostCore['onCounter'],
): void {
  if (ledger.universe.kind === 'fork') assertReadFileMounted(ledger.universe.fork, onCounter)
  ledger.readsPrePlanted = true
}

/** The host dir holding `name`'s drop entries in the round's universe (`liveDropDir` while no fork was entered). */
export function sentinelDropDirOf(
  ledger: ForkSentinelLedger,
  name: string,
  liveDropDir: string,
): Result<string, NoSentinelDropDir> {
  const { universe } = ledger
  switch (universe.kind) {
    case 'live':
      return ok(liveDropDir)
    case 'fork':
      return mapResult(forkSentinelDirOf(universe.fork), dir =>
        join(realpathSync(dir), name, 'drop'),
      )
    case 'released':
      return err({ kind: 'copy_released' })
    default:
      return assertNever(universe, 'ForkSentinelLedger.universe')
  }
}
