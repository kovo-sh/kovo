/**
 * FS sentinels of a round whose hops dial a fork universe (`layer: verify`): a fork never mounts the run's shared sentinel
 * write dir (every live service writes there), it mounts a private one at the same container path. The host therefore
 * mirrors each planted tree (`kovo-fs-*`: secret file + empty drop dir) into the fork the round enters, under the same
 * name, so every path `kovo.mint('fsSentinel')` handed out resolves inside the fork, and lists the FORK's drop dir.
 *
 * One listing sequence never spans universes: entering a fork drops the listings taken before it. A listing once the round
 * left its fork, or never got the one it asked for, or inside a fork without a sentinel mount, is a named failure instead
 * of a read of the live dir, which that fork never wrote. Entering such a fork with a sentinel already planted refuses
 * too: a read proof takes no listing, so it would dial a fork that lacks the planted file and read as unconfirmed. The
 * same holds for a read-only lab's pre-planted sentinel: nothing is mirrored, so the fork must have been launched with the
 * run's read file. Which world a round is on is asked of the round's own state (`roundMarkerSiteOf`), never noted here.
 */
import { chmodSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { err, isErr, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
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

/** Every tree a newly entered fork must carry. Which world the round is on is the round's own state to say. */
export interface ForkSentinelLedger {
  readonly planted: MirroredSentinel[]
  /** Whether the round minted the lab's pre-planted read-only sentinel: a fork it enters must mount that file. */
  readsPrePlanted: boolean
}

export const newForkSentinelLedger = (): ForkSentinelLedger => ({
  planted: [],
  readsPrePlanted: false,
})

/** Which world holds the round's markers now (`roundMarkerSiteOf`). */
export type RoundMarkerSite =
  | { readonly kind: 'lab' }
  | {
      readonly kind: 'copy'
      readonly forkId: ProveForkUniverse['forkId']
      readonly site: ProveForkUniverse['fsSentinel']
    }
  /** The round left its copy, or never got the one it asked for. */
  | { readonly kind: 'left' }
type CopySite = Extract<RoundMarkerSite, { readonly kind: 'copy' }>

export const copySiteOf = ({
  forkId,
  fsSentinel: site,
}: Pick<ProveForkUniverse, 'forkId' | 'fsSentinel'>): CopySite => ({ kind: 'copy', forkId, site })

/** Where one marker was planted. */
export type MarkerPlace =
  /** In the lab's shared folder, and under the same name in each copy the round enters. */
  | {
      readonly kind: 'shared_dir'
      readonly labDir: string
      readonly name: string
      readonly secretName: string
    }
  /** The read file a read-only lab was launched with. Each copy mounts that same file. */
  | { readonly kind: 'pre_planted'; readonly file: string }
  /** An app in this process: a folder no copy can hold. */
  | { readonly kind: 'host_tmp'; readonly root: string; readonly secretName: string }

const SENTINEL_FORK_USAGE =
  'const s = kovo.mint("fsSentinel", { webRoot }); await kovo.fork(async () => { s.snapshot(); ... }): mint before ' +
  'kovo.fork(), so the round gets a fork that mounts the sentinel, then send and snapshot inside it'

type ForkSentinelSite = ProveForkUniverse['fsSentinel']

/** The fork holds no host dir for the round's sentinels. */
interface ForkWithoutSentinelDir {
  readonly kind: 'copy_without_dir'
  readonly forkId: ProveForkUniverse['forkId']
  readonly site:
    | Exclude<ForkSentinelSite, { readonly kind: 'private_write_dir' }>
    | { readonly kind: 'host_tmp' }
}

/** Why the round's world holds no marker of its own. */
export type NoSentinelDropDir = ForkWithoutSentinelDir | { readonly kind: 'copy_released' }

function noDropDirWhy(gap: NoSentinelDropDir): string {
  if (gap.kind === 'copy_released')
    return (
      'the round is on no copy of the target (it left its copy, or kovo.fork() never got one), so it has no sentinel ' +
      'drop dir; send and snapshot while a copy is there, in a new round'
    )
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
    case 'host_tmp':
      return `fork ${forkId} cannot hold a sentinel planted in the temp dir of this host`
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
const forkSentinelDirOf = ({ forkId, site }: CopySite): Result<string, ForkWithoutSentinelDir> =>
  site.kind === 'private_write_dir'
    ? ok(site.hostDir)
    : err({ kind: 'copy_without_dir', forkId, site })

/** One marker on the host: its secret file and its drop dir, each a path or why there is none. */
export interface MarkerOnHost {
  readonly file: Result<string, NoSentinelDropDir>
  /**
   * `hostDir` is Kovo's own and may be reached through a link; `entry` lies where the app can write, so nobody resolves
   * it. Both paths are spelled as the lab or the copy spells them: the file sensor compares a digest of that spelling.
   */
  readonly drop: Result<
    { readonly hostDir: string; readonly entry: string },
    NoSentinelDropDir | { readonly kind: 'read_only' }
  >
}

/** The folder that holds the round's shared trees: the lab's, or the copy's own. */
function sharedDirOf(labDir: string, site: RoundMarkerSite): Result<string, NoSentinelDropDir> {
  switch (site.kind) {
    case 'lab':
      return ok(labDir)
    case 'copy':
      return forkSentinelDirOf(site)
    case 'left':
      return err({ kind: 'copy_released' })
    default:
      return assertNever(site, 'RoundMarkerSite')
  }
}

const treeIn = (hostDir: string, name: string, secretName: string): MarkerOnHost => ({
  file: ok(join(hostDir, name, secretName)),
  drop: ok({ hostDir, entry: join(name, 'drop') }),
})

const noMarker = (gap: NoSentinelDropDir): MarkerOnHost => ({ file: err(gap), drop: err(gap) })

/** Where the host finds the marker planted at `place` for a round on `site`. */
export function markerOnHost(place: MarkerPlace, site: RoundMarkerSite): MarkerOnHost {
  switch (place.kind) {
    case 'shared_dir': {
      const dir = sharedDirOf(place.labDir, site)
      return isErr(dir) ? noMarker(dir.error) : treeIn(dir.value, place.name, place.secretName)
    }
    case 'pre_planted': {
      const gap = readFileGapOf(site)
      return { file: gap === null ? ok(place.file) : err(gap), drop: err({ kind: 'read_only' }) }
    }
    case 'host_tmp':
      switch (site.kind) {
        case 'lab':
          return treeIn(place.root, '', place.secretName)
        case 'copy': {
          const { forkId } = site
          return noMarker({ kind: 'copy_without_dir', forkId, site: { kind: 'host_tmp' } })
        }
        case 'left':
          return noMarker({ kind: 'copy_released' })
        default:
          return assertNever(site, 'RoundMarkerSite')
      }
    default:
      return assertNever(place, 'MarkerPlace')
  }
}

/** Why a round on `site` cannot read the run's pre-planted file (`null`: it can; a private pair binds the file too). */
function readFileGapOf(site: RoundMarkerSite): NoSentinelDropDir | null {
  switch (site.kind) {
    case 'lab':
      return null
    case 'copy': {
      if (site.site.kind === 'read_only_mounted') return null
      const dir = forkSentinelDirOf(site)
      return isErr(dir) ? dir.error : null
    }
    case 'left':
      return { kind: 'copy_released' }
    default:
      return assertNever(site, 'RoundMarkerSite')
  }
}

function countMissingMount(site: ForkSentinelSite, onCounter: ProveHostCore['onCounter']): void {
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
function mirrorDirOf(copy: CopySite, onCounter: ProveHostCore['onCounter']): string {
  countMissingMount(copy.site, onCounter)
  return unwrapOrThrow(forkSentinelDirOf(copy), noDropDirMisuse)
}

/** Refuses a fork without the run's pre-planted read file, as {@link mirrorDirOf} does. */
function assertReadFileMounted(copy: CopySite, onCounter: ProveHostCore['onCounter']): void {
  const gap = readFileGapOf(copy)
  if (gap === null) return
  countMissingMount(copy.site, onCounter)
  throw noDropDirMisuse(gap)
}

/**
 * Before the round's hops dial `fork`: writes every planted tree into it and drops earlier listings (another world's). A
 * fork that cannot carry one, or lacks a pre-planted file the round reads, refuses here, so no hop dials it.
 */
export function carryMarkersInto(
  ledger: ForkSentinelLedger,
  fork: Pick<ProveForkUniverse, 'forkId' | 'fsSentinel'>,
  onCounter: ProveHostCore['onCounter'],
): void {
  const copy = copySiteOf(fork)
  if (ledger.readsPrePlanted) assertReadFileMounted(copy, onCounter)
  if (ledger.planted.length > 0) {
    const hostDir = mirrorDirOf(copy, onCounter)
    for (const tree of ledger.planted) mirrorInto(hostDir, tree)
  }
  for (const tree of ledger.planted) tree.snapshots.length = 0
}

/** Track a tree just planted in the shared write dir; inside a fork it is mirrored there at once. */
export function trackPlantedSentinel(
  ledger: ForkSentinelLedger,
  site: RoundMarkerSite,
  tree: MirroredSentinel,
  onCounter: ProveHostCore['onCounter'],
): void {
  if (site.kind === 'copy') mirrorInto(mirrorDirOf(site, onCounter), tree)
  ledger.planted.push(tree)
}

/** Track a mint of the lab's pre-planted read-only sentinel: the round's fork, entered now or later, must mount it. */
export function trackPrePlantedSentinel(
  ledger: ForkSentinelLedger,
  site: RoundMarkerSite,
  onCounter: ProveHostCore['onCounter'],
): void {
  if (site.kind === 'copy') assertReadFileMounted(site, onCounter)
  ledger.readsPrePlanted = true
}
