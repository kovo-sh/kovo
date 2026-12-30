/**
 * The live databases a fork has to redirect (`layer: runtime`, asked by both fork adapters before
 * `selectForkDbConnections`): beside a database server, a SQLite file inside a sibling is that sibling's own state, not
 * one of the app's databases, once a fresh `inspect` of both containers proves all of:
 *
 *   - its container is not the primary;
 *   - they share no volume, and no mount source of one is, holds or lies in a mount source of the other (a tmpfs is
 *     always its container's own);
 *   - each runs in a network namespace whose owner is known, and not in the same one: a backend on
 *     `network_mode: "service:<front>"` may hold the app's own database.
 *
 * The fork then goes without that file. If the primary may dial the sibling (they share a network, one runs in the
 * host's, or the sibling publishes a port), the app may still answer from it (the grants of an authorization service):
 * the file is a standing gap, so no read of the fork passes for the whole lab. If it cannot, nothing is missing.
 *
 * The primary's own SQLite file beside a database server (one its image ships, say) is left out too, always as a
 * standing gap: the fork runs on its own copy, which no read of the fork covers. It stays a candidate when the file or one
 * of its journals is on a host bind the primary may write, or on a mount the engine does not describe. A primary
 * without a database server keeps its SQLite file as the database the fork redirects.
 *
 * Whatever the engine does not settle keeps the file among the candidates, so the selection stays ambiguous.
 */
import { posix } from 'node:path'
import { z } from 'zod'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { shortId } from './lab-db-anchor.ts'
import type { LabDbGap, StandingLabDbGapReason } from './lab-db-anchor.ts'
import { isClonedServerEngine } from './lab-fork-cloned-server.ts'
import { covers, overlaps } from './lab-fork-pg-mounts.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { netnsOwnerOf } from './lab-netns-owner.ts'
import type { NetnsMember } from './lab-netns-owner.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

const mountDoc = z
  .object({
    Type: z.string(),
    Name: z.string().optional(),
    Source: z.string().optional(),
    Destination: z.string().optional(),
    RW: z.boolean().optional(),
  })
  // A volume without a name, or any other mount but a tmpfs without a source, cannot be compared with another mount.
  .refine(
    ({ Type, Name, Source }) => Type === 'tmpfs' || Boolean(Type === 'volume' ? Name : Source),
  )

const reachDoc = z.object({
  Id: z.string().min(1),
  Name: z.string().min(1),
  Mounts: z.array(mountDoc).nullish(),
  HostConfig: z.object({ NetworkMode: z.string().min(1) }),
  NetworkSettings: z.object({
    Networks: z.record(z.string(), z.unknown()),
    // `null` for a port the image exposes and nothing publishes.
    Ports: z.record(z.string(), z.array(z.unknown()).nullable()).nullish(),
  }),
})

/** What a container can reach of another one: its mounts, whose network it runs in, and where it can be dialed. */
interface ContainerReach extends NetnsMember {
  readonly networkMode: string
  /** The networks it is on, by name; `none` is not one. */
  readonly networks: readonly string[]
  readonly publishesPort: boolean
  readonly mounts: readonly z.infer<typeof mountDoc>[]
}

/** The container `ref` names by its id or its name, as the engine inspects it now; anything unreadable throws. */
async function reachOf(
  exec: Pick<DbPlantExecutor, 'run'>,
  ref: string,
  signal: AbortSignal,
): Promise<ContainerReach> {
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', ref]
  assertSandboxRuleArgv(argv, 'lab')
  const doc = reachDoc.parse(JSON.parse((await exec.run(argv, signal)).trim()))
  const name = doc.Name.startsWith('/') ? doc.Name.slice(1) : doc.Name
  if (ref !== doc.Id && ref !== name)
    throw new Error(`container engine: inspected container ${ref} answers as ${name}`)
  const { Networks, Ports } = doc.NetworkSettings
  return {
    ...{ id: doc.Id, name, networkMode: doc.HostConfig.NetworkMode, mounts: doc.Mounts ?? [] },
    networks: Object.keys(Networks).filter(network => network !== 'none'),
    publishesPort: Object.values(Ports ?? {}).some(bound => bound !== null && bound.length > 0),
  }
}

/** The mounts another container may have too: a tmpfs is its container's own, though Podman gives each one a `Source`. */
const shareableMounts = ({ mounts }: ContainerReach) =>
  mounts.filter(({ Type }) => Type !== 'tmpfs')

const sharesMount = (a: ContainerReach, b: ContainerReach): boolean =>
  shareableMounts(a).some(({ Name: name = '', Source: source = '' }) =>
    shareableMounts(b).some(
      other =>
        (name !== '' && other.Name === name) ||
        (source !== '' &&
          (other.Source ?? '') !== '' &&
          overlaps(posix.normalize(source), posix.normalize(other.Source ?? ''))),
    ),
  )

/** Whether both run in network namespaces of known and different owners. */
function apartInNetwork(a: ContainerReach, b: ContainerReach): boolean {
  const ownerOf = (member: ContainerReach): ContainerReach | 'host' | null => {
    const netns = netnsOwnerOf(member, [a, b])
    switch (netns.kind) {
      case 'own':
        return member
      case 'joined':
        return netns.owner
      case 'host':
        return 'host'
      case 'ns_path':
      case 'unresolved':
        return null
      default:
        return assertNever(netns)
    }
  }
  const ofA = ownerOf(a)
  const ofB = ownerOf(b)
  return ofA !== null && ofB !== null && ofA !== ofB
}

/** Whether `app` may open a connection to `sibling`, each in a network namespace of its own. */
function mayDial(app: ContainerReach, sibling: ContainerReach): boolean {
  const both = [app, sibling]
  if (both.some(({ networkMode, networks }) => networkMode === 'none' && networks.length === 0))
    return false
  // The host reaches every bridge, and every bridge reaches the host and the ports published on it.
  if (both.some(({ networkMode }) => networkMode === 'host') || sibling.publishesPort) return true
  // A container the engine lists on no network has one it does not name (Podman's `pasta`).
  if (both.some(({ networks }) => networks.length === 0)) return true
  return app.networks.some(network => sibling.networks.includes(network))
}

/** Whether a file on this mount is out of the host's reach: a volume, a tmpfs, or a host bind the container only reads. */
const holdsPrivately = ({ Type, RW }: z.infer<typeof mountDoc>): boolean =>
  Type === 'volume' || Type === 'tmpfs' || (Type === 'bind' && RW === false)

/** Whether SQLite `file` of `app` and each of its journals is in the container's own rootfs or on a private mount. */
function ownsSqliteFile({ mounts }: ContainerReach, file: string): boolean {
  if (!posix.isAbsolute(file) || posix.normalize(file) !== file) return false
  const placed = mounts.map(mount => ({
    mount,
    // Without the slash at its end, if it has one.
    at: posix.isAbsolute(mount.Destination ?? '') ? posix.resolve(mount.Destination ?? '') : null,
  }))
  if (placed.some(({ at }) => at === null)) return false
  return [file, `${file}-wal`, `${file}-shm`, `${file}-journal`].every(path => {
    const covering = placed.flatMap(({ mount, at }) =>
      at !== null && covers(at, path) ? [{ mount, depth: at.length }] : [],
    )
    const deepest = Math.max(...covering.map(({ depth }) => depth))
    return covering.every(({ mount, depth }) => depth < deepest || holdsPrivately(mount))
  })
}

/** The databases a fork may redirect, and those it goes without although its app may read them. */
export interface ForkDbCandidates {
  readonly conns: readonly DbConnection[]
  readonly gaps: readonly LabDbGap[]
}

/** `conns` without each SQLite file private to `primary` or to a sibling of it; without a database server, `conns` as they are. */
export async function withoutPrivateSiblingSqlite(
  exec: Pick<DbPlantExecutor, 'run'>,
  input: {
    readonly primary: { readonly name: string; readonly id: string }
    readonly conns: readonly DbConnection[]
    readonly signal: AbortSignal
  },
): Promise<ForkDbCandidates> {
  const { primary, conns, signal } = input
  const { id, name } = primary
  const isPrimary = (container: string): boolean => container === id || container === name
  const ofPrimary = conns.some(c => c.engine === 'sqlite' && isPrimary(c.container))
  const holders = new Set(
    conns.flatMap(({ engine, container }) =>
      engine === 'sqlite' && !isPrimary(container) ? [container] : [],
    ),
  )
  if ((holders.size === 0 && !ofPrimary) || !conns.some(isClonedServerEngine))
    return { conns, gaps: [] }
  const read = async (ref: string): Promise<ContainerReach | null> => {
    try {
      return await reachOf(exec, ref, signal)
    } catch (err) {
      signal.throwIfAborted()
      const detail = err instanceof Error ? err.message : String(err)
      console.warn(`[lab] fork of ${name}: the reach of container ${ref} is unattested: ${detail}`)
      return null
    }
  }
  const [app, ...siblings] = await Promise.all([id, ...holders].map(read))
  if (app === null || app === undefined || app.name !== name) return { conns, gaps: [] }
  const apart = new Map<string, { readonly id: string; readonly dialable: boolean }>()
  for (const [at, holder] of [...holders].entries()) {
    const sibling = siblings[at] ?? null
    if (sibling === null || sibling.id === app.id) continue
    if (sharesMount(app, sibling) || !apartInNetwork(app, sibling)) continue
    apart.set(holder, { id: sibling.id, dialable: mayDial(app, sibling) })
  }
  const kept: DbConnection[] = []
  // By detail: a container may be named by its id and by its name.
  const gaps = new Map<string, LabDbGap>()
  const leaveOut = (reason: StandingLabDbGapReason, holder: string, file: string): void => {
    const detail = `sqlite@${shortId(holder)}: ${file}`
    gaps.set(detail, { permanence: 'standing', reason, detail })
  }
  for (const conn of conns) {
    const sibling = apart.get(conn.container)
    if (conn.engine !== 'sqlite') kept.push(conn)
    else if (isPrimary(conn.container) && ownsSqliteFile(app, conn.file))
      leaveOut('primary_sqlite_unobserved', app.id, conn.file)
    else if (sibling === undefined) kept.push(conn)
    else if (sibling.dialable) leaveOut('sibling_private_sqlite_unobserved', sibling.id, conn.file)
  }
  return { conns: kept, gaps: [...gaps.values()] }
}
