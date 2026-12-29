/**
 * The live databases a fork has to redirect (`layer: runtime`, asked by both fork adapters before
 * `selectForkDbConnections`): beside a database server, a SQLite file inside a sibling the primary cannot reach is that
 * sibling's own state, not one of the app's databases. A SQLite file is reached through a file system only, so it is left
 * out once a fresh `inspect` of both containers proves all of:
 *
 *   - its container is not the primary;
 *   - they share no volume, and no mount source of one is, holds or lies in a mount source of the other;
 *   - each runs in a network namespace whose owner is known, and not in the same one: a backend on
 *     `network_mode: "service:<front>"` may hold the app's own database.
 *
 * Whatever the engine does not settle keeps the file among the candidates, so the selection stays ambiguous.
 */
import { posix } from 'node:path'
import { z } from 'zod'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { isClonedServerEngine } from './lab-fork-cloned-server.ts'
import { overlaps } from './lab-fork-pg-mounts.ts'
import { netnsOwnerOf } from './lab-netns-owner.ts'
import type { NetnsMember } from './lab-netns-owner.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

const mountDoc = z
  .object({ Type: z.string(), Name: z.string().optional(), Source: z.string().optional() })
  // A volume without a name, or a bind without a source, cannot be compared with any other mount.
  .refine(({ Type, Name, Source }) =>
    Type === 'volume' ? Boolean(Name) : Type !== 'bind' || Boolean(Source),
  )

const reachDoc = z.object({
  Id: z.string().min(1),
  Name: z.string().min(1),
  Mounts: z.array(mountDoc).nullish(),
  HostConfig: z.object({ NetworkMode: z.string().min(1) }),
})

/** What a container can reach of another one: its mounts, and whose network it runs in. */
interface ContainerReach extends NetnsMember {
  readonly networkMode: string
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
  return { id: doc.Id, name, networkMode: doc.HostConfig.NetworkMode, mounts: doc.Mounts ?? [] }
}

const sharesMount = (a: ContainerReach, b: ContainerReach): boolean =>
  a.mounts.some(({ Name: name = '', Source: source = '' }) =>
    b.mounts.some(
      other =>
        (name !== '' && other.Name === name) ||
        (source !== '' &&
          (other.Source ?? '') !== '' &&
          overlaps(posix.normalize(source), posix.normalize(other.Source ?? ''))),
    ),
  )

/** Whether both run in network namespaces of known and different owners. */
function apartInNetwork(a: ContainerReach, b: ContainerReach): boolean {
  const both = [a, b]
  // `host` is one namespace whoever runs in it, and `ns:<path>` (Podman) names one without its owner.
  if (both.every(({ networkMode }) => networkMode === 'host')) return false
  if (both.some(({ networkMode }) => networkMode.startsWith('ns:'))) return false
  const ofA = netnsOwnerOf(a, both)
  const ofB = netnsOwnerOf(b, both)
  return ofA !== null && ofB !== null && ofA !== ofB
}

/** `conns` without each SQLite file private to a sibling of `primary`; without a database server, `conns` as they are. */
export async function withoutPrivateSiblingSqlite(
  exec: Pick<DbPlantExecutor, 'run'>,
  input: {
    readonly primary: { readonly name: string; readonly id: string }
    readonly conns: readonly DbConnection[]
    readonly signal: AbortSignal
  },
): Promise<readonly DbConnection[]> {
  const { primary, conns, signal } = input
  const { id, name } = primary
  const holders = new Set(
    conns.flatMap(({ engine, container }) =>
      engine === 'sqlite' && container !== id && container !== name ? [container] : [],
    ),
  )
  if (holders.size === 0 || !conns.some(isClonedServerEngine)) return conns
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
  if (app === null || app === undefined || app.name !== name) return conns
  const apart = new Set<string>()
  for (const [at, holder] of [...holders].entries()) {
    const sibling = siblings[at] ?? null
    if (sibling === null || sibling.id === app.id) continue
    if (!sharesMount(app, sibling) && apartInNetwork(app, sibling)) apart.add(holder)
  }
  return conns.filter(({ engine, container }) => engine !== 'sqlite' || !apart.has(container))
}
