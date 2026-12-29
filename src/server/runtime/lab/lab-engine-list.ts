/**
 * What the engine lists (`layer: runtime`): the containers of a listing, read by {@link listThenInspect}, and the list
 * members of an inspect document.
 *
 * One reader for the list members of an engine inspect document: `.Mounts`, `.Config.Env`, a network
 * endpoint's `Aliases` / `DNSNames`, a port's bindings. Go renders a nil slice as `null` and an omitted one as nothing: both
 * declare none. Anything else that is no array is `malformed`, never "none": an unread mount or name would let a fork share
 * a live volume, or answer for a peer it never cloned.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export type EngineListRead<T> =
  | { readonly kind: 'read'; readonly items: readonly T[] }
  | { readonly kind: 'malformed'; readonly detail: string }

/** The list member `field` of an inspect document, entries as the engine spelled them. */
export function readEngineList(raw: unknown, field: string): EngineListRead<unknown> {
  if (raw === null || raw === undefined) return { kind: 'read', items: [] }
  return Array.isArray(raw)
    ? { kind: 'read', items: raw as readonly unknown[] }
    : { kind: 'malformed', detail: `container engine: ${field} is not an array` }
}

/** The non-empty strings of the string-list member `field`; an entry of another type is `malformed`. */
export function readEngineStrings(raw: unknown, field: string): EngineListRead<string> {
  const list = readEngineList(raw, field)
  if (list.kind === 'malformed') return list
  const items = list.items.filter((s): s is string => typeof s === 'string')
  return items.length === list.items.length
    ? { kind: 'read', items: items.filter(s => s !== '') }
    : { kind: 'malformed', detail: `container engine: ${field} has an entry that is not a string` }
}

/** The items of `read`, for a caller whose contract is to reject on an engine answer it cannot read. */
export function engineItems<T>(read: EngineListRead<T>): readonly T[] {
  if (read.kind === 'malformed') throw new Error(read.detail)
  return read.items
}

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/**
 * Whether an engine CLI rejection is the engine's own answer that a container no longer exists (Docker `No such
 * container`, Podman `no such container` / `no such object`); a daemon error, timeout or abort never is.
 */
export function containerGone(err: unknown): boolean {
  // @syntactic-regex: wire-grammar OCI engine CLI stderr for an unknown container id — Docker / Podman
  return /no such (container|object)/i.test(errDetail(err))
}

/** One container of a listing; `name` is `''` when the listing names none. */
export interface ListedContainer {
  readonly id: string
  readonly name: string
}

/** Every container on the engine: the `running` ones, or in `any` state. */
export async function listContainers(
  exec: Pick<DbPlantExecutor, 'run'>,
  state: 'running' | 'any',
  signal: AbortSignal,
): Promise<readonly ListedContainer[]> {
  const argv =
    state === 'any' ? ['ps', '--all', '--quiet', '--no-trunc'] : ['ps', '-q', '--no-trunc']
  assertSandboxRuleArgv(argv, 'lab')
  return (await exec.run(argv, signal))
    .split('\n')
    .map(line => line.trim())
    .filter(id => id !== '')
    .map(id => ({ id, name: '' }))
}

export interface ListThenInspectInput<T> {
  /** The listing, read afresh on every call. */
  readonly list: () => Promise<readonly ListedContainer[]>
  /** The ids of a listing to inspect. */
  readonly select: (listed: readonly ListedContainer[]) => readonly string[]
  /** Inspect `ids` in one engine call and read the answer; it passes on the engine's own rejection. */
  readonly inspect: (ids: readonly string[]) => Promise<readonly T[]>
  /** What is inspected one by one once the engine refused the batch: the same listing, or a fresh one. */
  readonly afterRefusal: 'same_listing' | 'fresh_listing'
  /** A container that is never left out, whatever a later listing says. */
  readonly isProtected: (id: string) => boolean
  readonly signal: AbortSignal
}

export interface InspectedListing<T> {
  /** The listing that was inspected. */
  readonly listed: readonly ListedContainer[]
  readonly read: readonly T[]
  /** By id, the engine's answer for each container it calls gone that is protected or still listed (by id or by name). */
  readonly unsettled: ReadonlyMap<string, string>
}

/**
 * List containers, then inspect them. An engine refuses a whole batch when one container of it is gone, and anybody's
 * container may be removed in between. Each one is then inspected on its own, and one that is gone is left out only when
 * a listing newer than that answer no longer holds it. Any other engine fault rejects.
 */
export async function listThenInspect<T>(
  input: ListThenInspectInput<T>,
): Promise<InspectedListing<T>> {
  const { list, select, inspect, afterRefusal, isProtected, signal } = input
  let listed = await list()
  let ids = select(listed)
  if (ids.length === 0) return { listed, read: [], unsettled: new Map() }
  try {
    return { listed, read: await inspect(ids), unsettled: new Map() }
  } catch (err) {
    signal.throwIfAborted()
    if (!containerGone(err)) throw err
  }
  if (afterRefusal === 'fresh_listing') {
    listed = await list()
    ids = select(listed)
  }
  const answers = await Promise.all(
    ids.map(async id => {
      try {
        return { kind: 'read', id, items: await inspect([id]) } as const
      } catch (err) {
        return { kind: 'refused', id, err } as const
      }
    }),
  )
  signal.throwIfAborted()
  const read: T[] = []
  const gone = new Map<string, string>()
  for (const answer of answers) {
    if (answer.kind === 'read') {
      read.push(...answer.items)
      continue
    }
    const { id, err } = answer
    const detail = errDetail(err)
    if (!containerGone(err)) throw new Error(`container ${id}: ${detail}`, { cause: err })
    gone.set(id, detail)
  }
  if ([...gone.keys()].every(isProtected)) return { listed, read, unsettled: gone }
  const now = await list()
  const nameOf = new Map(listed.map(({ id, name }) => [id, name]))
  const isStill = (id: string): boolean => {
    const name = nameOf.get(id) ?? ''
    return now.some(c => c.id === id || (name !== '' && c.name === name))
  }
  const unsettled = [...gone].filter(([id]) => isProtected(id) || isStill(id))
  return { listed, read, unsettled: new Map(unsettled) }
}

/** `inspected`, for a caller that cannot go on without a container the engine did not settle. */
export function settledListing<T>(inspected: InspectedListing<T>): InspectedListing<T> {
  const [first] = inspected.unsettled
  if (first !== undefined) throw new Error(`listed container ${first[0]}: ${first[1]}`)
  return inspected
}

/** One output line of `format` for every container on the engine in `state`; whatever is unsettled rejects. */
export async function inspectEngineContainers(
  exec: Pick<DbPlantExecutor, 'run'>,
  state: 'running' | 'any',
  format: string,
  signal: AbortSignal,
): Promise<readonly string[]> {
  const inspected = await listThenInspect({
    list: () => listContainers(exec, state, signal),
    select: listed => listed.map(({ id }) => id),
    inspect: async ids => {
      const argv = ['inspect', '--type', 'container', '--format', format, ...ids]
      assertSandboxRuleArgv(argv, 'lab')
      return (await exec.run(argv, signal)).split('\n').filter(line => line.trim() !== '')
    },
    afterRefusal: 'fresh_listing',
    isProtected: () => false,
    signal,
  })
  return settledListing(inspected).read
}
